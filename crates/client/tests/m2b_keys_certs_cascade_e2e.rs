//! End-to-end tests for Mark 2 in `vaelguard-client`:
//! - Top-level key generation, PKCS#8 PEM / OpenSSH / X.509 / PFX import &
//!   export with decrypt-before-mutate rollback and revoked-key blocks.
//! - FIPS-mode guards on non-FIPS keygen, OpenSSH encrypted export, and import.
//! - Canonical group rename/move prefix cascade and full secret version
//!   history parity (`list_secret_versions`, `reveal_secret_version`,
//!   `restore_secret_version`).

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

use vaelguard_client::{
    ClientError, InitVgdbOptions, KeyOrCertExportFormat, LocalSecretMetadataPatch,
    LocalVaultClient, VgdbContainerMode,
};
use vaelguard_core::{
    Base64Bytes, CertEncoding, CreateCertDto, CreateGroupDto, CreateSecretDto, FieldTypeHint,
    KeyBody, KeyBodyFormat, KeyKind, KeyUsage, PathSegment, SecretAddressWrite, SecretBytes,
    SecretFieldDto, SecretFieldUpdateDto, SecretKey, SecretText, UnifiedKeyMaterial,
    UpdateGroupDto, UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_seal::{
    LocalFactorInput, LocalPasswordParams, decode_plain_private_key_pem,
    decrypt_openssh_private_key, decrypt_pkcs8_encrypted_pem, encode_pkcs8_plain_pem, generate_key,
    open_pfx,
};

fn into_unified(kb: KeyBody) -> UnifiedKeyMaterial {
    match kb.format {
        KeyBodyFormat::Unified(u) => u,
        other => panic!("expected Unified KeyBodyFormat, got {other:?}"),
    }
}

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

async fn init_client(path: &std::path::Path) -> LocalVaultClient {
    let pass = SecretBytes::from_slice(b"correct horse battery staple");
    LocalVaultClient::init(
        path,
        "primary",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init client")
}

async fn group_prefix(client: &LocalVaultClient, group_id: vaelguard_core::Id) -> String {
    client
        .list_groups()
        .await
        .expect("list groups")
        .into_iter()
        .find(|g| g.id == group_id)
        .expect("group present")
        .full_prefix
        .as_str()
        .to_owned()
}

async fn rename_group_slug(client: &LocalVaultClient, group_id: vaelguard_core::Id, slug: &str) {
    let cur = client
        .get_group(group_id)
        .await
        .expect("get group for rename");
    client
        .update_group(
            group_id,
            UpdateGroupDto {
                expected_row_version: cur.row_version,
                slug: Some(slug.to_owned()),
                ..UpdateGroupDto::default()
            },
        )
        .await
        .expect("rename slug");
}

async fn secret_key_string(client: &LocalVaultClient, secret_id: vaelguard_core::Id) -> String {
    let secret = client.get_secret(secret_id).await.expect("get secret");
    match secret.group_id {
        Some(gid) => format!(
            "{}/{}",
            group_prefix(client, gid).await,
            secret.leaf_key.as_str()
        ),
        None => secret.leaf_key.as_str().to_owned(),
    }
}

// Minimal pure-Rust ASN.1 DER encoder to build valid X.509 v3 certificates wrapping any SPKI DER.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if let Ok(b) = u8::try_from(len) {
        if b < 0x80 {
            out.push(b);
        } else {
            out.push(0x81);
            out.push(b);
        }
    } else {
        out.push(0x82);
        out.extend_from_slice(
            &u16::try_from(len)
                .expect("DER length fits u16")
                .to_be_bytes(),
        );
    }
    out.extend_from_slice(content);
    out
}

fn build_x509_cert_der(spki_der: &[u8], cn: &str, serial_bytes: &[u8]) -> Vec<u8> {
    let sig_alg = [
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x0c, cn.as_bytes());
    let mut atv = Vec::new();
    atv.extend_from_slice(&cn_oid);
    atv.extend_from_slice(&cn_val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    let name = der_tlv(0x30, &rdn);

    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_tlv(0x17, b"260101000000Z"));
    validity_inner.extend_from_slice(&der_tlv(0x17, b"360101000000Z"));
    let validity = der_tlv(0x30, &validity_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    tbs_inner.extend_from_slice(&der_tlv(0x02, serial_bytes));
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(spki_der);
    let tbs = der_tlv(0x30, &tbs_inner);

    let mut sig_bits = vec![0x00u8];
    sig_bits.extend_from_slice(&[0x30u8; 64]);
    let sig_val = der_tlv(0x03, &sig_bits);

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&sig_val);
    der_tlv(0x30, &cert_inner)
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used
)]
async fn keygen_pfx_pem_openssh_import_export_and_rollback() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("m2b-keys.vgdb");
    let client = init_client(&db_path).await;
    let vault = client.vault().await.expect("default vault");
    assert_eq!(vault.id, client.vault_id());

    // 1. Keygen: EcP256 (Tls) + Ed25519 (Ssh). Meta is not a tuple in Mark 2.
    let ec_meta = client
        .generate_and_store_key("Web EC", KeyKind::EcP256, KeyUsage::Tls, "web@example")
        .await
        .expect("generate EcP256");
    assert_eq!(ec_meta.key_kind, Some(KeyKind::EcP256));
    assert_eq!(ec_meta.key_usage, KeyUsage::Tls);

    let ssh_meta = client
        .generate_and_store_key(
            "Deploy SSH",
            KeyKind::Ed25519,
            KeyUsage::Ssh,
            "deploy@example",
        )
        .await
        .expect("generate Ed25519");
    assert_eq!(ssh_meta.key_kind, Some(KeyKind::Ed25519));
    assert_eq!(ssh_meta.key_usage, KeyUsage::Ssh);

    let keys = client.list_keys(false).await.expect("list keys");
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|k| k.id == ec_meta.id));
    assert!(keys.iter().any(|k| k.id == ssh_meta.id));

    let ec_meta2 = client.get_key_meta(ec_meta.id).await.expect("get ec meta");
    assert_eq!(ec_meta2.fingerprint, ec_meta.fingerprint);

    let ec_body = client.reveal_key(ec_meta.id).await.expect("reveal ec");
    let ec_unified = into_unified(ec_body);
    assert_eq!(ec_unified.key_kind, KeyKind::EcP256);
    let ec_pkcs8 = ec_unified
        .private_key
        .as_ref()
        .expect("ec private pkcs8")
        .expose()
        .to_vec();
    let ec_spki = ec_unified.public_key.clone().expect("ec spki");

    let ssh_body = client.reveal_key(ssh_meta.id).await.expect("reveal ssh");
    assert_eq!(into_unified(ssh_body).key_kind, KeyKind::Ed25519);

    // 2. PKCS#8 plain export -> seal decode equals revealed DER.
    let plain_dest = dir.path().join("ec-plain.pem");
    client
        .export_key_or_cert(
            ec_meta.id,
            KeyOrCertExportFormat::Pkcs8PlainPem,
            None,
            &plain_dest,
        )
        .await
        .expect("export pkcs8 plain");
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&plain_dest)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "exported key must be 0600"
    );
    let decoded =
        decode_plain_private_key_pem(&std::fs::read(&plain_dest).expect("read plain"), false)
            .expect("decode plain pkcs8 pem");
    assert_eq!(decoded.as_slice(), ec_pkcs8.as_slice());

    // 3. PKCS#8 encrypted export -> decrypt via seal, then import back.
    let enc_dest = dir.path().join("ec-enc.pem");
    let enc_pass = SecretText::new("enc-pass");
    client
        .export_key_or_cert(
            ec_meta.id,
            KeyOrCertExportFormat::Pkcs8EncryptedPem,
            Some(&enc_pass),
            &enc_dest,
        )
        .await
        .expect("export pkcs8 encrypted");
    let enc_bytes = std::fs::read(&enc_dest).expect("read enc");
    let dec = decrypt_pkcs8_encrypted_pem(&enc_bytes, b"enc-pass", false)
        .expect("decrypt exported pkcs8");
    assert_eq!(dec.as_slice(), ec_pkcs8.as_slice());

    let count_before = client.list_keys(false).await.expect("list").len();
    let imported = client
        .import_key_or_cert_bundle(
            "Web EC Copy",
            &enc_bytes,
            Some(KeyUsage::Tls),
            Some(SecretText::new("enc-pass")),
        )
        .await
        .expect("import encrypted pkcs8 pem");
    let imported_key = imported.key.expect("imported key");
    assert_eq!(imported_key.key_kind, Some(KeyKind::EcP256));
    assert_eq!(
        client.list_keys(false).await.expect("list").len(),
        count_before + 1
    );

    // Wrong passphrase: decrypt-before-mutate rollback leaves count unchanged.
    let wrong = client
        .import_key_or_cert_bundle(
            "Web EC Wrong",
            &enc_bytes,
            Some(KeyUsage::Tls),
            Some(SecretText::new("wrong-pass")),
        )
        .await;
    assert!(
        wrong.is_err(),
        "wrong passphrase import must fail: {wrong:?}"
    );
    assert_eq!(
        client.list_keys(false).await.expect("list").len(),
        count_before + 1
    );

    // 4. OpenSSH plain + encrypted export/import roundtrips.
    let ssh_plain_dest = dir.path().join("id_ed25519");
    client
        .export_key_or_cert(
            ssh_meta.id,
            KeyOrCertExportFormat::OpenSshPlainPem,
            None,
            &ssh_plain_dest,
        )
        .await
        .expect("export openssh plain");
    let ssh_plain_bytes = std::fs::read(&ssh_plain_dest).expect("read ssh plain");
    let dec_plain =
        decrypt_openssh_private_key(&ssh_plain_bytes, None, false).expect("decrypt openssh plain");
    assert_eq!(dec_plain.key_kind, KeyKind::Ed25519);
    let ssh_plain_imp = client
        .import_key_or_cert_bundle("SSH Plain Copy", &ssh_plain_bytes, None, None)
        .await
        .expect("import openssh plain");
    assert_eq!(
        ssh_plain_imp.key.expect("ssh plain key").key_kind,
        Some(KeyKind::Ed25519)
    );

    let ssh_enc_dest = dir.path().join("id_ed25519.enc");
    let ssh_pass = SecretText::new("openssh-pass");
    client
        .export_key_or_cert(
            ssh_meta.id,
            KeyOrCertExportFormat::OpenSshEncryptedPem,
            Some(&ssh_pass),
            &ssh_enc_dest,
        )
        .await
        .expect("export openssh encrypted");
    let ssh_enc_bytes = std::fs::read(&ssh_enc_dest).expect("read ssh enc");
    let dec_enc = decrypt_openssh_private_key(&ssh_enc_bytes, Some(b"openssh-pass"), false)
        .expect("decrypt openssh encrypted");
    assert_eq!(dec_enc.key_kind, KeyKind::Ed25519);
    let ssh_enc_imp = client
        .import_key_or_cert_bundle(
            "SSH Enc Copy",
            &ssh_enc_bytes,
            None,
            Some(SecretText::new("openssh-pass")),
        )
        .await
        .expect("import openssh encrypted");
    assert_eq!(
        ssh_enc_imp.key.expect("ssh enc key").key_kind,
        Some(KeyKind::Ed25519)
    );

    // SPKI public PEM is non-empty.
    let spki_dest = dir.path().join("spki.pem");
    client
        .export_key_or_cert(
            ec_meta.id,
            KeyOrCertExportFormat::SpkiPublicPem,
            None,
            &spki_dest,
        )
        .await
        .expect("export spki");
    let spki_text = std::fs::read_to_string(&spki_dest).expect("read spki");
    assert!(spki_text.contains("BEGIN PUBLIC KEY"));
    assert_ne!(spki_text.trim(), "");

    // 5. Standalone cert paired to the EC key, then PFX export/import into a fresh client.
    let cert_der = build_x509_cert_der(&ec_spki, "web.example.com", &[0x01, 0x23, 0x45]);
    let cert_meta = client
        .create_cert(CreateCertDto {
            id: None,
            name: "Web TLS Cert".to_owned(),
            description: None,
            encoding: CertEncoding::Der,
            fingerprint: None,
            subject: "CN=web.example.com".to_owned(),
            issuer: "CN=web.example.com".to_owned(),
            serial: "012345".to_owned(),
            not_before: "2026-01-01T00:00:00Z".to_owned(),
            not_after: "2036-01-01T00:00:00Z".to_owned(),
            key_id: Some(ec_meta.id),
            leaf: Some(Base64Bytes(cert_der.clone())),
            chain: Vec::new(),
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .expect("create cert");
    assert_eq!(cert_meta.key_id, Some(ec_meta.id));
    let cert_body = client.reveal_cert(cert_meta.id).await.expect("reveal cert");
    assert_eq!(cert_body.leaf, cert_der);
    assert_eq!(cert_body.encoding, CertEncoding::Der);

    let cert_pem_dest = dir.path().join("cert.pem");
    client
        .export_key_or_cert(
            cert_meta.id,
            KeyOrCertExportFormat::CertPem,
            None,
            &cert_pem_dest,
        )
        .await
        .expect("export cert pem");
    assert!(
        std::fs::read_to_string(&cert_pem_dest)
            .expect("read cert pem")
            .contains("BEGIN CERTIFICATE")
    );

    let pfx_dest = dir.path().join("out.pfx");
    let pfx_pass = SecretText::new("pfx-secret-passphrase");
    client
        .export_key_or_cert(
            cert_meta.id,
            KeyOrCertExportFormat::Pkcs12Pfx,
            Some(&pfx_pass),
            &pfx_dest,
        )
        .await
        .expect("export pfx via paired cert key");
    let pfx_bytes = std::fs::read(&pfx_dest).expect("read pfx");
    let reopened = open_pfx(&pfx_bytes, b"pfx-secret-passphrase", false).expect("open pfx");
    assert_eq!(reopened.leaf_cert_der.as_deref(), Some(cert_der.as_slice()));

    let fresh_path = dir.path().join("fresh.vgdb");
    let fresh = init_client(&fresh_path).await;
    let fresh_outcome = fresh
        .import_key_or_cert_bundle(
            "Imported PFX",
            &pfx_bytes,
            Some(KeyUsage::Tls),
            Some(SecretText::new("pfx-secret-passphrase")),
        )
        .await
        .expect("import pfx into fresh client");
    let fresh_key = fresh_outcome.key.expect("fresh imported key");
    let fresh_cert = fresh_outcome.certificate.expect("fresh imported cert");
    assert_eq!(fresh_cert.key_id, Some(fresh_key.id), "pairing preserved");

    // 6. Revoked key: reveal/export fail with KeyRevoked, meta stays readable.
    let revoke_meta = client
        .generate_and_store_key("Revoke Me", KeyKind::Ed25519, KeyUsage::Ssh, "")
        .await
        .expect("generate revoke-me key");
    client
        .revoke_key(revoke_meta.id, revoke_meta.row_version)
        .await
        .expect("revoke key");
    let reveal_err = client
        .reveal_key(revoke_meta.id)
        .await
        .expect_err("revoked reveal must fail");
    assert!(
        matches!(reveal_err, ClientError::KeyRevoked),
        "expected KeyRevoked, got {reveal_err:?}"
    );
    let export_err = client
        .export_key_or_cert(
            revoke_meta.id,
            KeyOrCertExportFormat::Pkcs8PlainPem,
            None,
            &dir.path().join("revoked.pem"),
        )
        .await
        .expect_err("revoked export must fail");
    assert!(
        matches!(export_err, ClientError::KeyRevoked),
        "expected KeyRevoked, got {export_err:?}"
    );
    let meta_after = client
        .get_key_meta(revoke_meta.id)
        .await
        .expect("meta after revoke");
    assert!(meta_after.revoked_at.is_some());
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used
)]
async fn fips_mode_rejects_non_fips_keygen_and_openssh_encrypted_export() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("fips.vgdb");
    let pass = SecretBytes::from_slice(b"correct horse battery staple");
    let client = LocalVaultClient::init_vgdb_with_options(
        &db_path,
        "fips-primary",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::Vgdb1Fips,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init FIPS vgdb");
    assert!(client.is_fips_mode());

    let err = client
        .generate_and_store_key("Disallowed Key", KeyKind::Ed25519, KeyUsage::Ssh, "")
        .await
        .expect_err("non-FIPS keygen must fail");
    assert!(
        matches!(err, ClientError::FipsDisallowed(_) | ClientError::Seal(_)),
        "expected FIPS error, got {err:?}"
    );

    let ec_meta = client
        .generate_and_store_key("FIPS EC", KeyKind::EcP256, KeyUsage::Ssh, "")
        .await
        .expect("FIPS EcP256 allowed");
    let fips_pass = SecretText::new("fips-pass");
    let err = client
        .export_key_or_cert(
            ec_meta.id,
            KeyOrCertExportFormat::OpenSshEncryptedPem,
            Some(&fips_pass),
            &dir.path().join("fips.key"),
        )
        .await
        .expect_err("OpenSshEncryptedPem must fail in FIPS mode");
    assert!(
        matches!(err, ClientError::FipsDisallowed(_) | ClientError::Seal(_)),
        "expected FIPS error, got {err:?}"
    );

    // Importing a non-FIPS Ed25519 PKCS#8 PEM bundle on a FIPS client fails
    // before mutating and adds no key row.
    let ed = into_unified(
        generate_key(KeyKind::Ed25519, KeyUsage::Ssh, "", false).expect("seal ed keygen"),
    );
    let ed_der = ed
        .private_key
        .as_ref()
        .expect("ed private")
        .expose()
        .to_vec();
    let ed_pem = encode_pkcs8_plain_pem(&ed_der, false).expect("encode ed pkcs8 pem");
    let count_before = client.list_keys(false).await.expect("list before").len();
    let imp = client
        .import_key_or_cert_bundle("Imported Ed25519", ed_pem.as_bytes(), None, None)
        .await;
    assert!(imp.is_err(), "FIPS import of Ed25519 must fail: {imp:?}");
    assert_eq!(
        client.list_keys(false).await.expect("list after").len(),
        count_before,
        "failed FIPS import must add no key row"
    );
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used
)]
async fn folder_path_cascade_and_full_version_history_parity() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("cascade-versions.vgdb");
    let client = init_client(&db_path).await;

    let group_a = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "Infra".to_owned(),
            slug: Some("infra".to_owned()),
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create Infra");
    let group_b = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: Some(group_a.id),
            name: "Edge".to_owned(),
            slug: Some("edge".to_owned()),
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create Edge");
    assert_eq!(group_b.full_prefix.as_str(), "infra/edge");

    let secret = client
        .create_secret(CreateSecretDto {
            group_id: Some(group_b.id),
            leaf_key: Some("api-token".to_owned()),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"tok-1"))),
            ..CreateSecretDto::default()
        })
        .await
        .expect("create secret in B");
    assert_eq!(
        secret_key_string(&client, secret.id).await,
        "infra/edge/api-token"
    );

    // Rename A slug via update_group -> B prefix cascades.
    let a_now = client.get_group(group_a.id).await.expect("get A");
    let _renamed_a = client
        .update_group(
            group_a.id,
            UpdateGroupDto {
                expected_row_version: a_now.row_version,
                slug: Some("platform".to_owned()),
                name: Some("Platform".to_owned()),
                ..UpdateGroupDto::default()
            },
        )
        .await
        .expect("rename A");
    assert_eq!(group_prefix(&client, group_b.id).await, "platform/edge");
    assert_eq!(
        secret_key_string(&client, secret.id).await,
        "platform/edge/api-token"
    );
    let by_key = client
        .get_secret_by_key(&SecretKey::parse("platform/edge/api-token").expect("parse key"))
        .await
        .expect("resolve by new key");
    assert_eq!(by_key.id, secret.id);
    let revealed = client
        .reveal_secret(secret.id)
        .await
        .expect("reveal after cascade");
    assert_eq!(revealed.value.expose(), b"tok-1");
    assert_eq!(
        client
            .list_secret_versions(secret.id)
            .await
            .expect("versions")
            .len(),
        1,
        "group cascade must not create versions"
    );

    // Version history: update twice, reveal v1, restore v1.
    let cur = client.get_secret(secret.id).await.expect("get secret v1");
    let v2 = client
        .update_secret(
            secret.id,
            UpdateSecretDto {
                expected_row_version: cur.row_version,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"tok-2"))),
                ..UpdateSecretDto::default()
            },
        )
        .await
        .expect("update to v2");
    let v3 = client
        .update_secret(
            secret.id,
            UpdateSecretDto {
                expected_row_version: v2.row_version,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"tok-3"))),
                ..UpdateSecretDto::default()
            },
        )
        .await
        .expect("update to v3");

    let versions = client
        .list_secret_versions(secret.id)
        .await
        .expect("list versions");
    let version_nums: Vec<u64> = versions.iter().map(|v| v.row_version).collect();
    assert!(
        version_nums.contains(&1),
        "versions {version_nums:?} missing v1"
    );
    assert!(
        version_nums.contains(&2),
        "versions {version_nums:?} missing v2"
    );

    let rev_v1 = client
        .reveal_secret_version(secret.id, 1)
        .await
        .expect("reveal v1");
    assert_eq!(rev_v1.value.expose(), b"tok-1");

    let current = client.get_secret(secret.id).await.expect("current");
    assert_eq!(current.row_version, v3.row_version);
    client
        .restore_secret_version(secret.id, 1, current.row_version)
        .await
        .expect("restore v1");
    let restored = client
        .reveal_secret(secret.id)
        .await
        .expect("reveal restored");
    assert_eq!(restored.value.expose(), b"tok-1");

    // Metadata rename without a version bump (leaf rename via address patch).
    let versions_before = client
        .list_secret_versions(secret.id)
        .await
        .expect("versions before metadata rename")
        .len();
    let cur = client.get_secret(secret.id).await.expect("current 2");
    let _seq = client
        .update_secret_metadata(
            secret.id,
            LocalSecretMetadataPatch {
                address: Some(SecretAddressWrite::ByGroup {
                    group_id: Some(group_b.id),
                    leaf_key: PathSegment::parse("api-token-renamed").expect("segment"),
                }),
                ..LocalSecretMetadataPatch::default()
            },
            cur.row_version,
        )
        .await
        .expect("metadata rename");
    assert_eq!(
        client
            .list_secret_versions(secret.id)
            .await
            .expect("versions after metadata rename")
            .len(),
        versions_before,
        "metadata rename must not bump version history"
    );
    assert_eq!(
        secret_key_string(&client, secret.id).await,
        "platform/edge/api-token-renamed"
    );

    // Move group B to root -> prefixes and secret key update.
    let b_now = client.get_group(group_b.id).await.expect("get B");
    client
        .move_group(group_b.id, None, b_now.row_version)
        .await
        .expect("move B to root");
    assert_eq!(group_prefix(&client, group_b.id).await, "edge");
    assert_eq!(
        secret_key_string(&client, secret.id).await,
        "edge/api-token-renamed"
    );
    let by_key_root = client
        .get_secret_by_key(&SecretKey::parse("edge/api-token-renamed").expect("parse key"))
        .await
        .expect("resolve after move");
    assert_eq!(by_key_root.id, secret.id);
    let revealed_after_move = client
        .reveal_secret(secret.id)
        .await
        .expect("reveal after move");
    assert_eq!(revealed_after_move.value.expose(), b"tok-1");
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used
)]
async fn low_fixes_x25519_pkcs8_import_expired_override_cascade_swap_and_passkey_restore() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("m2b-lows.vgdb");
    let client = init_client(&db_path).await;

    // X25519 PKCS#8 plain PEM import with an explicit Age hint.
    // (Generated as Pgp so the private material is canonical PKCS#8 DER;
    //  an Age-usage X25519 encodes its private key as an age identity string.)
    let x_u = into_unified(
        generate_key(KeyKind::X25519, KeyUsage::Pgp, "", false).expect("x25519 keygen"),
    );
    let x_der = x_u
        .private_key
        .as_ref()
        .expect("x private")
        .expose()
        .to_vec();
    let x_pem = encode_pkcs8_plain_pem(&x_der, false).expect("encode x25519 pkcs8 pem");

    let fresh_path = dir.path().join("x25519-fresh.vgdb");
    let fresh = init_client(&fresh_path).await;
    let outcome = fresh
        .import_key_or_cert_bundle(
            "Imported X25519",
            x_pem.as_bytes(),
            Some(KeyUsage::Age),
            None,
        )
        .await
        .expect("import x25519 pkcs8 with Age hint");
    let imported = outcome.key.expect("imported x25519 key");
    assert_eq!(imported.key_kind, Some(KeyKind::X25519));
    assert_eq!(imported.key_usage, KeyUsage::Age);

    // Also exercise the client-side export path: a Pgp-usage X25519 stored by
    // the client exports as PKCS#8 plain PEM and re-imports as Age.
    let stored_x = client
        .generate_and_store_key("Stored X25519", KeyKind::X25519, KeyUsage::Pgp, "")
        .await
        .expect("store x25519");
    let x_export = dir.path().join("x25519-export.pem");
    client
        .export_key_or_cert(
            stored_x.id,
            KeyOrCertExportFormat::Pkcs8PlainPem,
            None,
            &x_export,
        )
        .await
        .expect("export stored x25519 pkcs8 plain");
    let x_export_bytes = std::fs::read(&x_export).expect("read x export");
    let outcome2 = fresh
        .import_key_or_cert_bundle(
            "Imported X25519 Export",
            &x_export_bytes,
            Some(KeyUsage::Age),
            None,
        )
        .await
        .expect("import exported x25519 pkcs8 with Age hint");
    assert_eq!(outcome2.key.expect("key2").key_kind, Some(KeyKind::X25519));

    // Passkey custom field on a login secret: update to v2, restore v1.
    let pk_v1_json = r#"{"rp_id":"v1.example","alg":"ES256"}"#;
    let pk_v2_json = r#"{"rp_id":"v2.example","alg":"ES256"}"#;
    let passkey_field = |json: &str| SecretFieldDto {
        name: "passkey".to_owned(),
        label: Some("Passkey".to_owned()),
        type_hint: FieldTypeHint::Passkey,
        encrypted: true,
        value: Some(WireSecretText::from_str_slice(json)),
        ..SecretFieldDto::default()
    };

    let login = client
        .create_secret(CreateSecretDto {
            key: Some("auth/restore-pk".to_owned()),
            create_missing_groups: true,
            username: Some("alice".to_owned()),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"pw-v1"))),
            fields: vec![passkey_field(pk_v1_json)],
            ..CreateSecretDto::default()
        })
        .await
        .expect("create login with passkey field");
    let revealed1 = client.reveal_secret(login.id).await.expect("reveal v1");
    let pk1 = revealed1
        .fields
        .iter()
        .find(|f| f.field_key == "passkey")
        .expect("passkey field v1");
    assert_eq!(pk1.value.as_str(), pk_v1_json);

    let updated = client
        .update_secret(
            login.id,
            UpdateSecretDto {
                expected_row_version: login.row_version,
                fields: Some(vec![SecretFieldUpdateDto::Set(Box::new(passkey_field(
                    pk_v2_json,
                )))]),
                ..UpdateSecretDto::default()
            },
        )
        .await
        .expect("update passkey field to v2");
    let revealed2 = client.reveal_secret(login.id).await.expect("reveal v2");
    let pk2 = revealed2
        .fields
        .iter()
        .find(|f| f.field_key == "passkey")
        .expect("passkey field v2");
    assert_eq!(pk2.value.as_str(), pk_v2_json);

    client
        .restore_secret_version(login.id, 1, updated.row_version)
        .await
        .expect("restore passkey v1");
    let revealed3 = client
        .reveal_secret(login.id)
        .await
        .expect("reveal restored");
    let pk3 = revealed3
        .fields
        .iter()
        .find(|f| f.field_key == "passkey")
        .expect("passkey field restored");
    assert_eq!(pk3.value.as_str(), pk_v1_json);

    // Group swap-rename via a temporary slug intermediate.
    let alpha = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "Alpha".to_owned(),
            slug: Some("alpha".to_owned()),
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create Alpha");
    let beta = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "Beta".to_owned(),
            slug: Some("beta".to_owned()),
            icon_id: None,
            sort_order: 0,
        })
        .await
        .expect("create Beta");

    rename_group_slug(&client, alpha.id, "alpha-tmp").await;
    rename_group_slug(&client, beta.id, "alpha").await;
    rename_group_slug(&client, alpha.id, "beta").await;

    assert_eq!(group_prefix(&client, alpha.id).await, "beta");
    assert_eq!(group_prefix(&client, beta.id).await, "alpha");
}

// On macOS, /var is a system symlink; keep the TempDir alive while using its real root.
fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir()
    }
}
