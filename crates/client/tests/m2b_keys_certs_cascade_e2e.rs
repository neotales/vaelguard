//! End-to-end tests for Milestone 2B in `vaelguard-client`:
//! - Key generation (standard + FIPS guards, `INV-KEY-01` symmetric fingerprint zeroing, auto `-secret`)
//! - Atomic PFX / PKCS#8 PEM / OpenSSH / X.509 / age import & export (`ExplicitNew`, `LinkedSecretWithOverride`,
//!   decrypt-before-mutate rollback, `0600` permissions, revoked-key export block)
//! - Canonical folder rename/move path cascade & item rename/move with zero bogus version bump
//! - Full version history parity (`list_secret_versions`, `reveal_secret_version`, `restore_secret_version`)
//!   across `Secret`, `Login`, `Certificate`, and `Key`.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

use vaelguard_client::{
    ClientError, ImportPassphraseSource, InitVgdbOptions, KeyOrCertExportFormat, LocalVaultClient,
    VgdbContainerMode,
};
use vaelguard_core::{
    CertEncoding, CertificateBody, KeyBody, KeyBodyFormat, KeyKind, KeyUsage, KeyVisibility,
    LoginBody, Payload, SecretBody, SecretBytes, SecretField, SecretLinkKind, SecretText,
    StoreError, VaultKind,
};
use vaelguard_seal::{
    LocalFactorInput, LocalPasswordParams, create_pfx_with_iterations, decrypt_openssh_private_key,
    decrypt_pkcs8_encrypted_pem, encrypt_openssh_private_key_with_rounds,
    encrypt_pkcs8_pem_with_iterations, generate_key, open_pfx,
};

fn into_unified(kb: KeyBody) -> vaelguard_core::UnifiedKeyMaterial {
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
    // AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    let sig_alg = [
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    // Name: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String cn } } }
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x0c, cn.as_bytes());
    let mut atv = Vec::new();
    atv.extend_from_slice(&cn_oid);
    atv.extend_from_slice(&cn_val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    let name = der_tlv(0x30, &rdn);

    // Validity: 2026-01-01 to 2036-01-01 (UTCTime)
    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_tlv(0x17, b"260101000000Z"));
    validity_inner.extend_from_slice(&der_tlv(0x17, b"360101000000Z"));
    let validity = der_tlv(0x30, &validity_inner);

    let mut tbs_inner = Vec::new();
    // version [0] EXPLICIT INTEGER 2 (v3)
    tbs_inner.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    // serialNumber INTEGER
    tbs_inner.extend_from_slice(&der_tlv(0x02, serial_bytes));
    // signature AlgorithmIdentifier
    tbs_inner.extend_from_slice(&sig_alg);
    // issuer
    tbs_inner.extend_from_slice(&name);
    // validity
    tbs_inner.extend_from_slice(&validity);
    // subject
    tbs_inner.extend_from_slice(&name);
    // subjectPublicKeyInfo (already DER SEQUENCE)
    tbs_inner.extend_from_slice(spki_der);
    let tbs = der_tlv(0x30, &tbs_inner);

    // BIT STRING signatureValue: 0 unused bits + 64 zero bytes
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
#[allow(clippy::too_many_lines)]
async fn keygen_pfx_pem_openssh_import_export_and_rollback() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("m2b-keys.vgdb");
    let pass = SecretBytes::from_slice(b"correct horse battery staple");

    let client = LocalVaultClient::init_vgdb(
        &db_path,
        "primary",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init_vgdb");
    let vault = client
        .get_vault_by_slug("default")
        .await
        .expect("default vault");
    let grp = client
        .create_group(vault.id, None, "Infra", None, None)
        .await
        .expect("create Infra group");

    // 1. Keygen: Ed25519 with auto passphrase secret, X25519 (age), EcP256, Symmetric256.
    let key_pp = SecretText::new("ssh-passphrase-one");
    let (ssh_dto, ssh_pp_dto) = client
        .generate_and_store_key(
            vault.id,
            Some(grp.id),
            "Deploy SSH",
            KeyKind::Ed25519,
            KeyUsage::Ssh,
            "deploy@example",
            Some(&key_pp),
            vec!["prod".into()],
            Some("Deploy SSH key"),
        )
        .await
        .expect("generate Ed25519");
    let ssh_pp_dto = ssh_pp_dto.expect("auto-created SSH passphrase secret");
    assert_eq!(ssh_dto.key_usage, Some(KeyUsage::Ssh));
    assert_eq!(ssh_dto.key_kind, Some(KeyKind::Ed25519));
    assert_eq!(ssh_pp_dto.title.as_deref(), Some("Deploy SSH-secret"));
    let ssh_detail = client
        .get_secret(vault.id, ssh_dto.id)
        .await
        .expect("ssh detail");
    assert!(
        ssh_detail.links.iter().any(|l| {
            l.link_kind == SecretLinkKind::Passphrase
                && l.source_id == ssh_dto.id
                && l.target_id == ssh_pp_dto.id
        }),
        "expected Passphrase link on generated key: {:?}",
        ssh_detail.links
    );

    let (age_dto, age_pp) = client
        .generate_and_store_key(
            vault.id,
            Some(grp.id),
            "Backup Age",
            KeyKind::X25519,
            KeyUsage::Age,
            "",
            None,
            vec![],
            None,
        )
        .await
        .expect("generate age key");
    assert!(age_pp.is_none());
    assert_eq!(age_dto.key_usage, Some(KeyUsage::Age));
    assert_eq!(age_dto.key_kind, Some(KeyKind::X25519));

    let (sym_dto, _) = client
        .generate_and_store_key(
            vault.id,
            Some(grp.id),
            "Session AES",
            KeyKind::Symmetric256,
            KeyUsage::Symmetric,
            "",
            None,
            vec![],
            None,
        )
        .await
        .expect("generate symmetric-256");
    let sym_detail = client
        .get_secret(vault.id, sym_dto.id)
        .await
        .expect("sym detail");
    let sym_km = sym_detail.key_meta.expect("symmetric key_meta");
    assert_eq!(sym_detail.secret.key_kind, Some(KeyKind::Symmetric256));
    assert_eq!(
        sym_km.public_blob, None,
        "INV-KEY-01: no public_blob for symmetric"
    );
    assert_eq!(
        sym_km.fingerprint,
        "0".repeat(64),
        "INV-KEY-01: symmetric fingerprint must be all-zero"
    );

    // 2. Prepare PFX test bundle from generated EcP256 keypair + matching minimal X.509 cert.
    let gen_ec = into_unified(
        generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).expect("seal ec keygen"),
    );
    let ec_spki = gen_ec.public_key.as_deref().expect("spki");
    let ec_pkcs8 = gen_ec.private_key.as_ref().expect("pkcs8");
    let cert_der = build_x509_cert_der(ec_spki, "web.example.com", &[0x01, 0x23, 0x45]);
    let pfx_pw = b"pfx-secret-passphrase";
    let pfx_bytes =
        create_pfx_with_iterations(ec_pkcs8.expose(), &cert_der, &[], pfx_pw, 1_000, false)
            .expect("create test PFX");

    // 2a. Wrong password with ExplicitNew must fail and leave ZERO orphan `-secret`!
    let count_before = client
        .list_secrets(vault.id, None, true, None)
        .await
        .expect("list before")
        .len();
    let bad_pp = SecretText::new("wrong-password");
    let err = client
        .import_key_or_cert_bundle(
            vault.id,
            Some(grp.id),
            "Web TLS Cert",
            &pfx_bytes,
            Some(KeyUsage::Tls),
            ImportPassphraseSource::ExplicitNew { passphrase: bad_pp },
            vec![],
            None,
        )
        .await
        .expect_err("wrong PFX password must fail");
    assert!(
        matches!(err, ClientError::Seal(_)),
        "expected Seal error on bad PFX password, got {err:?}"
    );
    let count_after = client
        .list_secrets(vault.id, None, true, None)
        .await
        .expect("list after")
        .len();
    assert_eq!(
        count_before, count_after,
        "failed PFX import must leave zero orphans"
    );

    // 2b. Valid PFX import with ExplicitNew -> creates Cert + Key + `<title>-secret` + CertKey + Passphrase links.
    let pfx_out = client
        .import_key_or_cert_bundle(
            vault.id,
            Some(grp.id),
            "Web TLS Cert",
            &pfx_bytes,
            Some(KeyUsage::Tls),
            ImportPassphraseSource::ExplicitNew {
                passphrase: SecretText::new("pfx-secret-passphrase"),
            },
            vec!["tls".into()],
            Some("Prod web cert"),
        )
        .await
        .expect("import PFX with ExplicitNew");
    let tls_cert = pfx_out.certificate.expect("imported cert");
    let tls_key = pfx_out.key.expect("imported key");
    let tls_pp = pfx_out
        .passphrase_secret
        .expect("auto-created passphrase secret");
    assert_eq!(tls_pp.title.as_deref(), Some("Web TLS Cert-secret"));
    assert_eq!(tls_key.key_kind, Some(KeyKind::EcP256));
    assert_eq!(tls_key.key_usage, Some(KeyUsage::Tls));

    let cert_detail = client
        .get_secret(vault.id, tls_cert.id)
        .await
        .expect("cert detail");
    assert!(
        cert_detail.links.iter().any(|l| {
            l.link_kind == SecretLinkKind::CertKey
                && l.source_id == tls_cert.id
                && l.target_id == tls_key.id
        }),
        "expected CertKey link"
    );
    assert!(
        cert_detail.links.iter().any(|l| {
            l.link_kind == SecretLinkKind::Passphrase
                && l.source_id == tls_cert.id
                && l.target_id == tls_pp.id
        }),
        "expected Passphrase link on cert"
    );
    let key_detail = client
        .get_secret(vault.id, tls_key.id)
        .await
        .expect("key detail");
    assert!(
        key_detail.links.iter().any(|l| {
            l.link_kind == SecretLinkKind::Passphrase
                && l.source_id == tls_key.id
                && l.target_id == tls_pp.id
        }),
        "expected Passphrase link on key"
    );

    // Second PFX import with ExplicitNew and same entry title collision-suffixes `<title>-secret-2`.
    let pfx_out_2 = client
        .import_key_or_cert_bundle(
            vault.id,
            Some(grp.id),
            "Web TLS Cert",
            &pfx_bytes,
            None,
            ImportPassphraseSource::ExplicitNew {
                passphrase: SecretText::new("pfx-secret-passphrase"),
            },
            vec![],
            None,
        )
        .await
        .expect("second import PFX");
    let tls_pp_2 = pfx_out_2
        .passphrase_secret
        .expect("second passphrase secret");
    assert_eq!(tls_pp_2.title.as_deref(), Some("Web TLS Cert-secret-2"));

    // 2c. PFX import with LinkedSecretWithOverride: wrong override must NOT update linked secret version!
    let existing_pp_secret = client
        .create_secret_payload(
            vault.id,
            Some(grp.id),
            "infra/shared-pfx-pass",
            Some("Shared PFX Pass"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"stale-pass"))),
            None,
            None,
        )
        .await
        .expect("create stale passphrase secret");
    let bad_ovr = client
        .import_key_or_cert_bundle(
            vault.id,
            Some(grp.id),
            "Override PFX",
            &pfx_bytes,
            None,
            ImportPassphraseSource::LinkedSecretWithOverride {
                secret_id: existing_pp_secret.id,
                override_passphrase: SecretText::new("nope-wrong"),
            },
            vec![],
            None,
        )
        .await
        .expect_err("bad override must fail");
    assert!(matches!(bad_ovr, ClientError::Seal(_)));
    let pp_vers_before = client
        .list_secret_versions(vault.id, existing_pp_secret.id)
        .await
        .expect("list pp versions");
    assert_eq!(
        pp_vers_before.len(),
        1,
        "failed LinkedSecretWithOverride must NOT append a version to linked secret"
    );

    // Valid LinkedSecretWithOverride updates linked secret version to 2 and links new key/cert to it.
    let ovr_out = client
        .import_key_or_cert_bundle(
            vault.id,
            Some(grp.id),
            "Override PFX",
            &pfx_bytes,
            None,
            ImportPassphraseSource::LinkedSecretWithOverride {
                secret_id: existing_pp_secret.id,
                override_passphrase: SecretText::new("pfx-secret-passphrase"),
            },
            vec![],
            None,
        )
        .await
        .expect("valid LinkedSecretWithOverride");
    assert_eq!(
        ovr_out.linked_passphrase_secret_id,
        Some(existing_pp_secret.id)
    );
    let pp_vers_after = client
        .list_secret_versions(vault.id, existing_pp_secret.id)
        .await
        .expect("list pp versions after");
    assert_eq!(pp_vers_after.len(), 2);

    // 2d. Encrypted PKCS#8 PEM & OpenSSH private key import.
    let pkcs8_pem = encrypt_pkcs8_pem_with_iterations(ec_pkcs8.expose(), b"pem-pass", 1_000, false)
        .expect("encrypt pkcs8 pem");
    let pem_imp = client
        .import_key_or_cert_bundle(
            vault.id,
            Some(grp.id),
            "Imported PKCS8",
            pkcs8_pem.as_bytes(),
            Some(KeyUsage::Tls),
            ImportPassphraseSource::ExplicitNew {
                passphrase: SecretText::new("pem-pass"),
            },
            vec![],
            None,
        )
        .await
        .expect("import encrypted PKCS#8 PEM");
    assert_eq!(
        pem_imp.key.expect("pkcs8 key").key_kind,
        Some(KeyKind::EcP256)
    );

    let ed_key = into_unified(
        generate_key(KeyKind::Ed25519, KeyUsage::Ssh, "ci@example", false).expect("gen ed"),
    );
    let openssh_enc =
        encrypt_openssh_private_key_with_rounds(&ed_key, Some(b"openssh-pass"), 1, false)
            .expect("encrypt openssh");
    let ssh_imp = client
        .import_key_or_cert_bundle(
            vault.id,
            Some(grp.id),
            "Imported OpenSSH",
            openssh_enc.as_bytes(),
            None,
            ImportPassphraseSource::ExplicitNew {
                passphrase: SecretText::new("openssh-pass"),
            },
            vec![],
            None,
        )
        .await
        .expect("import encrypted OpenSSH");
    let ssh_imp_key = ssh_imp.key.expect("ssh imported key");
    assert_eq!(ssh_imp_key.key_kind, Some(KeyKind::Ed25519));

    // 3. Export tests: PFX (from linked CertKey + linked Passphrase), PKCS#8, OpenSSH, SPKI, Cert PEM/DER, age, 0600 perms.
    let pfx_dest = dir.path().join("out.pfx");
    client
        .export_key_or_cert(
            vault.id,
            tls_cert.id,
            KeyOrCertExportFormat::Pkcs12Pfx,
            None,
            &pfx_dest,
        )
        .await
        .expect("export PFX via linked CertKey & Passphrase");
    #[cfg(unix)]
    let mode = std::fs::metadata(&pfx_dest)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    #[cfg(unix)]
    assert_eq!(mode, 0o600, "exported key/bundle must be 0600");
    let re_pfx = open_pfx(
        &std::fs::read(&pfx_dest).expect("read pfx"),
        b"pfx-secret-passphrase",
        false,
    )
    .expect("re-parse exported PFX");
    assert_eq!(re_pfx.leaf_cert_der.as_deref(), Some(cert_der.as_slice()));

    let pkcs8_dest = dir.path().join("key-enc.pem");
    client
        .export_key_or_cert(
            vault.id,
            tls_key.id,
            KeyOrCertExportFormat::Pkcs8EncryptedPem,
            Some(&SecretText::new("override-export-pass")),
            &pkcs8_dest,
        )
        .await
        .expect("export encrypted PKCS#8 PEM");
    let dec_pkcs8 = decrypt_pkcs8_encrypted_pem(
        &std::fs::read(&pkcs8_dest).expect("read pkcs8"),
        b"override-export-pass",
        false,
    )
    .expect("decrypt exported PKCS#8 PEM");
    assert_eq!(dec_pkcs8.as_slice(), ec_pkcs8.expose());

    let ssh_enc_dest = dir.path().join("id_ed25519");
    client
        .export_key_or_cert(
            vault.id,
            ssh_dto.id,
            KeyOrCertExportFormat::OpenSshEncryptedPem,
            None,
            &ssh_enc_dest,
        )
        .await
        .expect("export encrypted OpenSSH using linked Passphrase");
    let dec_ssh = decrypt_openssh_private_key(
        &std::fs::read(&ssh_enc_dest).expect("read openssh"),
        Some(b"ssh-passphrase-one"),
        false,
    )
    .expect("decrypt exported OpenSSH");
    assert_eq!(dec_ssh.key_kind, KeyKind::Ed25519);

    let ssh_pub_dest = dir.path().join("id_ed25519.pub");
    client
        .export_key_or_cert(
            vault.id,
            ssh_dto.id,
            KeyOrCertExportFormat::OpenSshPublicLine,
            None,
            &ssh_pub_dest,
        )
        .await
        .expect("export OpenSSH pub line");
    assert!(
        std::fs::read_to_string(&ssh_pub_dest)
            .expect("read pub")
            .starts_with("ssh-ed25519 ")
    );

    let age_rec_dest = dir.path().join("age.pub");
    client
        .export_key_or_cert(
            vault.id,
            age_dto.id,
            KeyOrCertExportFormat::AgeRecipient,
            None,
            &age_rec_dest,
        )
        .await
        .expect("export age recipient");
    assert!(
        std::fs::read_to_string(&age_rec_dest)
            .expect("read age rec")
            .starts_with("age1")
    );

    let age_id_dest = dir.path().join("age.key");
    client
        .export_key_or_cert(
            vault.id,
            age_dto.id,
            KeyOrCertExportFormat::AgeIdentity,
            None,
            &age_id_dest,
        )
        .await
        .expect("export age identity");
    assert!(
        std::fs::read_to_string(&age_id_dest)
            .expect("read age id")
            .starts_with("AGE-SECRET-KEY-1")
    );

    let cert_pem_dest = dir.path().join("cert.pem");
    client
        .export_key_or_cert(
            vault.id,
            tls_cert.id,
            KeyOrCertExportFormat::CertPem,
            None,
            &cert_pem_dest,
        )
        .await
        .expect("export cert PEM");
    assert!(
        std::fs::read_to_string(&cert_pem_dest)
            .expect("read cert pem")
            .contains("BEGIN CERTIFICATE")
    );

    let cert_der_dest = dir.path().join("cert.der");
    client
        .export_key_or_cert(
            vault.id,
            tls_cert.id,
            KeyOrCertExportFormat::CertDer,
            None,
            &cert_der_dest,
        )
        .await
        .expect("export cert DER");
    assert_eq!(std::fs::read(&cert_der_dest).expect("read der"), cert_der);

    let spki_dest = dir.path().join("spki.pem");
    client
        .export_key_or_cert(
            vault.id,
            tls_key.id,
            KeyOrCertExportFormat::SpkiPublicPem,
            None,
            &spki_dest,
        )
        .await
        .expect("export SPKI PEM");
    assert!(
        std::fs::read_to_string(&spki_dest)
            .expect("read spki")
            .contains("BEGIN PUBLIC KEY")
    );

    // 4. Revoked key export MUST return ClientError::Store(StoreError::Revoked).
    let tls_key_meta = client
        .get_secret(vault.id, tls_key.id)
        .await
        .expect("tls key detail")
        .key_meta
        .expect("tls key meta");
    client
        .revoke_key_secret(vault.id, tls_key.id, tls_key_meta.row_version)
        .await
        .expect("revoke tls key");
    let rev_err = client
        .export_key_or_cert(
            vault.id,
            tls_key.id,
            KeyOrCertExportFormat::Pkcs8PlainPem,
            None,
            &dir.path().join("revoked.pem"),
        )
        .await
        .expect_err("revoked key export must fail");
    assert!(
        matches!(rev_err, ClientError::Store(StoreError::Revoked)),
        "expected StoreError::Revoked, got {rev_err:?}"
    );
    // Revoked key also blocks reveal_secret_version & restore_secret_version.
    let rev_ver_err = client
        .reveal_secret_version(vault.id, tls_key.id, 1)
        .await
        .expect_err("revoked key version reveal blocked");
    assert!(matches!(rev_ver_err, ClientError::KeyRevoked));
}

#[tokio::test]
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
    let vault = client
        .get_vault_by_slug("default")
        .await
        .expect("default vault");

    // Non-FIPS keygen disallowed.
    for (kind, usage) in [
        (KeyKind::Ed25519, KeyUsage::Ssh),
        (KeyKind::X25519, KeyUsage::Age),
    ] {
        let err = client
            .generate_and_store_key(
                vault.id,
                None,
                "Disallowed Key",
                kind,
                usage,
                "",
                None,
                vec![],
                None,
            )
            .await
            .expect_err("non-FIPS keygen must fail");
        assert!(
            matches!(err, ClientError::Seal(_) | ClientError::FipsDisallowed(_)),
            "expected FIPS error for {kind:?}, got {err:?}"
        );
    }

    // FIPS EC P-256 allowed, and OpenSshEncryptedPem export blocked by FIPS guard.
    let (ec_dto, _) = client
        .generate_and_store_key(
            vault.id,
            None,
            "FIPS EC",
            KeyKind::EcP256,
            KeyUsage::Ssh,
            "",
            Some(&SecretText::new("fips-pass")),
            vec![],
            None,
        )
        .await
        .expect("FIPS EcP256 allowed");
    let err = client
        .export_key_or_cert(
            vault.id,
            ec_dto.id,
            KeyOrCertExportFormat::OpenSshEncryptedPem,
            None,
            &dir.path().join("fips.key"),
        )
        .await
        .expect_err("OpenSshEncryptedPem must fail in FIPS mode");
    assert!(matches!(
        err,
        ClientError::FipsDisallowed(_) | ClientError::Seal(_)
    ));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn folder_path_cascade_and_full_version_history_parity() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("cascade-versions.vgdb");
    let pass = SecretBytes::from_slice(b"correct horse battery staple");

    let client = LocalVaultClient::init_vgdb(
        &db_path,
        "primary",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init_vgdb");
    let vault = client
        .create_vault("ops", "Ops Vault", None, VaultKind::Personal)
        .await
        .expect("create Ops vault");

    // 1. Folder cascade: Infra -> Edge, holding active secret, trashed secret, and revoked key.
    let infra = client
        .create_group(vault.id, None, "Infra", None, None)
        .await
        .expect("create Infra");
    let edge = client
        .create_group(vault.id, Some(infra.id), "Edge", None, None)
        .await
        .expect("create Edge");
    let staging = client
        .create_group(vault.id, None, "Staging", None, None)
        .await
        .expect("create Staging");

    let active_sec = client
        .create_secret_payload(
            vault.id,
            Some(edge.id),
            "infra/edge/api-token",
            Some("API Token"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"tok-1"))),
            None,
            None,
        )
        .await
        .expect("active sec");
    let trashed_sec = client
        .create_secret_payload(
            vault.id,
            Some(edge.id),
            "infra/edge/old-token",
            Some("Old Token"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"old-1"))),
            None,
            None,
        )
        .await
        .expect("trashed sec");
    client
        .trash_secret(vault.id, trashed_sec.id, trashed_sec.row_version)
        .await
        .expect("trash old token");
    let (rev_key_dto, _) = client
        .generate_and_store_key(
            vault.id,
            Some(edge.id),
            "Revoked Edge Key",
            KeyKind::Ed25519,
            KeyUsage::Ssh,
            "",
            None,
            vec![],
            None,
        )
        .await
        .expect("generate edge key");
    let rev_key_meta = client
        .get_secret(vault.id, rev_key_dto.id)
        .await
        .expect("rev key detail")
        .key_meta
        .expect("meta");
    client
        .revoke_key_secret(vault.id, rev_key_dto.id, rev_key_meta.row_version)
        .await
        .expect("revoke edge key");

    // Rename & move `Infra` under `Staging` -> canonical path prefix becomes `staging/platform/...`
    client
        .rename_or_move_folder(
            vault.id,
            infra.id,
            Some(staging.id),
            "Platform",
            None,
            Some("Renamed platform"),
            infra.row_version,
        )
        .await
        .expect("rename_or_move_folder");

    let active_after = client
        .get_secret(vault.id, active_sec.id)
        .await
        .expect("active after");
    assert_eq!(active_after.secret.path, "staging/platform/edge/api-token");
    assert_eq!(
        client
            .list_secret_versions(vault.id, active_sec.id)
            .await
            .expect("versions")
            .len(),
        1,
        "folder cascade must NOT create new version rows"
    );

    let trashed_after = client
        .get_secret(vault.id, trashed_sec.id)
        .await
        .expect("trashed after");
    assert_eq!(trashed_after.secret.path, "staging/platform/edge/old-token");

    let rev_after = client
        .get_secret(vault.id, rev_key_dto.id)
        .await
        .expect("rev key after");
    assert_eq!(
        rev_after.secret.path,
        "staging/platform/edge/revoked-edge-key"
    );

    // `move_or_rename_secret`: canonical path + collision suffix without version bump.
    let collider = client
        .create_secret_payload(
            vault.id,
            Some(staging.id),
            "staging/api-token",
            Some("API Token"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"tok-other"))),
            None,
            None,
        )
        .await
        .expect("collider");
    let _ = collider;
    let moved = client
        .move_or_rename_secret(
            vault.id,
            active_sec.id,
            Some(staging.id),
            "API Token",
            active_after.secret.row_version,
        )
        .await
        .expect("move_or_rename_secret");
    assert_eq!(moved.path, "staging/api-token-2");
    assert_eq!(moved.current_version_num, 1);

    // 2. Full Version History parity across Secret, Login, Certificate, and Key.
    // 2a. Secret (v3 extended with urls/notes)
    let sec_v1 = client
        .create_secret_payload(
            vault.id,
            None,
            "secrets/db-cred",
            Some("DB Cred"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Extended {
                inner: Box::new(Payload::Secret(SecretBody::KvFields(vec![SecretField {
                    name: "token".into(),
                    value: SecretBytes::from_slice(b"v1-secret"),
                }]))),
                custom_fields: vec![],
                hotp: None,
                urls: vec![SecretText::new("https://v1.db.internal")],
                notes: SecretBytes::from_slice(b"note-v1"),
            },
            None,
            None,
        )
        .await
        .expect("create secret v1");
    let sec_v2 = client
        .update_secret_payload(
            vault.id,
            sec_v1.id,
            None,
            "secrets/db-cred",
            Some("DB Cred"),
            vec![],
            None,
            Payload::Extended {
                inner: Box::new(Payload::Secret(SecretBody::KvFields(vec![SecretField {
                    name: "token".into(),
                    value: SecretBytes::from_slice(b"v2-secret"),
                }]))),
                custom_fields: vec![],
                hotp: None,
                urls: vec![SecretText::new("https://v2.db.internal")],
                notes: SecretBytes::from_slice(b"note-v2"),
            },
            None,
            None,
            sec_v1.row_version,
        )
        .await
        .expect("update secret v2");
    let rev_sec_1 = client
        .reveal_secret_version(vault.id, sec_v1.id, 1)
        .await
        .expect("reveal secret v1");
    match rev_sec_1 {
        Payload::Extended { inner, notes, .. } => {
            assert_eq!(notes.expose(), b"note-v1");
            match *inner {
                Payload::Secret(SecretBody::KvFields(f)) => {
                    assert_eq!(f[0].value.expose(), b"v1-secret");
                }
                other => panic!("unexpected inner: {other:?}"),
            }
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    let restored_sec = client
        .restore_secret_version(vault.id, sec_v1.id, 1, sec_v2.row_version)
        .await
        .expect("restore secret v1");
    assert_eq!(restored_sec.current_version_num, 3);
    let latest_sec = client
        .reveal_secret_payload(vault.id, sec_v1.id, None)
        .await
        .expect("latest");
    match latest_sec {
        Payload::Extended { notes, .. } => assert_eq!(notes.expose(), b"note-v1"),
        other => panic!("unexpected latest: {other:?}"),
    }

    // 2b. Login (verifies `vault_login_index` updates when restoring older version)
    let login_v1 = client
        .create_secret_payload(
            vault.id,
            None,
            "logins/portal",
            Some("Portal"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Login(LoginBody {
                username: SecretBytes::from_slice(b"alice-v1"),
                password: SecretBytes::from_slice(b"pw-v1"),
                totp: None,
                urls: vec![SecretText::new("https://v1.portal.example")],
                recovery_codes: vec![],
                custom_fields: vec![],
                notes: SecretBytes::from_slice(b""),
            }),
            None,
            None,
        )
        .await
        .expect("create login v1");
    let login_v2 = client
        .update_secret_payload(
            vault.id,
            login_v1.id,
            None,
            "logins/portal",
            Some("Portal"),
            vec![],
            None,
            Payload::Login(LoginBody {
                username: SecretBytes::from_slice(b"alice-v2"),
                password: SecretBytes::from_slice(b"pw-v2"),
                totp: None,
                urls: vec![SecretText::new("https://v2.portal.example")],
                recovery_codes: vec![],
                custom_fields: vec![],
                notes: SecretBytes::from_slice(b""),
            }),
            None,
            None,
            login_v1.row_version,
        )
        .await
        .expect("update login v2");
    let rev_login_1 = client
        .reveal_secret_version(vault.id, login_v1.id, 1)
        .await
        .expect("reveal login v1");
    match rev_login_1 {
        Payload::Login(lb) => {
            assert_eq!(lb.username.expose(), b"alice-v1");
            assert_eq!(lb.urls[0].as_str(), "https://v1.portal.example");
        }
        other => panic!("expected Login, got {other:?}"),
    }
    let restored_login = client
        .restore_secret_version(vault.id, login_v1.id, 1, login_v2.row_version)
        .await
        .expect("restore login v1");
    assert_eq!(restored_login.current_version_num, 3);
    let latest_login = client
        .reveal_secret_payload(vault.id, login_v1.id, None)
        .await
        .expect("latest login");
    match latest_login {
        Payload::Login(lb) => {
            assert_eq!(lb.username.expose(), b"alice-v1");
            assert_eq!(lb.password.expose(), b"pw-v1");
            assert_eq!(lb.urls[0].as_str(), "https://v1.portal.example");
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // 2c. Certificate (verifies `vault_cert_meta` updates when restoring older version)
    let k1 = into_unified(generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).expect("k1"));
    let k2 = into_unified(generate_key(KeyKind::EcP384, KeyUsage::Tls, "", false).expect("k2"));
    let c1_der = build_x509_cert_der(k1.public_key.as_deref().unwrap(), "one.example", &[0x01]);
    let c2_der = build_x509_cert_der(k2.public_key.as_deref().unwrap(), "two.example", &[0x02]);
    let cert_v1 = client
        .create_secret_payload(
            vault.id,
            None,
            "certs/service",
            Some("Service Cert"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Certificate(CertificateBody {
                encoding: CertEncoding::Der,
                leaf: c1_der,
                chain: vec![],
            }),
            None,
            None,
        )
        .await
        .expect("cert v1");
    let cert_v2 = client
        .update_secret_payload(
            vault.id,
            cert_v1.id,
            None,
            "certs/service",
            Some("Service Cert"),
            vec![],
            None,
            Payload::Certificate(CertificateBody {
                encoding: CertEncoding::Der,
                leaf: c2_der,
                chain: vec![],
            }),
            None,
            None,
            cert_v1.row_version,
        )
        .await
        .expect("cert v2");
    assert!(
        client
            .get_secret(vault.id, cert_v1.id)
            .await
            .expect("cert detail v2")
            .cert_meta
            .expect("meta")
            .subject
            .contains("two.example")
    );
    client
        .restore_secret_version(vault.id, cert_v1.id, 1, cert_v2.row_version)
        .await
        .expect("restore cert v1");
    assert!(
        client
            .get_secret(vault.id, cert_v1.id)
            .await
            .expect("cert detail v3")
            .cert_meta
            .expect("meta")
            .subject
            .contains("one.example")
    );

    // 2d. Key (verifies `vault_key_meta` `key_kind` and `fingerprint` update when restoring older version)
    let key_v1 = client
        .create_secret_payload(
            vault.id,
            None,
            "keys/rotate-me",
            Some("Rotate Me"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Tls,
                visibility: KeyVisibility::Private,
                algorithm: k1.key_kind.as_str().into(),
                format: KeyBodyFormat::Unified(k1),
            }),
            None,
            None,
        )
        .await
        .expect("key v1");
    let key_v1_fp = client
        .get_secret(vault.id, key_v1.id)
        .await
        .expect("k1 detail")
        .key_meta
        .expect("meta")
        .fingerprint;
    let key_v2 = client
        .update_secret_payload(
            vault.id,
            key_v1.id,
            None,
            "keys/rotate-me",
            Some("Rotate Me"),
            vec![],
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Tls,
                visibility: KeyVisibility::Private,
                algorithm: k2.key_kind.as_str().into(),
                format: KeyBodyFormat::Unified(k2),
            }),
            None,
            None,
            key_v1.row_version,
        )
        .await
        .expect("key v2");
    let key_v2_detail = client
        .get_secret(vault.id, key_v1.id)
        .await
        .expect("k2 detail");
    assert_eq!(key_v2_detail.secret.key_kind, Some(KeyKind::EcP384));

    let restored_key = client
        .restore_secret_version(vault.id, key_v1.id, 1, key_v2.row_version)
        .await
        .expect("restore key v1");
    assert_eq!(restored_key.key_kind, Some(KeyKind::EcP256));
    let key_v3_fp = client
        .get_secret(vault.id, key_v1.id)
        .await
        .expect("k3 detail")
        .key_meta
        .expect("meta")
        .fingerprint;
    assert_eq!(key_v3_fp, key_v1_fp);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn low_fixes_x25519_pkcs8_import_expired_override_cascade_swap_and_passkey_restore() {
    use ed25519_dalek::SigningKey;
    use vaelguard_core::{KeyBytes, PasskeyAlg, PasskeyBody, Timestamp};
    use vaelguard_seal::encode_pkcs8_plain_pem;

    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("m2b-lows.vgdb");
    let pass = SecretBytes::from_slice(b"correct horse battery staple");

    let client = LocalVaultClient::init_vgdb(
        &db_path,
        "primary",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init_vgdb");
    let vault = client
        .get_vault_by_slug("default")
        .await
        .expect("default vault");

    // LOW-03: X25519 PKCS#8 plain PEM import succeeds (both default Pgp and explicit Age).
    let x25519_u =
        into_unified(generate_key(KeyKind::X25519, KeyUsage::Pgp, "", false).expect("x25519"));
    let x25519_pem = encode_pkcs8_plain_pem(x25519_u.private_key.as_ref().unwrap().expose(), false)
        .expect("encode x25519 pkcs8 pem");
    let out_x_pgp = client
        .import_key_or_cert_bundle(
            vault.id,
            None,
            "Imported X25519 PGP",
            x25519_pem.as_bytes(),
            None,
            ImportPassphraseSource::None,
            vec![],
            None,
        )
        .await
        .expect("LOW-03: X25519 PKCS#8 import with default usage succeeds");
    let x_pgp = out_x_pgp.key.expect("key imported");
    assert_eq!(x_pgp.key_usage, Some(KeyUsage::Pgp));
    assert_eq!(x_pgp.key_kind, Some(KeyKind::X25519));

    let out_x_age = client
        .import_key_or_cert_bundle(
            vault.id,
            None,
            "Imported X25519 Age",
            x25519_pem.as_bytes(),
            Some(KeyUsage::Age),
            ImportPassphraseSource::None,
            vec![],
            None,
        )
        .await
        .expect("LOW-03: X25519 PKCS#8 import as Age succeeds");
    assert_eq!(out_x_age.key.expect("age").key_usage, Some(KeyUsage::Age));

    // LOW-05: LinkedSecretWithOverride rejects expired passphrase secrets.
    let expired_pp = client
        .create_secret_payload(
            vault.id,
            None,
            "secrets/expired-pp",
            Some("Expired Passphrase"),
            vec![],
            None,
            None,
            false,
            Some(Timestamp::from_unix_timestamp(1_000_000_000).expect("past ts")),
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"old-pass"))),
            None,
            None,
        )
        .await
        .expect("create expired pp");
    let p256_u =
        into_unified(generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).expect("p256"));
    let enc_p256_pem = encrypt_pkcs8_pem_with_iterations(
        p256_u.private_key.as_ref().unwrap().expose(),
        b"override-pass",
        10,
        false,
    )
    .expect("enc p256");
    let exp_err = client
        .import_key_or_cert_bundle(
            vault.id,
            None,
            "Should Fail Expired PP",
            enc_p256_pem.as_bytes(),
            Some(KeyUsage::Tls),
            ImportPassphraseSource::LinkedSecretWithOverride {
                secret_id: expired_pp.id,
                override_passphrase: SecretText::new("override-pass"),
            },
            vec![],
            None,
        )
        .await
        .expect_err("LOW-05: expired passphrase secret must be rejected");
    assert!(matches!(exp_err, ClientError::Conflict));

    // LOW-06: Same-slug folder cascade with shifted `-2` path succeeds atomically.
    let folder = client
        .create_group(vault.id, None, "SwapFolder", None, None)
        .await
        .expect("create SwapFolder");
    let item_first = client
        .create_secret_payload(
            vault.id,
            Some(folder.id),
            "swapfolder/doc",
            Some("Doc"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"first"))),
            None,
            None,
        )
        .await
        .expect("item first");
    let item_second = client
        .create_secret_payload(
            vault.id,
            Some(folder.id),
            "swapfolder/doc-2",
            Some("Doc"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"second"))),
            None,
            None,
        )
        .await
        .expect("item second");
    // Swap their paths via move_or_rename_secret so the older item holds `-2` and the newer holds `doc`,
    // then rename the folder to trigger a same-slug cascade path swap!
    let item_first_tmp = client
        .move_or_rename_secret(
            vault.id,
            item_first.id,
            Some(folder.id),
            "Doc-Tmp",
            item_first.row_version,
        )
        .await
        .expect("move first to tmp");
    let item_second_main = client
        .move_or_rename_secret(
            vault.id,
            item_second.id,
            Some(folder.id),
            "Doc",
            item_second.row_version,
        )
        .await
        .expect("move second to Doc");
    let _item_first_two = client
        .move_or_rename_secret(
            vault.id,
            item_first.id,
            Some(folder.id),
            "Doc",
            item_first_tmp.row_version,
        )
        .await
        .expect("move first to Doc-2");
    assert_eq!(item_second_main.path.as_str(), "swapfolder/doc");
    let sync_seq = client
        .rename_or_move_folder(
            vault.id,
            folder.id,
            None,
            "SwapFolder",
            None,
            None,
            folder.row_version,
        )
        .await
        .expect("LOW-06: same-slug cascade path swap must not hit UNIQUE conflict");
    assert!(sync_seq > 0);

    // LOW-01: Passkey create/update/restore atomically keeps vault_passkey_index synced.
    let pk_seed_1 = [0x51u8; 32];
    let pk_pub_1 = SigningKey::from_bytes(&pk_seed_1)
        .verifying_key()
        .to_bytes()
        .to_vec();
    let pk_v1 = client
        .create_passkey(
            vault.id,
            None,
            "auth/restore-pk",
            Some("Restore Passkey"),
            PasskeyBody {
                rp_id: SecretText::new("v1.rp.example"),
                rp_name: SecretText::new("V1 RP"),
                user_name: SecretText::new("alice"),
                user_handle: SecretBytes::from_slice(b"u1"),
                credential_id: SecretBytes::from_slice(b"cred-v1"),
                alg: PasskeyAlg::Ed25519,
                private_key: KeyBytes::new(pk_seed_1),
                public_key: pk_pub_1,
                sign_count: 0,
                backup_eligible: false,
                backup_state: false,
                custom_fields: vec![],
            },
        )
        .await
        .expect("create passkey v1");
    let pk_seed_2 = [0x52u8; 32];
    let pk_pub_2 = SigningKey::from_bytes(&pk_seed_2)
        .verifying_key()
        .to_bytes()
        .to_vec();
    let pk_v2 = client
        .update_secret_payload(
            vault.id,
            pk_v1.id,
            None,
            "auth/restore-pk",
            Some("Restore Passkey"),
            vec![],
            None,
            Payload::Passkey(PasskeyBody {
                rp_id: SecretText::new("v2.rp.example"),
                rp_name: SecretText::new("V2 RP"),
                user_name: SecretText::new("alice"),
                user_handle: SecretBytes::from_slice(b"u1"),
                credential_id: SecretBytes::from_slice(b"cred-v2"),
                alg: PasskeyAlg::Ed25519,
                private_key: KeyBytes::new(pk_seed_2),
                public_key: pk_pub_2,
                sign_count: 1,
                backup_eligible: false,
                backup_state: false,
                custom_fields: vec![],
            }),
            None,
            None,
            pk_v1.row_version,
        )
        .await
        .expect("update passkey v2");
    assert_eq!(
        client
            .list_passkeys_by_rp(vault.id, "v2.rp.example")
            .await
            .expect("lookup v2")
            .len(),
        1
    );
    let pk_v3 = client
        .restore_secret_version(vault.id, pk_v1.id, 1, pk_v2.row_version)
        .await
        .expect("restore passkey v1");
    assert_eq!(pk_v3.current_version_num, 3);
    assert_eq!(
        client
            .list_passkeys_by_rp(vault.id, "v1.rp.example")
            .await
            .expect("lookup restored v1")
            .len(),
        1
    );

    // LOW-02: Export into a newly created nested directory verifies 0700 parent + 0600 file.
    let nested_export = dir.path().join("nested_exports/p256.pem");
    let (p256_dto, _) = client
        .generate_and_store_key(
            vault.id,
            None,
            "Export P256",
            KeyKind::EcP256,
            KeyUsage::Tls,
            "",
            None,
            vec![],
            None,
        )
        .await
        .expect("gen p256");
    client
        .export_key_or_cert(
            vault.id,
            p256_dto.id,
            KeyOrCertExportFormat::Pkcs8PlainPem,
            None,
            &nested_export,
        )
        .await
        .expect("LOW-02 export to nested dir");
    #[cfg(unix)]
    assert_eq!(
        std::fs::symlink_metadata(&nested_export)
            .expect("stat file")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    #[cfg(unix)]
    assert_eq!(
        std::fs::symlink_metadata(nested_export.parent().unwrap())
            .expect("stat parent")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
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
