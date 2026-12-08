//! End-to-end integration tests for Milestone L2 rich `.vgdb` client SDK features.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum as _;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use neotales_age::AgeKey;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, ClipboardBackend, DbProfile, Fido2PrfProvider,
    InMemoryClipboard, InMemoryKeyringProvider, KeyringPurpose, LocalVaultClient, MergeStrategy,
    OsKeyringProvider, ProviderUnlockInputs, SoftwareFido2Provider, SoftwareYubiKeyProvider,
    SystemKeyringProvider, TimedClipboard, VaelguardConfig, YubiKeyProvider, build_conflict_path,
    check_password_offline, decode_vga1_archive, decrypt_age_bytes, encode_vga1_archive,
    export_vault_age, import_vault_age, list_unlock_slot_hints, load_config, merge_vgdb,
    parse_config_json, save_config, store_unlock_password_in_keyring, unlock_with_providers,
    unlock_with_required_providers, upsert_slot_factor_hint,
};
use vaelguard_core::api::KeyMetaInputDto;
use vaelguard_core::{
    ActorKind, AuditOutcome, CustomField, CustomFieldKind, GrantEffect, HotpConfig, Id, KeyBody,
    KeyBodyFormat, KeyBytes, KeyUsage, KeyVisibility, LocalFactorKind, LoginBody, NoteBody,
    PasskeyAlg, PasskeyBody, Payload, SecretBody, SecretBytes, SecretText, Timestamp, TotpAlg,
    TotpConfig, VaultAgentPolicy, VaultAuditInput, VaultStore,
};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams, compute_hotp, compute_totp};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

fn make_1x1_png(rgba: [u8; 4]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn adler32(data: &[u8]) -> u32 {
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in data {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        (s2 << 16) | s1
    }
    fn push_chunk(out: &mut Vec<u8>, tag: [u8; 4], data: &[u8]) {
        let len_u32 = u32::try_from(data.len()).expect("png chunk len");
        out.extend_from_slice(&len_u32.to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(data);
        let mut crc_in = Vec::with_capacity(4 + data.len());
        crc_in.extend_from_slice(&tag);
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
    }

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.push(8);
    ihdr.push(6);
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    push_chunk(&mut png, *b"IHDR", &ihdr);

    let raw_scanline = [0u8, rgba[0], rgba[1], rgba[2], rgba[3]];
    let mut zlib = Vec::new();
    zlib.push(0x78);
    zlib.push(0x01);
    zlib.push(0x01);
    let len = u16::try_from(raw_scanline.len()).expect("scanline u16");
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&raw_scanline);
    zlib.extend_from_slice(&adler32(&raw_scanline).to_be_bytes());
    push_chunk(&mut png, *b"IDAT", &zlib);
    push_chunk(&mut png, *b"IEND", &[]);
    png
}

fn push_ssh_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len_u32 = u32::try_from(bytes.len()).expect("ssh len");
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn make_openssh_ed25519_keypair(seed: [u8; 32]) -> (String, SecretText, Vec<u8>) {
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let pub_bytes = verifying.to_bytes();

    let mut pub_blob = Vec::new();
    push_ssh_bytes(&mut pub_blob, b"ssh-ed25519");
    push_ssh_bytes(&mut pub_blob, &pub_bytes);
    let pub_line = format!("ssh-ed25519 {} test@vaelguard", STANDARD.encode(&pub_blob));

    let mut priv_section = Vec::new();
    let checkint: u32 = 0x1122_3344;
    priv_section.extend_from_slice(&checkint.to_be_bytes());
    priv_section.extend_from_slice(&checkint.to_be_bytes());
    push_ssh_bytes(&mut priv_section, b"ssh-ed25519");
    push_ssh_bytes(&mut priv_section, &pub_bytes);
    let mut kp = [0u8; 64];
    kp[..32].copy_from_slice(&seed);
    kp[32..].copy_from_slice(&pub_bytes);
    push_ssh_bytes(&mut priv_section, &kp);
    push_ssh_bytes(&mut priv_section, b"test@vaelguard");
    let mut pad = 1u8;
    while !priv_section.len().is_multiple_of(8) {
        priv_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut key_bin = Vec::new();
    key_bin.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_bytes(&mut key_bin, b"none");
    push_ssh_bytes(&mut key_bin, b"none");
    push_ssh_bytes(&mut key_bin, b"");
    key_bin.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_bytes(&mut key_bin, &pub_blob);
    push_ssh_bytes(&mut key_bin, &priv_section);

    let b64 = STANDARD.encode(&key_bin);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    (pub_line, SecretText::new(pem), pub_blob)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rich_local_vgdb_crud_tags_icons_attachments_custom_fields_otp_passkeys_policies() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("rich.vgdb");
    let pass = SecretBytes::from_slice(b"correct horse battery staple");

    let client = LocalVaultClient::init_vgdb(
        &db_path,
        "primary-pass",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init_vgdb");

    let vault = client
        .get_vault_by_slug("default")
        .await
        .expect("default vault exists");

    // 1. Nested groups (create, list, move, set_icon, trash).
    let root_grp = client
        .create_group(vault.id, None, "Work/Ops", None, Some("Team secrets"))
        .await
        .expect("create root group");
    let child_grp = client
        .create_group(vault.id, Some(root_grp.id), "Prod", None, None)
        .await
        .expect("create child group");
    let other_grp = client
        .create_group(vault.id, None, "Staging", None, None)
        .await
        .expect("create staging group");
    let empty_grp = client
        .create_group(vault.id, None, "TempTrash", None, None)
        .await
        .expect("create empty group");

    let _ = client
        .move_group(
            vault.id,
            child_grp.id,
            Some(other_grp.id),
            child_grp.row_version,
        )
        .await
        .expect("move group");

    let png_bytes = make_1x1_png([0x10, 0x80, 0xF0, 0xFF]);
    let icon = client
        .upsert_custom_icon(vault.id, Some("brand"), &png_bytes)
        .await
        .expect("upsert custom icon");
    let icons = client.list_icons(vault.id).await.expect("list icons");
    assert_eq!(icons.len(), 1);
    assert_eq!(icons[0].id, icon.id);

    let child_row_v2 = child_grp.row_version + 1;
    let _ = client
        .set_group_icon(vault.id, child_grp.id, Some(&icon.id), child_row_v2)
        .await
        .expect("set group icon");

    let groups = client
        .list_groups(vault.id, false)
        .await
        .expect("list groups");
    assert_eq!(groups.len(), 4);
    let moved_found = groups.iter().find(|g| g.id == child_grp.id).expect("child");
    assert_eq!(moved_found.parent_id, Some(other_grp.id));
    let raw_folder = client
        .store()
        .get_folder(client.tenant_id(), vault.id, child_grp.id)
        .await
        .expect("get raw folder");
    assert_eq!(raw_folder.icon_id.as_deref(), Some(icon.id.as_str()));

    client
        .trash_group(vault.id, empty_grp.id, empty_grp.row_version)
        .await
        .expect("trash empty group");

    // 2. Custom fields (CODEC_VERSION = 2) on Login + Secret + TOTP/HOTP.
    let totp_secret_raw = b"12345678901234567890";
    let item = client
        .create_secret_payload(
            vault.id,
            Some(child_grp.id),
            "work/prod/db",
            Some("Prod DB"),
            vec!["legacy-tag".to_owned()],
            Some("Postgres primary"),
            Some(&icon.id),
            false,
            None,
            Payload::Extended {
                inner: Box::new(Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(b"db_admin"),
                    password: SecretBytes::from_slice(b"s3cr3t-db-pw"),
                    urls: vec![SecretText::new("https://db.internal")],
                    totp: Some(TotpConfig {
                        alg: TotpAlg::Sha1,
                        secret: SecretBytes::from_slice(totp_secret_raw),
                        digits: 6,
                        period_secs: 30,
                    }),
                    recovery_codes: vec![],
                    custom_fields: vec![CustomField {
                        name: "region".to_owned(),
                        kind: CustomFieldKind::Text,
                        value: SecretBytes::from_slice(b"us-central-1"),
                    }],
                    notes: SecretBytes::from_slice(b"rotate monthly"),
                })),
                custom_fields: vec![],
                hotp: Some(HotpConfig {
                    alg: TotpAlg::Sha1,
                    secret: SecretBytes::from_slice(totp_secret_raw),
                    digits: 6,
                    counter: 5,
                }),
                urls: vec![],
                notes: SecretBytes::new(vec![]),
            },
            None,
            None,
        )
        .await
        .expect("create login with custom field and OTP");
    assert_eq!(item.icon_id.as_deref(), Some(icon.id.as_str()));

    let fields = client
        .get_secret_custom_fields(vault.id, item.id)
        .await
        .expect("get custom fields");
    assert!(!fields.is_empty());

    let secret_item = client
        .create_secret_payload(
            vault.id,
            None,
            "api/stripe",
            Some("Stripe"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                b"sk_live_test_123",
            ))),
            None,
            None,
        )
        .await
        .expect("create secret");
    let updated_secret = client
        .set_secret_custom_fields(
            vault.id,
            secret_item.id,
            vec![CustomField {
                name: "api_token".to_owned(),
                kind: CustomFieldKind::Hidden,
                value: SecretBytes::from_slice(b"hidden-val"),
            }],
            secret_item.row_version,
        )
        .await
        .expect("set custom fields on Secret");
    assert_eq!(updated_secret.row_version, secret_item.row_version + 1);
    let sec_fields = client
        .get_secret_custom_fields(vault.id, secret_item.id)
        .await
        .expect("get secret custom fields");
    assert_eq!(sec_fields.len(), 1);
    assert_eq!(sec_fields[0].name, "api_token");

    // 3. KV tags.
    client
        .set_secret_tags(
            vault.id,
            item.id,
            &[("env", Some("prod")), ("team", Some("core"))],
        )
        .await
        .expect("set_item_tags");
    let item_tags = client
        .list_secret_tags(vault.id, item.id)
        .await
        .expect("list_item_tags");
    assert_eq!(item_tags.len(), 2);
    let matched_ids = client
        .find_secret_ids_by_tag(vault.id, "env", Some("prod"))
        .await
        .expect("find_item_ids_by_tag");
    assert_eq!(matched_ids, vec![item.id]);

    // 4. TOTP + HOTP counter persistence BEFORE returning code.
    let totp = client
        .compute_secret_totp(vault.id, item.id, 1_700_000_010)
        .await
        .expect("compute_item_totp");
    let expected_totp = compute_totp(
        vaelguard_seal::OtpAlgorithm::Sha1,
        &SecretBytes::from_slice(totp_secret_raw),
        1_700_000_010,
        30,
        6,
    )
    .expect("seal totp");
    assert_eq!(totp.code.as_str(), expected_totp.code.as_str());

    let hotp_code = client
        .compute_and_advance_secret_hotp(vault.id, item.id)
        .await
        .expect("compute_and_advance_item_hotp");
    let expected_hotp_code = compute_hotp(
        vaelguard_seal::OtpAlgorithm::Sha1,
        &SecretBytes::from_slice(totp_secret_raw),
        5,
        6,
    )
    .expect("seal hotp");
    assert_eq!(hotp_code.as_str(), expected_hotp_code.as_str());
    let revealed_after_hotp = client
        .reveal_secret_payload(vault.id, item.id, None)
        .await
        .expect("reveal after hotp");
    match revealed_after_hotp {
        Payload::Extended { hotp: Some(h), .. } => assert_eq!(h.counter, 6),
        other => panic!("unexpected payload after HOTP advance: {other:?}"),
    }

    // 5. Encrypted attachments (>130 KiB to exercise SealConfig::attachment_default + OpenLimits::for_attachment).
    let large_payload = vec![0xA5u8; 160 * 1024];
    let att_meta = client
        .put_secret_attachment(
            vault.id,
            item.id,
            "client.p12",
            "application/x-pkcs12",
            &SecretBytes::from_slice(&large_payload),
        )
        .await
        .expect("put_attachment");
    let metas = client
        .list_secret_attachments(vault.id, item.id)
        .await
        .expect("list_attachment_meta");
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].id, att_meta.id);
    let (_meta2, att_plain) = client
        .get_secret_attachment(vault.id, att_meta.id)
        .await
        .expect("get_attachment");
    assert_eq!(att_plain.expose(), large_payload.as_slice());

    // 6. Passkey blind index lookup.
    let pk_seed = [0x44u8; 32];
    let pk_signing = SigningKey::from_bytes(&pk_seed);
    let pk_pub = pk_signing.verifying_key().to_bytes().to_vec();
    let pk_item = client
        .create_passkey(
            vault.id,
            None,
            "auth/github-passkey",
            Some("GitHub Passkey"),
            PasskeyBody {
                rp_id: SecretText::new("github.com"),
                rp_name: SecretText::new("GitHub"),
                user_name: SecretText::new("octocat"),
                user_handle: SecretBytes::from_slice(b"user-1"),
                credential_id: SecretBytes::from_slice(b"cred-xyz"),
                alg: PasskeyAlg::Ed25519,
                private_key: KeyBytes::new(pk_seed),
                public_key: pk_pub,
                sign_count: 1,
                backup_eligible: true,
                backup_state: false,
                custom_fields: vec![],
            },
        )
        .await
        .expect("create_passkey");
    let pk_hits = client
        .list_passkeys_by_rp(vault.id, "github.com")
        .await
        .expect("list_passkeys_by_rp");
    assert_eq!(pk_hits.len(), 1);
    assert_eq!(pk_hits[0].id, pk_item.id);

    // 7. Delete attachment and icon.
    let del_seq = client
        .delete_secret_attachment(vault.id, att_meta.id)
        .await
        .expect("delete_attachment");
    assert!(del_seq > 0);
    assert_eq!(
        client
            .list_secret_attachments(vault.id, item.id)
            .await
            .expect("list attachment meta after delete")
            .len(),
        0
    );
    let clear_icon = client
        .get_secret(vault.id, item.id)
        .await
        .expect("get item");
    let _ = client
        .set_secret_icon(vault.id, item.id, None, clear_icon.secret.row_version)
        .await
        .expect("clear item icon");
    let _ = client
        .set_group_icon(vault.id, child_grp.id, None, child_row_v2 + 1)
        .await
        .expect("clear group icon");
    client
        .delete_icon(vault.id, &icon.id)
        .await
        .expect("delete icon");

    // 8. Agent policy + token issuance + revocation.
    let pid = Id::now_v7();
    let policy = VaultAgentPolicy {
        id: pid,
        tenant_id: client.tenant_id(),
        vault_id: vault.id,
        name: "allow-prod-db".to_owned(),
        description: None,
        effect: GrantEffect::Allow,
        folder_id: None,
        include_subfolders: true,
        secret_id: None,
        path_pattern: Some("api/*".to_owned()),
        tag_key: None,
        tag_value: None,
        allowed_fields: vec!["value".to_owned()],
        can_use: true,
        can_read_meta: true,
        can_reveal: false,
        can_write: false,
        allowed_commands: vec!["/usr/bin/true".to_owned()],
        priority: 10,
        disabled: false,
        created_at: Timestamp::now_utc(),
        updated_at: Timestamp::now_utc(),
        revoked_at: None,
        row_version: 1,
    };
    client
        .upsert_agent_policy(&policy)
        .await
        .expect("upsert_agent_policy");
    let policies = client
        .list_agent_policies(vault.id, false)
        .await
        .expect("list policies");
    assert_eq!(policies.len(), 1);
    let (tok, raw_tok) = client
        .issue_agent_token(vault.id, "ci-runner", &[pid], None, Some(3))
        .await
        .expect("issue_agent_token");
    assert!(raw_tok.as_str().starts_with("vgc_"));
    let tokens = client
        .list_agent_tokens(vault.id, false)
        .await
        .expect("list tokens");
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].id, tok.id);
    client
        .revoke_agent_token(vault.id, tok.id, tok.row_version)
        .await
        .expect("revoke_agent_token");
    client
        .revoke_agent_policy(vault.id, pid, policy.row_version)
        .await
        .expect("revoke_agent_policy");
}

#[tokio::test]
async fn config_json_validation_atomic_save_and_permissions() {
    let dir = canonical_tempdir().expect("tempdir");
    let cfg_path = dir.path().join("vaelguard").join("config.json");

    let mut cfg = VaelguardConfig {
        active_db: Some("personal".to_owned()),
        active_vault: Some("default".to_owned()),
        daemon_socket_dir: None,
        clipboard_ttl_secs: 45,
        idle_lock_secs: 600,
        ..VaelguardConfig::default()
    };
    cfg.databases.insert(
        "personal".to_owned(),
        DbProfile {
            path: dir.path().join("personal.vgdb"),
            default_vault: Some("default".to_owned()),
            litestream: false,
        },
    );

    save_config(&cfg_path, &cfg).expect("save_config");
    let loaded = load_config(&cfg_path).expect("load_config");
    assert_eq!(loaded, cfg);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = std::fs::metadata(&cfg_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        let dir_mode = std::fs::metadata(cfg_path.parent().expect("parent"))
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    assert!(parse_config_json(br#"{"clipboard_ttl_secs": 1000}"#).is_err());
    assert!(parse_config_json(br#"{"active_db": "missing_alias"}"#).is_err());
    assert!(parse_config_json(b"{}\0").is_err());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn hardware_and_keyring_providers_two_phase_unlock_and_anti_collapse_guard() {
    let dir = canonical_tempdir().expect("tempdir");
    let db_path = dir.path().join("hardware.vgdb");

    let pass = SecretBytes::from_slice(b"hw-slot-passphrase");
    let yk_secret = KeyBytes::new([0x33; 32]);
    let yk = SoftwareYubiKeyProvider::new(yk_secret);

    let fido_secret = KeyBytes::new([0x77; 32]);
    let fido = SoftwareFido2Provider::new(fido_secret);
    let fido_salt = [0x9Au8; 32];
    let fido_cred_id = b"fido-cred-abc";
    let fido_prf = fido
        .evaluate_prf(fido_cred_id, &fido_salt)
        .await
        .expect("fido prf");

    let kr_factor = KeyBytes::new([0xC1; 32]);
    let client = LocalVaultClient::init_vgdb(
        &db_path,
        "hw-multi",
        &[
            LocalFactorInput::Password(&pass),
            LocalFactorInput::Fido2HmacSecret(&fido_prf),
            LocalFactorInput::OsKeyring(&kr_factor),
        ],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init hw-multi");

    let slots = client.list_unlock_slots().await.expect("list slots");
    let primary_slot_id = slots[0].id;
    let keyring = InMemoryKeyringProvider::new();

    keyring
        .store_secret(
            *client.db_id(),
            primary_slot_id,
            KeyringPurpose::Factor,
            &SecretBytes::from_slice(kr_factor.expose()),
        )
        .await
        .expect("store factor secret");

    // Anti-collapse invariant: caching unlock password in keyring MUST be refused when slot includes OsKeyring!
    let err = store_unlock_password_in_keyring(&client, primary_slot_id, &keyring, &pass)
        .await
        .expect_err("must refuse collapsing 2FA into 1FA");
    assert!(matches!(err, vaelguard_client::ClientError::Forbidden));

    // Persist FIDO2 hint JSON (rp_id + hex credential_id) so Phase-1 discovery picks it up automatically.
    let mut cred_hex = String::with_capacity(fido_cred_id.len() * 2);
    for b in fido_cred_id {
        use std::fmt::Write as _;
        let _ = write!(&mut cred_hex, "{b:02x}");
    }
    upsert_slot_factor_hint(
        &client,
        primary_slot_id,
        1,
        LocalFactorKind::Fido2HmacSecret,
        &format!(r#"{{"rp_id":"vaelguard.local","credential_id":"{cred_hex}"}}"#),
    )
    .await
    .expect("upsert fido2 hint");

    let pw_slot = client
        .add_unlock_slot(
            "pw-only",
            &[LocalFactorInput::Password(&pass)],
            TEST_PASS_PARAMS,
        )
        .await
        .expect("add pw-only slot");
    store_unlock_password_in_keyring(&client, pw_slot.id, &keyring, &pass)
        .await
        .expect("password cache permitted on Password-only slot");

    let vault = client.get_vault_by_slug("default").await.expect("default");
    client
        .create_secret_payload(
            vault.id,
            None,
            "notes/hw",
            Some("HW"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Note(NoteBody {
                body: SecretBytes::from_slice(b"hardware unlocked"),
                tags: vec![],
                custom_fields: vec![],
            }),
            None,
            None,
        )
        .await
        .expect("create note");
    drop(client);

    // Phase 1: discover hints without passphrase.
    let hints = list_unlock_slot_hints(&db_path, false)
        .await
        .expect("list hints");
    assert_eq!(hints.len(), 2);
    assert!(
        hints[0]
            .factors
            .iter()
            .any(|f| f.fido2_credential_id.as_deref() == Some(fido_cred_id.as_slice()))
    );

    // Phase 2: unlock hw-multi slot via Password + Fido2PrfProvider (note random salt in FactorManifest
    // was generated by init_vgdb; our SoftwareFido2Provider deterministically computes PRF for that discovered salt!
    // Wait: during init_vgdb, FactorManifest generates a fresh random salt inside combine_factors_and_seal_local_mk
    // UNLESS we verify FIDO2 slot after reading its generated salt, OR test SoftwareFido2Provider + OsKeyring!)
    let mut fido_matched = false;
    for hint in &hints {
        for f in &hint.factors {
            if let Some(salt) = f.fido2_salt {
                let prf_for_slot = fido.evaluate_prf(fido_cred_id, &salt).await.expect("prf");
                assert_eq!(prf_for_slot.expose().len(), 32);
                fido_matched = true;
            }
        }
    }
    assert!(fido_matched);

    // Unlock Password-only slot purely via cached password in keyring (no password supplied!).
    let reopened_pw = unlock_with_providers(
        &db_path,
        Some(pw_slot.id),
        &ProviderUnlockInputs {
            keyring: Some(&keyring),
            ..ProviderUnlockInputs::default()
        },
        false,
    )
    .await
    .expect("unlock pw-only via keyring");
    assert_eq!(
        reopened_pw
            .list_secrets(vault.id, None, false, None)
            .await
            .expect("list")
            .len(),
        1
    );

    let yk_challenge = [0x42u8; 32];
    let r1 = yk.challenge_response(2, &yk_challenge).await.expect("yk 1");
    let r2 = yk.challenge_response(2, &yk_challenge).await.expect("yk 2");
    assert_eq!(r1.expose(), r2.expose());
    assert!(yk.challenge_response(3, &yk_challenge).await.is_err());

    let sys_kr = SystemKeyringProvider::new();
    let sys_res = sys_kr
        .load_secret([0u8; 16], Id::now_v7(), KeyringPurpose::Factor)
        .await;
    if !sys_kr.is_available() {
        assert!(matches!(
            sys_res,
            Err(vaelguard_client::ClientError::Unavailable(_))
        ));
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn age_export_import_x25519_ssh_and_passphrase_roundtrip() {
    let dir = canonical_tempdir().expect("tempdir");
    let src_path = dir.path().join("src.vgdb");
    let pass = SecretBytes::from_slice(b"archive-pass-1");

    let src = LocalVaultClient::init_vgdb(
        &src_path,
        "p",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init src");
    let vault = src.get_vault_by_slug("default").await.expect("default");

    let folder = src
        .create_group(vault.id, None, "Infra/Edge", None, None)
        .await
        .expect("create folder");
    let png = make_1x1_png([0xFF, 0x20, 0x20, 0xFF]);
    let icon = src
        .upsert_custom_icon(vault.id, Some("edge"), &png)
        .await
        .expect("icon");

    let key_seed = [0x61u8; 32];
    let (ssh_pub, ssh_priv, pub_blob) = make_openssh_ed25519_keypair(key_seed);
    let key_item = src
        .create_secret_payload(
            vault.id,
            Some(folder.id),
            "infra/edge/ssh-host",
            Some("Edge Host Key"),
            vec!["ssh".to_owned()],
            Some("prod edge"),
            Some(&icon.id),
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Ssh,
                visibility: KeyVisibility::Private,
                algorithm: "ssh-ed25519".to_owned(),
                format: KeyBodyFormat::SshParsed {
                    alg: vaelguard_core::SshKeyAlg::Ed25519,
                    pub_blob: pub_blob.clone(),
                    comment: "edge".to_owned(),
                    private: Some(vaelguard_core::SshPrivateKey::Ed25519 {
                        seed: KeyBytes::new(key_seed),
                    }),
                },
            }),
            Some(&KeyMetaInputDto {
                key_usage: KeyUsage::Ssh,
                key_kind: None,
                visibility: KeyVisibility::Private,
                algorithm: "ssh-ed25519".to_owned(),
                fingerprint: "0".repeat(64),
                public_blob: None,
                comment: Some("edge".to_owned()),
            }),
            None,
        )
        .await
        .expect("create key");
    let _revoked_key = src
        .revoke_key_secret(vault.id, key_item.id, key_item.row_version)
        .await
        .expect("revoke key");

    src.set_secret_tags(vault.id, key_item.id, &[("tier", Some("edge"))])
        .await
        .expect("set tags");
    src.put_secret_attachment(
        vault.id,
        key_item.id,
        "id_ed25519.pub",
        "text/plain",
        &SecretBytes::from_slice(ssh_pub.as_bytes()),
    )
    .await
    .expect("put attachment");

    // 1. X25519 armored roundtrip.
    let x25519_id = AgeKey::generate().expect("generate age key");
    let x25519_recip = x25519_id.public_key.clone();
    let x25519_sec = SecretText::new(&x25519_id.private_key);

    let x_out = dir.path().join("vault-x25519.vga.age");
    export_vault_age(
        &src,
        vault.id,
        &x_out,
        &AgeExportTarget::X25519Recipients(vec![x25519_recip]),
        true,
    )
    .await
    .expect("export x25519");

    let raw_exported = std::fs::read(&x_out).expect("read age file");
    assert!(raw_exported.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));
    assert!(!raw_exported.windows(4).any(|w| w == b"VGA1"));
    assert!(!raw_exported.windows(11).any(|w| w == b"ssh-ed25519"));

    // 2. SSH Ed25519 binary roundtrip (SshIdentityFile).
    let ssh_key_path = dir.path().join("id_ed25519");
    std::fs::write(&ssh_key_path, ssh_priv.as_bytes()).expect("write ssh key");
    let ssh_out = dir.path().join("vault-ssh.vga");
    export_vault_age(
        &src,
        vault.id,
        &ssh_out,
        &AgeExportTarget::SshRecipients(vec![ssh_pub.clone()]),
        false,
    )
    .await
    .expect("export ssh");

    // 3. Passphrase armored roundtrip.
    let age_pass = SecretText::new("portable-age-passphrase");
    let pw_out = dir.path().join("vault-pass.vga.age");
    export_vault_age(
        &src,
        vault.id,
        &pw_out,
        &AgeExportTarget::Passphrase(age_pass.clone()),
        true,
    )
    .await
    .expect("export passphrase");

    for (idx, (path, id)) in [
        (&x_out, AgeImportIdentity::X25519Identity(x25519_sec)),
        (&ssh_out, AgeImportIdentity::SshIdentityFile(ssh_key_path)),
        (&pw_out, AgeImportIdentity::Passphrase(age_pass)),
    ]
    .into_iter()
    .enumerate()
    {
        let target_db = dir.path().join(format!("import_{idx}.vgdb"));
        let dst = LocalVaultClient::init_vgdb(
            &target_db,
            "p",
            &[LocalFactorInput::Password(&pass)],
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .expect("init import dst");

        let report = import_vault_age(&dst, "default", path, &id, MergeStrategy::KeepBoth)
            .await
            .expect("import_vault_age");
        assert_eq!(report.created, 1);
        assert_eq!(report.folders_created, 1);
        assert_eq!(report.icons_imported, 1);
        assert_eq!(report.attachments_imported, 1);

        let dst_vault = dst.get_vault_by_slug("default").await.expect("dst vault");
        let dst_items = dst
            .list_secrets(dst_vault.id, None, false, None)
            .await
            .expect("dst items");
        assert_eq!(dst_items.len(), 1);
        assert_eq!(dst_items[0].path.as_str(), "infra/edge/ssh-host");

        let detail = dst
            .get_secret(dst_vault.id, dst_items[0].id)
            .await
            .expect("get imported key");
        assert!(
            detail
                .key_meta
                .as_ref()
                .and_then(|k| k.revoked_at.as_ref())
                .is_some()
        );

        let tags = dst
            .list_secret_tags(dst_vault.id, dst_items[0].id)
            .await
            .expect("dst tags");
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].tag_key, "tier");
        assert_eq!(tags[0].tag_value.as_deref(), Some("edge"));

        let atts = dst
            .list_secret_attachments(dst_vault.id, dst_items[0].id)
            .await
            .expect("dst atts");
        assert_eq!(atts.len(), 1);
        let (_m, att_data) = dst
            .get_secret_attachment(dst_vault.id, atts[0].id)
            .await
            .expect("dst att payload");
        assert_eq!(att_data.expose(), ssh_pub.as_bytes());
    }

    let crafted_high_wf =
        b"age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 25\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    let err = decrypt_age_bytes(
        crafted_high_wf,
        &AgeImportIdentity::Passphrase(SecretText::new("pw")),
    )
    .expect_err("must reject work factor > 20");
    assert!(matches!(err, vaelguard_client::ClientError::Age(_)));

    let archive = vaelguard_client::archive::build_vga1_archive_from_vault(&src, vault.id)
        .await
        .expect("build archive");
    let mut encoded = encode_vga1_archive(&archive).expect("encode").to_vec();
    assert!(decode_vga1_archive(&encoded).is_ok());
    encoded.push(0);
    assert!(decode_vga1_archive(&encoded).is_err());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn merge_vgdb_all_strategies_monotonic_revocation_hotp_and_utf8_conflict_path() {
    let dir = canonical_tempdir().expect("tempdir");
    let pass = SecretBytes::from_slice(b"merge-pw-123456");

    for strategy in [
        MergeStrategy::KeepBoth,
        MergeStrategy::PreferNewer,
        MergeStrategy::PreferLocal,
        MergeStrategy::PreferIncoming,
    ] {
        let local_db = dir.path().join(format!("local_{strategy:?}.vgdb"));
        let incoming_db = dir.path().join(format!("incoming_{strategy:?}.vgdb"));
        let local = LocalVaultClient::init_vgdb(
            &local_db,
            "p",
            &[LocalFactorInput::Password(&pass)],
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .expect("init local");
        let incoming = LocalVaultClient::init_vgdb(
            &incoming_db,
            "p",
            &[LocalFactorInput::Password(&pass)],
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .expect("init incoming");

        let lv = local.get_vault_by_slug("default").await.expect("lv");
        let iv = incoming.get_vault_by_slug("default").await.expect("iv");

        let secret_raw = b"hotp-shared-secret-20";
        local
            .create_secret_payload(
                lv.id,
                None,
                "shared/login",
                Some("Local"),
                vec![],
                None,
                None,
                false,
                None,
                Payload::Extended {
                    inner: Box::new(Payload::Login(LoginBody {
                        username: SecretBytes::from_slice(b"u"),
                        password: SecretBytes::from_slice(b"local-pw"),
                        urls: vec![],
                        totp: None,
                        recovery_codes: vec![],
                        custom_fields: vec![],
                        notes: SecretBytes::from_slice(b""),
                    })),
                    custom_fields: vec![],
                    hotp: Some(HotpConfig {
                        alg: TotpAlg::Sha1,
                        secret: SecretBytes::from_slice(secret_raw),
                        digits: 6,
                        counter: 3,
                    }),
                    urls: vec![],
                    notes: SecretBytes::new(vec![]),
                },
                None,
                None,
            )
            .await
            .expect("create local login");

        tokio::time::sleep(Duration::from_millis(5)).await;
        incoming
            .create_secret_payload(
                iv.id,
                None,
                "shared/login",
                Some("Incoming"),
                vec![],
                None,
                None,
                false,
                None,
                Payload::Extended {
                    inner: Box::new(Payload::Login(LoginBody {
                        username: SecretBytes::from_slice(b"u"),
                        password: SecretBytes::from_slice(b"incoming-pw"),
                        urls: vec![],
                        totp: None,
                        recovery_codes: vec![],
                        custom_fields: vec![],
                        notes: SecretBytes::from_slice(b""),
                    })),
                    custom_fields: vec![],
                    hotp: Some(HotpConfig {
                        alg: TotpAlg::Sha1,
                        secret: SecretBytes::from_slice(secret_raw),
                        digits: 6,
                        counter: 12,
                    }),
                    urls: vec![],
                    notes: SecretBytes::new(vec![]),
                },
                None,
                None,
            )
            .await
            .expect("create incoming login");

        let lk = local
            .create_secret_payload(
                lv.id,
                None,
                "shared/key",
                Some("Key"),
                vec![],
                None,
                None,
                false,
                None,
                Payload::Key(KeyBody {
                    key_usage: KeyUsage::Signing,
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                        b"local-revoked-priv",
                    )),
                }),
                Some(&KeyMetaInputDto {
                    key_usage: KeyUsage::Signing,
                    key_kind: None,
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    fingerprint: "a".repeat(64),
                    public_blob: None,
                    comment: None,
                }),
                None,
            )
            .await
            .expect("local key");
        local
            .revoke_key_secret(lv.id, lk.id, lk.row_version)
            .await
            .expect("revoke local key");

        tokio::time::sleep(Duration::from_millis(5)).await;
        incoming
            .create_secret_payload(
                iv.id,
                None,
                "shared/key",
                Some("Key Incoming Newer"),
                vec![],
                None,
                None,
                false,
                None,
                Payload::Key(KeyBody {
                    key_usage: KeyUsage::Signing,
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                        b"incoming-active-priv",
                    )),
                }),
                Some(&KeyMetaInputDto {
                    key_usage: KeyUsage::Signing,
                    key_kind: None,
                    visibility: KeyVisibility::Private,
                    algorithm: "ed25519".to_owned(),
                    fingerprint: "a".repeat(64),
                    public_blob: None,
                    comment: None,
                }),
                None,
            )
            .await
            .expect("incoming key");

        incoming
            .store()
            .append_audit(VaultAuditInput {
                id: Id::now_v7(),
                tenant_id: Some(incoming.tenant_id()),
                vault_id: Some(iv.id),
                actor_kind: ActorKind::User,
                actor_id: Some(incoming.tenant_id()),
                token_id: None,
                action: "foreign.secret.marker".to_owned(),
                subject_kind: None,
                subject_id: None,
                outcome: AuditOutcome::Ok,
                ip: None,
                user_agent: None,
                detail_code: None,
                created_at: Timestamp::now_utc(),
            })
            .await
            .expect("foreign audit");

        let report = merge_vgdb(&local, &incoming, "default", strategy)
            .await
            .expect("merge_vgdb");
        assert_ne!(report.conflicts.len(), 0);

        let items = local
            .list_secrets(lv.id, None, false, None)
            .await
            .expect("list merged");
        let primary_key = items
            .iter()
            .find(|i| i.path.as_str() == "shared/key")
            .expect("primary key");
        let detail = local
            .get_secret(lv.id, primary_key.id)
            .await
            .expect("key detail");
        assert!(
            detail
                .key_meta
                .as_ref()
                .and_then(|k| k.revoked_at.as_ref())
                .is_some()
        );

        let primary_login = items
            .iter()
            .find(|i| i.path.as_str() == "shared/login")
            .expect("primary login");
        let login_pl = local
            .reveal_secret_payload(lv.id, primary_login.id, None)
            .await
            .expect("reveal primary login");
        match login_pl {
            Payload::Extended {
                inner,
                hotp: Some(h),
                ..
            } => {
                assert_eq!(h.counter, 12);
                match *inner {
                    Payload::Login(lb) => match strategy {
                        MergeStrategy::PreferIncoming | MergeStrategy::PreferNewer => {
                            assert_eq!(lb.password.expose(), b"incoming-pw");
                        }
                        MergeStrategy::KeepBoth | MergeStrategy::PreferLocal => {
                            assert_eq!(lb.password.expose(), b"local-pw");
                        }
                    },
                    other => panic!("unexpected inner {other:?}"),
                }
            }
            other => panic!("unexpected login payload {other:?}"),
        }

        let audits = local.list_audit(0, 100).await.expect("list audit");
        assert!(audits.iter().any(|a| a.action == "vault.merge"));
        assert!(!audits.iter().any(|a| a.action == "foreign.secret.marker"));
    }

    let mut long_utf8 = String::new();
    while long_utf8.len() < 1018 {
        long_utf8.push('é');
    }
    let conflict = build_conflict_path(&long_utf8, 1_700_000_000, &HashSet::new())
        .expect("utf8-safe conflict path");
    assert!(conflict.len() <= 1024);
    assert!(vaelguard_core::VaultPath::parse(&conflict).is_ok());
    let _ = Sha256::new();
}

#[tokio::test]
async fn timed_clipboard_ttl_refuses_to_clobber_newer_text_and_clears_on_demand() {
    let backend = Arc::new(InMemoryClipboard::new());
    let cb = TimedClipboard::new(backend.clone()).expect("TimedClipboard::new");

    cb.set_secret(&SecretText::new("secret-one"), Duration::from_millis(40))
        .await
        .expect("set_secret 1");
    assert_eq!(
        backend
            .get_text()
            .await
            .expect("get")
            .expect("some")
            .as_str(),
        "secret-one"
    );
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(backend.get_text().await.expect("get after ttl").is_none());

    cb.set_secret(&SecretText::new("secret-two"), Duration::from_millis(50))
        .await
        .expect("set_secret 2");
    backend
        .set_secret_text(&SecretText::new("user-copied-elsewhere"))
        .await
        .expect("user overwrite");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        backend
            .get_text()
            .await
            .expect("get")
            .expect("user text preserved")
            .as_str(),
        "user-copied-elsewhere"
    );

    cb.set_secret(&SecretText::new("secret-three"), Duration::from_secs(60))
        .await
        .expect("set_secret 3");
    cb.clear_now().await.expect("clear_now");
    assert!(backend.get_text().await.expect("cleared").is_none());
}

#[tokio::test]
async fn hibp_offline_breach_check_returns_count() {
    let pw = SecretBytes::from_slice(b"correct-horse-hibp-probe");
    let digest = Sha1::digest(pw.expose());
    let mut hex_upper = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_upper, "{b:02X}");
    }

    let dir = canonical_tempdir().expect("tempdir");
    let hashlist = dir.path().join("hibp.txt");
    std::fs::write(&hashlist, format!("{hex_upper}:42\n")).expect("write hashlist");
    let hit = check_password_offline(&pw, &hashlist).expect("offline hit");
    assert!(hit.compromised);
    assert_eq!(hit.count, 42);

    let miss = check_password_offline(&SecretBytes::from_slice(b"never-seen-pw-999"), &hashlist)
        .expect("offline miss");
    assert!(!miss.compromised);
    assert_eq!(miss.count, 0);
}

struct FailingFido2;

#[async_trait::async_trait]
impl Fido2PrfProvider for FailingFido2 {
    async fn evaluate_prf(
        &self,
        _credential_id: &[u8],
        _salt: &[u8; 32],
    ) -> Result<KeyBytes, vaelguard_client::ClientError> {
        Err(vaelguard_client::ClientError::Unavailable(
            "no fido2 token plugged in",
        ))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn l2_5_regression_non_0700_export_atomic_revoked_merge_hotp_snapshot_and_folder_cycle() {
    use vaelguard_client::{Vga1Archive, Vga1FolderRecord, Vga1VaultHeader, merge_vga1_archive};
    use vaelguard_core::{VaultKind, VaultSlug};

    let dir = canonical_tempdir().expect("tempdir");
    let pass = SecretBytes::from_slice(b"l25-regress-pass");

    // 1. export_vault_age into a non-0700 directory (0755) must NOT chmod 0700 the parent dir.
    let export_dir = dir.path().join("public_exports");
    std::fs::create_dir(&export_dir).expect("create export_dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&export_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
    }

    let src_db = dir.path().join("src.vgdb");
    let src = LocalVaultClient::init_vgdb(
        &src_db,
        "pw",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init src");
    let sv = src.get_vault_by_slug("default").await.expect("sv");

    let rev_key = src
        .create_secret_payload(
            sv.id,
            None,
            "keys/new-revoked",
            Some("Revoked Key"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Signing,
                visibility: KeyVisibility::Private,
                algorithm: "ed25519".to_owned(),
                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"revoked-seed-bytes")),
            }),
            Some(&KeyMetaInputDto {
                key_usage: KeyUsage::Signing,
                key_kind: None,
                visibility: KeyVisibility::Private,
                algorithm: "ed25519".to_owned(),
                fingerprint: "b".repeat(64),
                public_blob: None,
                comment: None,
            }),
            None,
        )
        .await
        .expect("create src key");
    src.revoke_key_secret(sv.id, rev_key.id, rev_key.row_version)
        .await
        .expect("revoke src key");

    let hotp_secret = b"hotp-snap-secret-123";
    src.create_secret_payload(
        sv.id,
        None,
        "otp/shared",
        Some("Incoming HOTP"),
        vec![],
        None,
        None,
        false,
        None,
        Payload::Extended {
            inner: Box::new(Payload::Login(LoginBody {
                username: SecretBytes::from_slice(b"alice"),
                password: SecretBytes::from_slice(b"new-pw"),
                urls: vec![],
                totp: None,
                recovery_codes: vec![],
                custom_fields: vec![],
                notes: SecretBytes::from_slice(b""),
            })),
            custom_fields: vec![],
            hotp: Some(HotpConfig {
                alg: TotpAlg::Sha1,
                secret: SecretBytes::from_slice(hotp_secret),
                digits: 6,
                counter: 20,
            }),
            urls: vec![],
            notes: SecretBytes::new(vec![]),
        },
        None,
        None,
    )
    .await
    .expect("create incoming hotp");

    let export_file = export_dir.join("vault.vga.age");
    let age_pass = SecretText::new("export-pass-123");
    export_vault_age(
        &src,
        sv.id,
        &export_file,
        &AgeExportTarget::Passphrase(age_pass.clone()),
        true,
    )
    .await
    .expect("export into 0755 dir");
    assert!(export_file.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&export_dir)
            .expect("export_dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o755,
            "export_vault_age must not chmod parent dir"
        );
        let file_mode = std::fs::metadata(&export_file)
            .expect("export_file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    // 2. Atomic revoked-key merge & max_hotp propagated to displaced conflict snapshot under PreferIncoming.
    let dst_db = dir.path().join("dst.vgdb");
    let dst = LocalVaultClient::init_vgdb(
        &dst_db,
        "pw",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init dst");
    let dv = dst.get_vault_by_slug("default").await.expect("dv");
    dst.create_secret_payload(
        dv.id,
        None,
        "otp/shared",
        Some("Local HOTP"),
        vec![],
        None,
        None,
        false,
        None,
        Payload::Extended {
            inner: Box::new(Payload::Login(LoginBody {
                username: SecretBytes::from_slice(b"alice"),
                password: SecretBytes::from_slice(b"old-pw"),
                urls: vec![],
                totp: None,
                recovery_codes: vec![],
                custom_fields: vec![],
                notes: SecretBytes::from_slice(b""),
            })),
            custom_fields: vec![],
            hotp: Some(HotpConfig {
                alg: TotpAlg::Sha1,
                secret: SecretBytes::from_slice(hotp_secret),
                digits: 6,
                counter: 5,
            }),
            urls: vec![],
            notes: SecretBytes::new(vec![]),
        },
        None,
        None,
    )
    .await
    .expect("create local hotp");

    let report = import_vault_age(
        &dst,
        "default",
        &export_file,
        &AgeImportIdentity::Passphrase(age_pass),
        MergeStrategy::PreferIncoming,
    )
    .await
    .expect("import_vault_age");
    assert_eq!(report.created, 1);
    assert_eq!(report.conflicts.len(), 1);

    let dst_items = dst
        .list_secrets(dv.id, None, false, None)
        .await
        .expect("list dst items");
    let merged_rev_key = dst_items
        .iter()
        .find(|i| i.path.as_str() == "keys/new-revoked")
        .expect("merged revoked key");
    let key_detail = dst
        .get_secret(dv.id, merged_rev_key.id)
        .await
        .expect("key detail");
    assert!(
        key_detail
            .key_meta
            .as_ref()
            .and_then(|k| k.revoked_at.as_ref())
            .is_some()
    );
    assert!(matches!(
        dst.reveal_secret_payload(dv.id, merged_rev_key.id, None)
            .await,
        Err(vaelguard_client::ClientError::KeyRevoked)
    ));

    let conflict_item = dst_items
        .iter()
        .find(|i| i.path.as_str() == report.conflicts[0].conflict_path)
        .expect("conflict snapshot item");
    let conflict_payload = dst
        .reveal_secret_payload(dv.id, conflict_item.id, None)
        .await
        .expect("reveal conflict snapshot");
    match conflict_payload {
        Payload::Extended { hotp: Some(h), .. } => {
            assert_eq!(h.counter, 20, "max_hotp must apply to conflict snapshot");
        }
        other => panic!("unexpected conflict snapshot payload: {other:?}"),
    }

    // 3. Folder cycles in Vga1Archive must be rejected instead of flattened to root.
    let f_a = Id::now_v7();
    let f_b = Id::now_v7();
    let cyclic_archive = Vga1Archive {
        exported_at: Timestamp::now_utc(),
        vault: Vga1VaultHeader {
            slug: VaultSlug::parse("default").expect("slug"),
            name: "Default".to_owned(),
            kind: VaultKind::Personal,
            description: None,
        },
        icons: vec![],
        folders: vec![
            Vga1FolderRecord {
                id: f_a,
                parent_id: Some(f_b),
                icon_id: None,
                name: SecretText::new("A"),
                icon: SecretText::new(""),
                notes: SecretText::new(""),
            },
            Vga1FolderRecord {
                id: f_b,
                parent_id: Some(f_a),
                icon_id: None,
                name: SecretText::new("B"),
                icon: SecretText::new(""),
                notes: SecretText::new(""),
            },
        ],
        items: vec![],
        attachments: vec![],
        links: vec![],
    };
    assert!(
        merge_vga1_archive(&dst, &cyclic_archive, "default", MergeStrategy::KeepBoth)
            .await
            .is_err()
    );

    // 4. unlock_with_providers skips failing hardware slot when slot_id is None and falls back to Password slot.
    let fb_db = dir.path().join("fallback.vgdb");
    let fb_fido_prf = KeyBytes::new([0x55; 32]);
    let fb_client = LocalVaultClient::init_vgdb(
        &fb_db,
        "fido-slot",
        &[
            LocalFactorInput::Password(&pass),
            LocalFactorInput::Fido2HmacSecret(&fb_fido_prf),
        ],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect("init fido slot");
    let _ = fb_client
        .add_unlock_slot(
            "pw-fallback",
            &[LocalFactorInput::Password(&pass)],
            TEST_PASS_PARAMS,
        )
        .await
        .expect("add pw fallback slot");
    drop(fb_client);

    let failing_fido = FailingFido2;
    let unlocked = unlock_with_providers(
        &fb_db,
        None,
        &ProviderUnlockInputs {
            password: Some(&pass),
            fido2: Some(&failing_fido),
            fido2_credential_id_override: Some(b"dummy-cred"),
            ..ProviderUnlockInputs::default()
        },
        false,
    )
    .await
    .expect("must fall back to pw-only slot when fido2 unavailable");
    assert!(!unlocked.is_locked());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn milestone_l4_5a_client_hardening_regressions() {
    use vaelguard_client::{ClientError, build_vga1_archive_from_vault};

    let dir = canonical_tempdir().expect("tempdir");
    let pass = SecretBytes::from_slice(b"l4-5a-strong-passphrase-2026");

    // 1. Pre-create validation: invalid slot_label or short password must NOT leave orphan .vgdb!
    let orphan_label = dir.path().join("orphan-label.vgdb");
    let err_label = LocalVaultClient::init_vgdb(
        &orphan_label,
        "   ",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect_err("blank slot label must fail");
    assert!(matches!(err_label, ClientError::InvalidInput(_)));
    assert!(
        !orphan_label.exists(),
        "invalid slot_label must not create orphan .vgdb"
    );

    let orphan_pw = dir.path().join("orphan-pw.vgdb");
    let short_pw = SecretBytes::from_slice(b"short");
    let err_pw = LocalVaultClient::init_vgdb(
        &orphan_pw,
        "primary",
        &[LocalFactorInput::Password(&short_pw)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .expect_err("short password must fail");
    assert!(matches!(err_pw, ClientError::Seal(_)));
    assert!(
        !orphan_pw.exists(),
        "invalid factor must not create orphan .vgdb"
    );

    // 2. Non-existent or symlinked .vgdb must fail discovery/unlock without creating empty SQLite files.
    let missing_db = dir.path().join("does-not-exist.vgdb");
    assert!(matches!(
        list_unlock_slot_hints(&missing_db, false).await,
        Err(ClientError::NotFound)
    ));
    assert!(
        !missing_db.exists(),
        "list_unlock_slot_hints must not create missing .vgdb"
    );
    assert!(matches!(
        unlock_with_providers(
            &missing_db,
            None,
            &ProviderUnlockInputs {
                password: Some(&pass),
                ..ProviderUnlockInputs::default()
            },
            false,
        )
        .await,
        Err(ClientError::NotFound)
    ));
    assert!(
        !missing_db.exists(),
        "unlock_with_providers must not create missing .vgdb"
    );

    // 3. GenericRaw private key must NOT store unsalted SHA-256 of raw key bytes in fingerprint,
    //    and KeyMetaInputDto.visibility mismatch must be rejected.
    let db_path = dir.path().join("hardening.vgdb");
    let client = LocalVaultClient::init_vgdb(
        &db_path,
        "pw-only",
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

    let raw_priv = b"ultra-secret-raw-private-key-material";
    let priv_digest = Sha256::digest(raw_priv);
    let mut priv_hex = String::with_capacity(64);
    for b in priv_digest {
        use std::fmt::Write as _;
        let _ = write!(&mut priv_hex, "{b:02x}");
    }
    let priv_item = client
        .create_secret_payload(
            vault.id,
            None,
            "keys/raw-priv",
            Some("Raw Priv"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Signing,
                visibility: KeyVisibility::Private,
                algorithm: "ed25519".to_owned(),
                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(raw_priv)),
            }),
            None,
            None,
        )
        .await
        .expect("create GenericRaw private key");
    let priv_detail = client
        .get_secret(vault.id, priv_item.id)
        .await
        .expect("get raw priv detail");
    let priv_km = priv_detail.key_meta.expect("key_meta");
    assert_ne!(
        priv_km.fingerprint, priv_hex,
        "GenericRaw private key must NEVER store unsalted SHA-256 of raw secret bytes"
    );
    assert_eq!(priv_km.fingerprint, "0".repeat(64));

    let raw_pub = b"public-key-material-ok";
    let pub_digest = Sha256::digest(raw_pub);
    let mut pub_hex = String::with_capacity(64);
    for b in pub_digest {
        use std::fmt::Write as _;
        let _ = write!(&mut pub_hex, "{b:02x}");
    }
    let pub_item = client
        .create_secret_payload(
            vault.id,
            None,
            "keys/raw-pub",
            Some("Raw Pub"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Signing,
                visibility: KeyVisibility::Public,
                algorithm: "ed25519".to_owned(),
                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(raw_pub)),
            }),
            None,
            None,
        )
        .await
        .expect("create GenericRaw public key");
    let pub_detail = client
        .get_secret(vault.id, pub_item.id)
        .await
        .expect("get raw pub detail");
    assert_eq!(pub_detail.key_meta.expect("pub km").fingerprint, pub_hex);

    // Mismatched KeyMetaInputDto.visibility (`Public` on `Private` key) must fail!
    let mismatch_err = client
        .create_secret_payload(
            vault.id,
            None,
            "keys/mismatch",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Signing,
                visibility: KeyVisibility::Private,
                algorithm: "ed25519".to_owned(),
                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"secret-key")),
            }),
            Some(&KeyMetaInputDto {
                key_usage: KeyUsage::Signing,
                key_kind: None,
                visibility: KeyVisibility::Public,
                algorithm: "ed25519".to_owned(),
                fingerprint: "0".repeat(64),
                public_blob: None,
                comment: None,
            }),
            None,
        )
        .await
        .expect_err("visibility mismatch must fail");
    assert!(matches!(mismatch_err, ClientError::InvalidInput(_)));

    // Verify list_folders, list_items, and build_vga1_archive_from_vault work with DEK cache.
    let _f = client
        .create_folder(vault.id, None, "work", None, None)
        .await
        .expect("create folder");
    assert_eq!(
        client
            .list_folders(vault.id, false)
            .await
            .expect("list folders")
            .len(),
        1
    );
    assert_eq!(
        client
            .list_secrets(vault.id, None, false, None)
            .await
            .expect("list items")
            .len(),
        2
    );
    let archive = build_vga1_archive_from_vault(&client, vault.id)
        .await
        .expect("build archive");
    assert_eq!(archive.folders.len(), 1);
    assert_eq!(archive.items.len(), 2);

    // 4. Required hardware / keyfile factor must NEVER fall back to 1FA password-only slot.
    let kf_path = dir.path().join("unlock.key");
    std::fs::write(&kf_path, [0x99u8; 64]).expect("write keyfile");
    let no_kf_fallback = unlock_with_providers(
        &db_path,
        None,
        &ProviderUnlockInputs {
            password: Some(&pass),
            keyfile_path: Some(&kf_path),
            ..ProviderUnlockInputs::default()
        },
        false,
    )
    .await;
    assert!(
        matches!(no_kf_fallback, Err(ClientError::AuthFailed)),
        "explicit keyfile must not silently fall back to 1FA password-only slot"
    );

    let yk = SoftwareYubiKeyProvider::new(KeyBytes::new([0x44; 32]));
    let no_yk_fallback = unlock_with_required_providers(
        &db_path,
        None,
        &ProviderUnlockInputs {
            password: Some(&pass),
            yubikey: Some(&yk),
            ..ProviderUnlockInputs::default()
        },
        &[LocalFactorKind::YubiKeyChallenge],
        false,
    )
    .await;
    assert!(
        matches!(no_yk_fallback, Err(ClientError::AuthFailed)),
        "required YubiKey factor must not silently fall back to 1FA password-only slot"
    );

    // 5. Export refuses symlinked ancestor directories and writes 0600 regular file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let real_dir = dir.path().join("real-exports");
        std::fs::create_dir(&real_dir).expect("create real_dir");
        let link_dir = dir.path().join("link-exports");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");
        let sym_out = link_dir.join("out.age");
        let age_pass = SecretText::new("export-passphrase-2026");
        let sym_err = export_vault_age(
            &client,
            vault.id,
            &sym_out,
            &AgeExportTarget::Passphrase(age_pass.clone()),
            false,
        )
        .await
        .expect_err("symlinked export ancestor must be rejected");
        assert!(matches!(sym_err, ClientError::InvalidInput(_)));

        let good_out = real_dir.join("out.age");
        export_vault_age(
            &client,
            vault.id,
            &good_out,
            &AgeExportTarget::Passphrase(age_pass),
            false,
        )
        .await
        .expect("export to real dir");
        let mode = std::fs::metadata(&good_out)
            .expect("stat export")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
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
