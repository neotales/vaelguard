//! Milestone M2 integration tests for `VGDB1` containers, `FIPS_MODE` enforcement,
//! plaintext-to-VGDB1 upgrades (incl. FIPS pre-validation + inner-envelope reseal),
//! concurrent generation CAS, encrypted backups, `dotenv`, and `shell_trust`.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::sync::Arc;

use vaelguard_client::vgdb1_io::DetectedContainer;
use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, ClientError, ClipboardBackend as _, ClipboardDigestMode,
    DotenvValue, InMemoryClipboard, InitVgdbOptions, LocalVaultClient, MergeStrategy,
    ProviderUnlockInputs, SHELL_CONFIG_FILENAME, ShellTrustStatus, ShellTrustStore, TimedClipboard,
    VgdbContainerMode, check_password_offline_for_mode, check_password_online_hibp_for_mode,
    discover_shell_config, export_vault_age, import_vault_age, load_shell_trust_store, merge_vgdb,
    merge_vgdb_with_options, parse_dotenv_bytes, parse_shell_config_toml, parse_shell_trust_json,
    read_vgdb1_header_unverified, save_shell_trust_store, sidecar_lock_path,
    sniff_container_format, sync_vault, unlock_with_required_providers_with_options,
    validate_shell_env_var,
};
use vaelguard_core::api::{
    CreateKeyDto, CreateSecretDto, SecretFieldDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    FieldTypeHint, Id, KeyBytes, KeyKind, KeyUsage, KeyVisibility, LocalFactorKind, SecretBytes,
    SecretText, Timestamp, TotpAlg, floor_micros,
};
use vaelguard_seal::{
    LocalFactorInput, LocalPasswordParams, OtpAuthUri, SealConfig, SealError, VGDB1_FLAG_FIPS_MODE,
    VGDB1_MAGIC, Vgdb1CipherSuite, Vgdb1KdfPolicy, combine_factors_and_seal_local_mk_fips,
    compute_totp_fips,
};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

fn field(name: &str, hint: FieldTypeHint, encrypted: bool, value: &str) -> SecretFieldDto {
    SecretFieldDto {
        name: name.to_owned(),
        type_hint: hint,
        encrypted,
        value: Some(WireSecretText::from_str_slice(value)),
        ..SecretFieldDto::default()
    }
}

fn ssh_pem(kind: KeyKind) -> String {
    let body = vaelguard_seal::generate_key(kind, KeyUsage::Ssh, "test@vaelguard", false).unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(material) = body.format else {
        panic!("expected unified ssh key");
    };
    vaelguard_seal::encrypt_openssh_private_key_with_rounds(&material, None, 4, false)
        .unwrap()
        .to_string()
}

fn login_dto(leaf: &str, password: &str, fields: Vec<SecretFieldDto>) -> CreateSecretDto {
    CreateSecretDto {
        leaf_key: Some(leaf.to_owned()),
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(
            password.as_bytes(),
        ))),
        fields,
        ..CreateSecretDto::default()
    }
}

#[tokio::test]
async fn vgdb1_default_init_unlock_mutate_reload_and_zero_sidecars() {
    let dir = canonical_tempdir().unwrap();
    let db_path = dir.path().join("default.vgdb");
    let pw = SecretBytes::from_slice(b"correct-horse-vgdb1-default");
    let factors = [LocalFactorInput::Password(&pw)];

    let mut client = LocalVaultClient::init(&db_path, "slot1", &factors, TEST_PASS_PARAMS, false)
        .await
        .expect("default init creates VGDB1");
    assert!(client.is_vgdb1_container());
    assert!(!client.is_fips_mode());
    assert_eq!(client.vault().await.unwrap().slug.as_str(), "default");

    let item = client
        .create_secret(login_dto("db-password", "super-secret-value-1", vec![]))
        .await
        .expect("create item");
    client.lock();
    drop(client);

    // Disk file must start with `VGDB1\0` and leave ZERO SQLite `-wal` / `-shm` sidecars.
    let raw_disk = std::fs::read(&db_path).expect("read disk container");
    assert!(raw_disk.starts_with(&VGDB1_MAGIC));
    assert!(!dir.path().join("default.vgdb-wal").exists());
    assert!(!dir.path().join("default.vgdb-shm").exists());
    assert_eq!(
        sniff_container_format(&db_path).expect("sniff"),
        DetectedContainer::Vgdb1
    );

    let mut reopened = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("unlock VGDB1");
    assert!(reopened.is_vgdb1_container());
    assert!(!reopened.is_fips_mode());
    let revealed = reopened.reveal_secret(item.id).await.expect("reveal");
    assert_eq!(revealed.value.expose(), b"super-secret-value-1");
    reopened.lock();
}

#[tokio::test]
async fn vgdb1_fips_suite2_and_comprehensive_fips_disallowed_enforcement() {
    let dir = canonical_tempdir().unwrap();
    let fips_path = dir.path().join("fips.vgdb");
    let std_path = dir.path().join("std.vgdb");
    let pw = SecretBytes::from_slice(b"correct-horse-fips-mode-99");
    let factors = [LocalFactorInput::Password(&pw)];

    // Standard VGDB1 must be refused under require_fips.
    let std_client = LocalVaultClient::init(&std_path, "slot1", &factors, TEST_PASS_PARAMS, false)
        .await
        .expect("init std");
    drop(std_client);
    let req_fips_err =
        LocalVaultClient::unlock_with_options(&std_path, None, &factors, false, true)
            .await
            .expect_err("require_fips must refuse non-FIPS DB");
    assert!(matches!(req_fips_err, ClientError::FipsDisallowed(_)));

    // Strict FIPS VGDB1 (Suite 2 AES-256-CTR + HMAC-SHA256 container, FLAG_FIPS_MODE).
    let fips_client = LocalVaultClient::init_vgdb_with_options(
        &fips_path,
        "slot1",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::Vgdb1Fips,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init FIPS VGDB1");
    assert!(fips_client.is_vgdb1_container());
    assert!(fips_client.is_fips_mode());

    let hdr = read_vgdb1_header_unverified(&fips_path).expect("read header");
    assert_ne!(hdr.flags & VGDB1_FLAG_FIPS_MODE, 0);
    assert_eq!(hdr.cipher_suite, Vgdb1CipherSuite::Aes256CtrHmacSha256);
    assert_eq!(hdr.kdf_policy, Vgdb1KdfPolicy::Fips);

    // --litestream + VGDB1-FIPS is rejected as FipsDisallowed.
    let litestream_err = LocalVaultClient::init_vgdb_with_options(
        dir.path().join("bad-litestream.vgdb"),
        "slot1",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            litestream_managed: true,
            container: VgdbContainerMode::Vgdb1Fips,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect_err("--litestream + VGDB1 must be rejected");
    assert!(matches!(litestream_err, ClientError::FipsDisallowed(_)));

    // 1. Seal boundary: standard envelope + Argon2 FIPS combinator refused.
    let sealed_nonfips = SealConfig::symmetric_default();
    let test_aad =
        vaelguard_seal::ContextAad::local_mk(&[1u8; 16], Id::now_v7(), &[2u8; 32], 1).expect("aad");
    let sealed_std = vaelguard_seal::VgEnvelope::seal(
        &sealed_nonfips,
        vaelguard_seal::KeyMaterial::Symmetric(&KeyBytes::new([7u8; 32])),
        &vaelguard_seal::HeaderExt::default(),
        &test_aad,
        b"hello",
    )
    .expect("seal standard");
    let open_fips_res = vaelguard_seal::VgEnvelope::open(
        vaelguard_seal::KeyMaterial::Symmetric(&KeyBytes::new([7u8; 32])),
        vaelguard_seal::KeyKind::SymmetricKey,
        &vaelguard_seal::OpenLimits::fips(),
        &test_aad,
        &sealed_std,
    );
    assert!(matches!(open_fips_res, Err(SealError::FipsDisallowed(_))));
    let argon_fips_res = combine_factors_and_seal_local_mk_fips(
        &[1u8; 16],
        Id::now_v7(),
        1,
        &KeyBytes::new([9u8; 32]),
        &[LocalFactorInput::Password(&pw)],
        100_000,
    );
    assert!(matches!(argon_fips_res, Err(SealError::FipsDisallowed(_))));

    // 2. SHA-1 TOTP creation (explicit and omitted algorithm) refused; SHA-256 works.
    let sha1_uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30";
    let sha1_login_err = fips_client
        .create_secret(login_dto(
            "sha1-totp",
            "pw",
            vec![field("totp", FieldTypeHint::Totp, true, sha1_uri)],
        ))
        .await
        .expect_err("SHA-1 TOTP creation must fail with FipsDisallowed");
    assert!(matches!(sha1_login_err, ClientError::FipsDisallowed(_)));
    let omitted_uri =
        "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    let omitted_err = fips_client
        .create_secret(login_dto(
            "omitted-totp",
            "pw",
            vec![field("totp", FieldTypeHint::Totp, true, omitted_uri)],
        ))
        .await
        .expect_err("omitted-algorithm TOTP defaults to SHA-1 and must fail in FIPS");
    assert!(matches!(omitted_err, ClientError::FipsDisallowed(_)));
    assert!(matches!(
        OtpAuthUri::parse_with_fips(omitted_uri, true),
        Err(SealError::FipsDisallowed(_))
    ));
    let totp_secret = SecretBytes::from_slice(b"12345678901234567890");
    assert!(matches!(
        compute_totp_fips(TotpAlg::Sha1.into(), &totp_secret, 60, 30, 6, true),
        Err(SealError::FipsDisallowed(_))
    ));

    let sha256_uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=6&period=30";
    let sha256_item = fips_client
        .create_secret(login_dto(
            "sha256-totp",
            "pw",
            vec![field("totp", FieldTypeHint::Totp, true, sha256_uri)],
        ))
        .await
        .expect("SHA-256 TOTP must succeed in FIPS mode");
    let code = fips_client
        .compute_secret_totp(sha256_item.id, 60)
        .await
        .expect("compute SHA-256 TOTP");
    assert_eq!(code.code.as_str().len(), 6);

    // 3. Ed25519 passkey field refused in FIPS.
    let ed_passkey = r#"{"rp_id":"example.com","alg":"Ed25519","credential_id":"c1"}"#;
    let ed_pk_err = fips_client
        .create_secret(login_dto(
            "ed-passkey",
            "pw",
            vec![field("passkey", FieldTypeHint::Passkey, true, ed_passkey)],
        ))
        .await
        .expect_err("Ed25519 passkey must be rejected in FIPS");
    assert!(matches!(ed_pk_err, ClientError::FipsDisallowed(_)));

    // 4. Ed25519 SSH secret and Age vault_key refused in FIPS.
    let ed_pem = ssh_pem(KeyKind::Ed25519);
    let ssh_ed_err = fips_client
        .create_secret(CreateSecretDto {
            leaf_key: Some("ssh-ed".to_owned()),
            secret_type: "ssh".to_owned(),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                ed_pem.as_bytes(),
            ))),
            ..CreateSecretDto::default()
        })
        .await
        .expect_err("Ed25519 SSH key must be rejected in FIPS");
    assert!(matches!(ssh_ed_err, ClientError::FipsDisallowed(_)));

    let age_key_err = fips_client
        .create_key(CreateKeyDto {
            id: None,
            name: "age-key".to_owned(),
            description: None,
            key_usage: KeyUsage::Age,
            key_kind: Some(KeyKind::X25519),
            visibility: KeyVisibility::Private,
            algorithm: "age".to_owned(),
            fingerprint: None,
            public_blob: None,
            comment: None,
            private_key: Some(WireSecretBytes::new(SecretBytes::from_slice(
                b"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ47G8Q",
            ))),
            private_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .expect_err("KeyUsage::Age must be rejected in FIPS");
    assert!(matches!(age_key_err, ClientError::FipsDisallowed(_)));

    // 5. age export/import, HIBP, litestream, sync, non-FIPS->FIPS merge refused.
    let archive_path = dir.path().join("out.vga2.age");
    let age_pw = SecretText::new("age-archive-pass");
    let exp_err = export_vault_age(
        &fips_client,
        &archive_path,
        &AgeExportTarget::Passphrase(age_pw.clone()),
        false,
    )
    .await
    .expect_err("age export must be rejected in FIPS");
    assert!(matches!(exp_err, ClientError::FipsDisallowed(_)));
    let imp_err = import_vault_age(
        &fips_client,
        &archive_path,
        &AgeImportIdentity::Passphrase(age_pw),
        MergeStrategy::KeepBoth,
    )
    .await
    .expect_err("age import must be rejected in FIPS");
    assert!(matches!(imp_err, ClientError::FipsDisallowed(_)));

    let dummy_hibp = dir.path().join("hibp.txt");
    std::fs::write(&dummy_hibp, b"0000000000000000000000000000000000000000:1\n").unwrap();
    assert!(matches!(
        check_password_offline_for_mode(&pw, &dummy_hibp, true),
        Err(ClientError::FipsDisallowed(_))
    ));
    assert!(matches!(
        check_password_online_hibp_for_mode(&pw, true).await,
        Err(ClientError::FipsDisallowed(_))
    ));
    assert!(matches!(
        fips_client.check_password_online_hibp_in_mode(&pw).await,
        Err(ClientError::FipsDisallowed(_))
    ));
    assert!(matches!(
        fips_client.generate_litestream_config("s3://bucket/path"),
        Err(ClientError::FipsDisallowed(_))
    ));

    let remote = vaelguard_client::RemoteClient::new("http://127.0.0.1:9").unwrap();
    let sync_err = sync_vault(&fips_client, &remote, Id::now_v7())
        .await
        .expect_err("sync_vault must be rejected in FIPS");
    assert!(matches!(sync_err, ClientError::FipsDisallowed(_)));

    let std_src = LocalVaultClient::unlock(&std_path, None, &factors, false)
        .await
        .expect("unlock std_src");
    let merge_err = merge_vgdb(&fips_client, &std_src, MergeStrategy::KeepBoth)
        .await
        .expect_err("non-FIPS -> FIPS merge must be rejected");
    assert!(matches!(merge_err, ClientError::FipsDisallowed(_)));

    // backup_to writes a sealed VGDB1 container that reopens under require_fips.
    let backup_path = dir.path().join("backup-fips.vgdb");
    fips_client
        .backup_to(&backup_path)
        .await
        .expect("backup_to");
    let backup_bytes = std::fs::read(&backup_path).expect("read backup");
    assert!(backup_bytes.starts_with(&VGDB1_MAGIC));
    let unlocked_backup =
        LocalVaultClient::unlock_with_options(&backup_path, None, &factors, false, true)
            .await
            .expect("unlock backed up FIPS VGDB1");
    assert!(unlocked_backup.is_fips_mode());
    assert!(unlocked_backup.is_vgdb1_container());
    drop(unlocked_backup);

    drop(fips_client);
    let prov_inputs = ProviderUnlockInputs {
        password: Some(&pw),
        ..ProviderUnlockInputs::default()
    };
    let prov_client = unlock_with_required_providers_with_options(
        &fips_path,
        None,
        &prov_inputs,
        &[LocalFactorKind::Password],
        false,
        true,
    )
    .await
    .expect("provider unlock FIPS");
    assert!(prov_client.is_fips_mode());
    drop(prov_client);

    let prov_err = unlock_with_required_providers_with_options(
        &std_path,
        None,
        &prov_inputs,
        &[LocalFactorKind::Password],
        false,
        true,
    )
    .await
    .expect_err("provider unlock require_fips must reject non-FIPS");
    assert!(matches!(prov_err, ClientError::FipsDisallowed(_)));
}

#[tokio::test]
async fn seal_plaintext_vgdb_upgrades_standard_and_fips_and_rejects_non_fips_items() {
    let dir = canonical_tempdir().unwrap();
    let plain_std = dir.path().join("legacy-std.vgdb");
    let plain_bad = dir.path().join("legacy-ed25519.vgdb");
    let pw = SecretBytes::from_slice(b"legacy-plaintext-password-01");
    let factors = [LocalFactorInput::Password(&pw)];

    let c1 = LocalVaultClient::init_vgdb_with_options(
        &plain_std,
        "slot1",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::PlainSqlite,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init legacy plain");
    assert!(!c1.is_vgdb1_container());
    let item1 = c1
        .create_secret(login_dto("api-token", "tok-123", vec![]))
        .await
        .expect("create item");
    // An attachment + a second version exercise inner-envelope reseal paths.
    let att = c1
        .put_secret_attachment(
            item1.id,
            "note",
            Some("note.txt".to_owned()),
            Some("text/plain".to_owned()),
            0,
            b"attachment-bytes",
        )
        .await
        .expect("put attachment");
    drop(c1);
    assert_eq!(
        sniff_container_format(&plain_std).unwrap(),
        DetectedContainer::PlainSqlite
    );

    // Upgrade plaintext -> VGDB1 FIPS: inner envelopes + unlock slot resealed.
    let mut upgraded = LocalVaultClient::seal_plaintext_vgdb(&plain_std, &factors, true)
        .await
        .expect("seal_plaintext_vgdb fips");
    assert!(upgraded.is_vgdb1_container());
    assert!(upgraded.is_fips_mode());
    let revealed = upgraded
        .reveal_secret(item1.id)
        .await
        .expect("reveal after upgrade");
    assert_eq!(revealed.value.expose(), b"tok-123");
    let att_bytes = upgraded
        .reveal_secret_attachment(item1.id, att.attachment_id)
        .await
        .expect("reveal resealed attachment");
    assert_eq!(att_bytes.expose(), b"attachment-bytes");
    upgraded.lock();
    drop(upgraded);
    assert_eq!(
        sniff_container_format(&plain_std).unwrap(),
        DetectedContainer::Vgdb1
    );
    // Strict FIPS reopen succeeds (FIPS unlock slot + header policy).
    let strict = LocalVaultClient::unlock_with_options(&plain_std, None, &factors, false, true)
        .await
        .expect("strict FIPS reopen after upgrade");
    assert!(strict.is_fips_mode());
    assert_eq!(
        strict.reveal_secret(item1.id).await.unwrap().value.expose(),
        b"tok-123"
    );
    drop(strict);

    // Plaintext DB with an Ed25519 passkey field: FIPS upgrade must refuse
    // before mutating the file; standard upgrade succeeds.
    let c2 = LocalVaultClient::init_vgdb_with_options(
        &plain_bad,
        "slot1",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::PlainSqlite,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init plain_bad");
    let ed_passkey = r#"{"rp_id":"example.com","alg":"Ed25519","credential_id":"c2"}"#;
    c2.create_secret(login_dto(
        "legacy-ed",
        "pw",
        vec![field("passkey", FieldTypeHint::Passkey, true, ed_passkey)],
    ))
    .await
    .expect("create legacy ed25519 passkey");
    drop(c2);

    // Let the dropped plain client's pool settle (its background connection
    // reaper may still checkpoint the WAL into the main file asynchronously).
    let wal_path = {
        let mut s = plain_bad.as_os_str().to_owned();
        s.push("-wal");
        std::path::PathBuf::from(s)
    };
    let mut last_wal: Option<u64> = None;
    let mut stable = 0u32;
    for _ in 0..50 {
        let cur = std::fs::metadata(&wal_path).ok().map(|m| m.len());
        if cur == last_wal {
            stable += 1;
            if stable >= 5 {
                break;
            }
        } else {
            stable = 0;
            last_wal = cur;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let before = std::fs::read(&plain_bad).unwrap();
    let refuse_fips = LocalVaultClient::seal_plaintext_vgdb(&plain_bad, &factors, true)
        .await
        .expect_err("Ed25519 passkey must block FIPS seal upgrade");
    assert!(matches!(refuse_fips, ClientError::FipsDisallowed(_)));
    assert_eq!(
        sniff_container_format(&plain_bad).unwrap(),
        DetectedContainer::PlainSqlite
    );
    // Fail-closed: the plaintext file bytes are untouched by the refusal.
    assert_eq!(std::fs::read(&plain_bad).unwrap(), before);

    let std_sealed = LocalVaultClient::seal_plaintext_vgdb(&plain_bad, &factors, false)
        .await
        .expect("standard VGDB1 seal upgrade succeeds");
    assert!(std_sealed.is_vgdb1_container());
    assert!(!std_sealed.is_fips_mode());
}

#[tokio::test]
async fn vgdb1_concurrent_writer_generation_cas_conflict() {
    let dir = canonical_tempdir().unwrap();
    let db_path = dir.path().join("cas.vgdb");
    let pw = SecretBytes::from_slice(b"concurrent-cas-password-11");
    let factors = [LocalFactorInput::Password(&pw)];

    let c0 = LocalVaultClient::init(&db_path, "slot1", &factors, TEST_PASS_PARAMS, false)
        .await
        .expect("init");
    drop(c0);

    let writer1 = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("writer1 unlock");
    let writer2 = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("writer2 unlock");

    writer1
        .create_secret(login_dto("w1-secret", "from-w1", vec![]))
        .await
        .expect("writer1 write succeeds");

    // Writer 2 holds a stale loaded_generation and must fail with Conflict.
    let err = writer2
        .create_secret(login_dto("w2-secret", "from-w2", vec![]))
        .await
        .expect_err("stale writer2 commit must fail with Conflict");
    assert!(matches!(
        err,
        ClientError::Conflict | ClientError::Store(vaelguard_core::StoreError::Conflict)
    ));

    let expected_lock = dir.path().join(".cas.vgdb.lock");
    assert_eq!(
        sidecar_lock_path(&db_path).expect("sidecar lock path"),
        expected_lock
    );

    let verifier = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("verifier unlock");
    let items = verifier.list_secrets(false).await.expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].leaf_key.as_str(), "w1-secret");
}

#[tokio::test]
async fn merge_vgdb_with_options_require_fips_enforced() {
    let dir = canonical_tempdir().unwrap();
    let src_path = dir.path().join("src-std.vgdb");
    let dst_path = dir.path().join("dst-fips.vgdb");
    let pw = SecretBytes::from_slice(b"merge-fips-test-pw");
    let factors = [LocalFactorInput::Password(&pw)];

    let src = LocalVaultClient::init(&src_path, "slot1", &factors, TEST_PASS_PARAMS, false)
        .await
        .unwrap();
    let dst = LocalVaultClient::init_vgdb_with_options(
        &dst_path,
        "slot1",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::Vgdb1Fips,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .unwrap();
    let err = merge_vgdb_with_options(&dst, &src, MergeStrategy::KeepBoth, true)
        .await
        .expect_err("require_fips merge must fail");
    assert!(matches!(err, ClientError::FipsDisallowed(_)));
    let err2 = merge_vgdb(&dst, &src, MergeStrategy::KeepBoth)
        .await
        .expect_err("non-FIPS into FIPS merge must fail");
    assert!(matches!(err2, ClientError::FipsDisallowed(_)));
}

#[tokio::test]
async fn timed_clipboard_hmac_sha256_mode_verifies_and_clears() {
    let backend = Arc::new(InMemoryClipboard::new());
    let clip = TimedClipboard::new_fips(backend.clone()).expect("new_fips");
    assert_eq!(clip.digest_mode().await, ClipboardDigestMode::HmacSha256);

    let sec = SecretText::from_utf8(b"fips-clipboard-secret").unwrap();
    let _lease = clip
        .set_secret(&sec, std::time::Duration::from_millis(60))
        .await
        .expect("set_secret");
    tokio::time::sleep(std::time::Duration::from_millis(180)).await;
    assert!(backend.get_text().await.unwrap().is_none());
}

#[test]
fn dotenv_parser_preserves_vg_uri_fragments_and_multiline_quotes() {
    let input = b"\xEF\xBB\xBF\
# leading comment\n\
export DB_PASS=vg://prod/secrets/pg#password # trailing comment\n\
API_KEY='line1\nline2#not-comment'\n\
CERT_PEM=\"-----BEGIN-----\nABC\\\"DEF\n-----END-----\"\n\
EMPTY_VAL=\n";
    let entries = parse_dotenv_bytes(input).expect("parse_dotenv_bytes");
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].key, "DB_PASS");
    match &entries[0].value {
        DotenvValue::VgUri(uri) => {
            assert_eq!(uri.to_string(), "vg://prod/secrets/pg#password");
        }
        other @ DotenvValue::Literal(_) => panic!("expected VgUri, got {other:?}"),
    }
    assert_eq!(entries[1].key, "API_KEY");
    match &entries[1].value {
        DotenvValue::Literal(s) => assert_eq!(s.as_str(), "line1\nline2#not-comment"),
        other @ DotenvValue::VgUri(_) => panic!("expected literal, got {other:?}"),
    }
    assert_eq!(entries[2].key, "CERT_PEM");
    match &entries[2].value {
        DotenvValue::Literal(s) => {
            assert_eq!(s.as_str(), "-----BEGIN-----\nABC\"DEF\n-----END-----");
        }
        other @ DotenvValue::VgUri(_) => panic!("expected literal, got {other:?}"),
    }
    assert_eq!(entries[3].key, "EMPTY_VAL");

    assert!(parse_dotenv_bytes(b"FOO=bar\0baz\n").is_err());
    let oversized = vec![b'A'; vaelguard_client::MAX_DOTENV_BYTES + 1];
    assert!(parse_dotenv_bytes(&oversized).is_err());
}

#[test]
fn shell_trust_store_toml_parser_and_env_blocklist_enforce_boundaries() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("project");
    let sub_dir = cfg_dir.join("nested");
    std::fs::create_dir_all(&sub_dir).unwrap();
    let cfg_path = cfg_dir.join(SHELL_CONFIG_FILENAME);

    let toml_bytes = br#"
db = "personal"
vault = "app"

[env]
DATABASE_URL = "vg://app/secrets/pg#url"
APP_ENV = "staging"
"#;
    std::fs::write(&cfg_path, toml_bytes).unwrap();
    let parsed = parse_shell_config_toml(toml_bytes).expect("parse_shell_config_toml");
    assert_eq!(parsed.db.as_deref(), Some("personal"));
    assert_eq!(parsed.vault.as_deref(), Some("app"));
    assert_eq!(parsed.env.len(), 2);

    assert!(parse_shell_config_toml(b"unknown_key = 1\n").is_err());
    assert!(parse_shell_config_toml(b"[env]\n__VAELGUARD_X = '1'\n").is_err());

    for blocked in [
        "PATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "__VAELGUARD_EXPORTED",
        "BASH_FUNC_foo",
        "LC_ALL",
        "NU_PLUGIN",
        "TERM",
        "USER",
        "SSH_AUTH_SOCK",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "HISTFILE",
        "LANG",
        "TZ",
        "COMSPEC",
        "FPATH",
        "SHELL",
        "PWD",
        "OLDPWD",
        "SHLVL",
        "DOTNET_STARTUP_HOOKS",
        "COR_PROFILER",
        "CORECLR_PROFILER",
    ] {
        assert!(
            matches!(validate_shell_env_var(blocked), Err(ClientError::Forbidden)),
            "expected Forbidden for {blocked}"
        );
    }
    assert!(validate_shell_env_var("MY_APP_API_KEY").is_ok());

    let found = discover_shell_config(&sub_dir)
        .expect("discover_shell_config")
        .expect("some config");
    let now = floor_micros(Timestamp::now_utc()).unwrap();
    let mut store = ShellTrustStore::default();
    assert_eq!(
        store.check_bytes(&found, toml_bytes),
        ShellTrustStatus::Untrusted
    );
    let (_rec, _) = store.trust_file(&cfg_dir, now).expect("trust_file");
    assert_eq!(
        store.check_bytes(&found, toml_bytes),
        ShellTrustStatus::Trusted
    );
    assert_eq!(
        store.check_bytes(&found, b"db = \"tampered\"\n"),
        ShellTrustStatus::Modified
    );

    let trust_path = dir.path().join("cfg/shell_trust.json");
    save_shell_trust_store(&trust_path, &store).expect("save_shell_trust_store");
    let loaded = load_shell_trust_store(&trust_path).expect("load_shell_trust_store");
    assert_eq!(loaded, store);
    assert!(parse_shell_trust_json(b"{\"entries\":[{\"config_path\":\"/a\",\"sha256_hex\":\"bad\",\"trusted_at\":\"2026-01-01T00:00:00Z\"}]}").is_err());

    std::fs::remove_file(&cfg_path).unwrap();
    assert!(store.untrust_path(&cfg_dir));
    assert_eq!(store.entries, Vec::new());

    let entry = serde_json::json!({
        "config_path": cfg_path,
        "sha256_hex": "a".repeat(64),
        "trusted_at": "2026-01-01T00:00:00Z"
    });
    let single_json = serde_json::to_vec(&serde_json::json!({"entries": [entry.clone()]})).unwrap();
    assert!(parse_shell_trust_json(&single_json).is_ok());
    let mut duplicate = entry.clone();
    duplicate["sha256_hex"] = serde_json::json!("b".repeat(64));
    let dup_json = serde_json::to_vec(&serde_json::json!({"entries": [entry, duplicate]})).unwrap();
    assert!(matches!(
        parse_shell_trust_json(&dup_json),
        Err(ClientError::InvalidInput(_))
    ));
}

#[test]
fn dotenv_rejects_bare_cr_in_comments_and_bounds_64kib_without_realloc() {
    assert!(matches!(
        parse_dotenv_bytes(b"# comment\rEVIL=1\n"),
        Err(ClientError::InvalidInput(_))
    ));

    let max_val = "A".repeat(vaelguard_client::MAX_DOTENV_VALUE_BYTES);
    let ok_buf = format!("BIG=\"{max_val}\"\n");
    let entries = parse_dotenv_bytes(ok_buf.as_bytes()).expect("exact 64 KiB value allowed");
    assert_eq!(entries.len(), 1);
    let over_buf = format!("BIG=\"{max_val}B\"\n");
    assert!(matches!(
        parse_dotenv_bytes(over_buf.as_bytes()),
        Err(ClientError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn reviewer_m2_fixes_header_budget_fido2_revoked_p256_yubikey_parent_dir_and_cas() {
    use vaelguard_client::vgdb1_io::{Vgdb1DiskPersister, build_vgdb1_slots_from_rows};
    use vaelguard_core::{StoreError, VaultLocalUnlockSlot};
    use vaelguard_seal::{
        DEFAULT_VGDB1_CHUNK_SIZE, FactorManifest, MAX_VGDB1_HEADER_BYTES, OpenLimits,
        VGDB1_FIXED_HEADER_LEN, VGDB1_HEADER_MAC_LEN, Vgdb1CipherSuite, Vgdb1FactorHint,
        YubiKeyResponse,
    };
    use vaelguard_store::sqlite::{RamSnapshot, Vgdb1Persister};

    let dir = canonical_tempdir().unwrap();

    // Item 1: exact MAX_VGDB1_HEADER_BYTES accepted, +1 byte fails pre-commit.
    let mk = KeyBytes::new([0x33u8; 32]);
    let fido_keys: [KeyBytes; 8] =
        std::array::from_fn(|idx| KeyBytes::new([0x40 + u8::try_from(idx).unwrap(); 32]));
    let fido_inputs: [LocalFactorInput<'_>; 8] =
        std::array::from_fn(|idx| LocalFactorInput::Fido2HmacSecret(&fido_keys[idx]));
    let fido_descs =
        vec![vaelguard_seal::LocalFactorDescriptor::Fido2HmacSecret { salt: [0x11u8; 32] }; 8];
    let fido_manifest = FactorManifest {
        descriptors: fido_descs,
    };
    let mut rows: Vec<VaultLocalUnlockSlot> = Vec::new();
    let mut hint_rows: Vec<(Id, Vgdb1FactorHint)> = Vec::new();
    let now = floor_micros(Timestamp::now_utc()).unwrap();
    let root_id = Id::now_v7();
    let db_id = *root_id.as_bytes();
    let big_cred = "a".repeat(512);
    let big_hint_json = format!("{{\"rp_id\":\"example.com\",\"credential_id\":\"{big_cred}\"}}");
    let mut total_bytes = VGDB1_FIXED_HEADER_LEN + VGDB1_HEADER_MAC_LEN;
    let avail = MAX_VGDB1_HEADER_BYTES;
    for i in 0..64u8 {
        let slot_id = if i == 0 { root_id } else { Id::now_v7() };
        let (m_bytes, w_bytes) = vaelguard_seal::seal_local_mk_with_manifest_fips(
            &db_id,
            slot_id,
            1,
            &mk,
            &fido_manifest,
            &fido_inputs,
        )
        .unwrap();
        let label = format!("slot-{i:02}");
        let mut slot_cost = 28 + label.len() + m_bytes.len() + w_bytes.len();
        let mut slot_hints: Vec<Vgdb1FactorHint> = Vec::new();
        for f_idx in 0..8u8 {
            let h_cost = 4 + big_hint_json.len();
            if total_bytes + slot_cost + h_cost <= avail {
                slot_cost += h_cost;
                slot_hints.push(Vgdb1FactorHint {
                    factor_idx: f_idx,
                    factor_kind: LocalFactorKind::Fido2HmacSecret,
                    hint_json: big_hint_json.clone(),
                });
            }
        }
        if total_bytes + slot_cost > avail {
            break;
        }
        total_bytes += slot_cost;
        rows.push(VaultLocalUnlockSlot {
            id: slot_id,
            slot_label: label,
            factor_manifest: m_bytes,
            wrapped_local_mk: Some(w_bytes),
            status: vaelguard_core::KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        });
        hint_rows.extend(slot_hints.into_iter().map(|h| (slot_id, h)));
    }
    let mut rem = avail - total_bytes;
    assert!(rem < 4 + big_hint_json.len());
    let hint_overhead = "{\"rp_id\":\"example.com\",\"credential_id\":\"\"}".len();
    if rem >= 4 + hint_overhead + 2 {
        let cred_len = ((rem - 4 - hint_overhead) / 2) * 2;
        let target_slot_id = rows.last().unwrap().id;
        let used_idx = hint_rows.iter().filter(|h| h.0 == target_slot_id).count();
        if used_idx < 8 {
            let exact_hint = format!(
                "{{\"rp_id\":\"example.com\",\"credential_id\":\"{}\"}}",
                "b".repeat(cred_len)
            );
            assert_eq!(exact_hint.len(), hint_overhead + cred_len);
            hint_rows.push((
                target_slot_id,
                Vgdb1FactorHint {
                    factor_idx: u8::try_from(used_idx).unwrap(),
                    factor_kind: LocalFactorKind::Fido2HmacSecret,
                    hint_json: exact_hint,
                },
            ));
            total_bytes += 4 + hint_overhead + cred_len;
            rem = avail - total_bytes;
        }
    }
    for row in &mut rows {
        if rem == 0 {
            break;
        }
        let room = 64usize.saturating_sub(row.slot_label.len());
        let add = rem.min(room);
        row.slot_label.push_str(&"x".repeat(add));
        total_bytes += add;
        rem -= add;
    }
    assert_eq!(total_bytes, MAX_VGDB1_HEADER_BYTES);
    let (_, built_slots) =
        build_vgdb1_slots_from_rows(&rows, &hint_rows, Some(db_id), true, Vgdb1KdfPolicy::Fips)
            .expect("header at == MAX_VGDB1_HEADER_BYTES must build");
    let sealed_exact = vaelguard_seal::seal_vgdb1_container(
        &vaelguard_seal::Vgdb1SealParams {
            flags: VGDB1_FLAG_FIPS_MODE,
            cipher_suite: Vgdb1CipherSuite::Aes256CtrHmacSha256,
            kdf_policy: Vgdb1KdfPolicy::Fips,
            chunk_size: DEFAULT_VGDB1_CHUNK_SIZE,
            db_id,
            generation: 1,
            unlock_slots: built_slots,
        },
        &mk,
        b"SQLite format 3\0",
    )
    .expect("seal_vgdb1_container must accept exact 28-byte budget");
    let hdr_exact = vaelguard_seal::Vgdb1Header::decode_unverified(&sealed_exact).unwrap();
    assert_eq!(hdr_exact.header_len as usize, MAX_VGDB1_HEADER_BYTES);

    let mut overflow_rows = rows.clone();
    overflow_rows[0].slot_label.push('y');
    assert!(matches!(
        build_vgdb1_slots_from_rows(
            &overflow_rows,
            &hint_rows,
            Some(db_id),
            true,
            Vgdb1KdfPolicy::Fips
        ),
        Err(StoreError::Invalid)
    ));
    let pw = SecretBytes::from_slice(b"budget-test-pw");

    // Item 2: seal_plaintext --fips preserves FIDO2 salt AND reseals a revoked P-256 key.
    let fido_plain = dir.path().join("fido-revoked-p256.vgdb");
    let fido_secret = KeyBytes::new([0x77u8; 32]);
    let factors = [
        LocalFactorInput::Password(&pw),
        LocalFactorInput::Fido2HmacSecret(&fido_secret),
    ];
    let c_plain = LocalVaultClient::init_vgdb_with_options(
        &fido_plain,
        "pw+fido2",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::PlainSqlite,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init plain pw+fido2");
    let orig_slots = c_plain.list_unlock_slots().await.expect("list slots");
    let orig_manifest =
        FactorManifest::decode(&orig_slots[0].factor_manifest, &OpenLimits::standard()).unwrap();
    let orig_fido_salt = match &orig_manifest.descriptors[1] {
        vaelguard_seal::LocalFactorDescriptor::Fido2HmacSecret { salt } => *salt,
        other => panic!("expected Fido2HmacSecret, got {other:?}"),
    };
    let p256_meta = c_plain
        .generate_and_store_key(
            "revoked-p256",
            KeyKind::EcP256,
            KeyUsage::Signing,
            "old p256",
        )
        .await
        .expect("generate p256 key");
    c_plain
        .revoke_key(p256_meta.id, p256_meta.row_version)
        .await
        .expect("revoke p256 key");
    drop(c_plain);

    let sealed_fips = LocalVaultClient::seal_plaintext_vgdb(&fido_plain, &factors, true)
        .await
        .expect("seal_plaintext_vgdb --fips must preserve FIDO2 salt and handle revoked P-256 key");
    assert!(sealed_fips.is_fips_mode());
    assert!(sealed_fips.is_vgdb1_container());
    let revoked_meta = sealed_fips
        .get_key_meta(p256_meta.id)
        .await
        .expect("revoked key meta readable after reseal");
    assert!(revoked_meta.revoked_at.is_some());
    assert!(matches!(
        sealed_fips.reveal_key(p256_meta.id).await,
        Err(ClientError::KeyRevoked)
    ));
    drop(sealed_fips);

    let hdr = read_vgdb1_header_unverified(&fido_plain).expect("read upgraded header");
    let upgraded_manifest =
        FactorManifest::decode(&hdr.unlock_slots[0].factor_manifest, &OpenLimits::fips()).unwrap();
    let upgraded_fido_salt = match &upgraded_manifest.descriptors[1] {
        vaelguard_seal::LocalFactorDescriptor::Fido2HmacSecret { salt } => *salt,
        other => panic!("expected Fido2HmacSecret, got {other:?}"),
    };
    assert_eq!(
        upgraded_fido_salt, orig_fido_salt,
        "FIDO2 salt must be preserved"
    );

    let reopened = LocalVaultClient::unlock_with_options(&fido_plain, None, &factors, false, true)
        .await
        .expect("unlock upgraded VGDB1 with original FIDO2 factor");
    assert!(reopened.is_fips_mode());
    drop(reopened);

    // Item 7: YubiKey factor with require_fips returns FipsDisallowed.
    let yk = YubiKeyResponse::from_slice(&[0x55u8; 20]).unwrap();
    let yk_err = LocalVaultClient::unlock_with_options(
        &fido_plain,
        None,
        &[LocalFactorInput::YubiKeyResponse(&yk)],
        false,
        true,
    )
    .await
    .expect_err("YubiKey + require_fips must return FipsDisallowed");
    assert!(matches!(yk_err, ClientError::FipsDisallowed(_)));

    // Item 8: bare filename sidecar path AND existing 0o755 parent not chmodded.
    let bare_lock = sidecar_lock_path(std::path::Path::new("vault.vgdb")).expect("bare lock path");
    assert_eq!(bare_lock, std::path::Path::new("./.vault.vgdb.lock"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let existing_dir = dir.path().join("existing-755");
        std::fs::create_dir(&existing_dir).unwrap();
        std::fs::set_permissions(&existing_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let db_in_755 = existing_dir.join("test.vgdb");
        let _c = LocalVaultClient::init(
            &db_in_755,
            "slot1",
            &[LocalFactorInput::Password(&pw)],
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .expect("init inside existing 0755 dir");
        let mode_after = std::fs::metadata(&existing_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o755,
            "existing parent dir must not be chmodded to 0700"
        );
    }

    // Item 9: non-NotFound error on target path with expected_gen == 0 fails closed.
    let dir_as_db = dir.path().join("is-a-directory.vgdb");
    std::fs::create_dir(&dir_as_db).unwrap();
    let bad_persister = Vgdb1DiskPersister::new(
        dir_as_db,
        db_id,
        0,
        Vgdb1CipherSuite::XChaCha20Poly1305,
        Vgdb1KdfPolicy::Standard,
        DEFAULT_VGDB1_CHUNK_SIZE,
        mk,
        0,
    )
    .unwrap();
    let persist_err = bad_persister
        .persist_snapshot(RamSnapshot {
            sqlite_bytes: zeroize::Zeroizing::new(vec![0u8; 100]),
            slots: orig_slots,
        })
        .await
        .expect_err("directory path at expected_gen==0 must fail closed");
    assert!(matches!(
        persist_err,
        StoreError::Invalid | StoreError::Store
    ));
}

#[tokio::test]
async fn m6_astra_hardening_clipboard_backup_litestream_and_shell_trust() {
    use vaelguard_client::generate_litestream_config;

    // 1. TimedClipboard always uses HMAC-SHA256 regardless of constructor/mode.
    let backend = Arc::new(InMemoryClipboard::new());
    let clip_default = TimedClipboard::new(backend.clone()).expect("new");
    assert_eq!(
        clip_default.digest_mode().await,
        ClipboardDigestMode::HmacSha256
    );
    clip_default
        .set_digest_mode(ClipboardDigestMode::Blake3)
        .await;
    assert_eq!(
        clip_default.digest_mode().await,
        ClipboardDigestMode::HmacSha256
    );
    let clip_explicit = TimedClipboard::new_with_mode(backend.clone(), ClipboardDigestMode::Blake3)
        .expect("new_with_mode");
    assert_eq!(
        clip_explicit.digest_mode().await,
        ClipboardDigestMode::HmacSha256
    );
    clip_explicit
        .set_secret(
            &SecretText::new("m6-clip"),
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("set_secret");
    clip_explicit.clear_now().await.expect("clear_now");

    let dir = canonical_tempdir().unwrap();
    let vgdb_path = dir.path().join("m6-backup.vgdb");
    let pw = SecretBytes::from_slice(b"m6-backup-passphrase-2026");
    let client = LocalVaultClient::init_with_options(
        &vgdb_path,
        "slot1",
        &[LocalFactorInput::Password(&pw)],
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::Vgdb1Fips,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .expect("init fips vgdb1");

    // 2. VGDB1 backup_to refuses to overwrite an existing destination file.
    let existing_backup = dir.path().join("existing-backup.vgdb");
    std::fs::write(&existing_backup, b"sentinel-do-not-clobber").unwrap();
    let backup_err = client
        .backup_to(&existing_backup)
        .await
        .expect_err("VGDB1 backup_to must refuse existing destination");
    assert!(matches!(backup_err, ClientError::InvalidInput(_)));
    assert_eq!(
        std::fs::read(&existing_backup).unwrap(),
        b"sentinel-do-not-clobber"
    );

    // 3. generate_litestream_config propagates sniff/header errors on corrupt files.
    let corrupt_file = dir.path().join("corrupt.sqlite");
    std::fs::write(&corrupt_file, b"NOT_A_VALID_DB_MAGIC").unwrap();
    assert!(generate_litestream_config(&corrupt_file, "s3://bucket/key").is_err());

    let truncated_vgdb1 = dir.path().join("truncated-vgdb1.vgdb");
    std::fs::write(&truncated_vgdb1, b"VGDB1\0truncated").unwrap();
    assert!(generate_litestream_config(&truncated_vgdb1, "s3://bucket/key").is_err());

    // 4. load_shell_trust_store rejects group/world-writable files/dirs on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cfg_dir = dir.path().join("cfg-perm");
        std::fs::create_dir(&cfg_dir).unwrap();
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let trust_path = cfg_dir.join("shell_trust.json");
        save_shell_trust_store(&trust_path, &ShellTrustStore::default()).expect("save trust");

        std::fs::set_permissions(&trust_path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(matches!(
            load_shell_trust_store(&trust_path),
            Err(ClientError::InvalidInput(_))
        ));
        std::fs::set_permissions(&trust_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            load_shell_trust_store(&trust_path),
            Err(ClientError::InvalidInput(_))
        ));
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// Build a hand-sealed `VGDB1` FIPS container (known `local_mk`/DEK) whose
/// inner DEK slot and/or secret cell are sealed under the standard
/// (XChaCha20-Poly1305) config, so a steady-state FIPS-mode client can be
/// pointed at non-FIPS inner envelopes. The container header, cipher
/// suite, KDF policy, and unlock slot are all genuinely FIPS.
#[allow(clippy::too_many_lines)]
async fn build_manual_fips_container(
    dir: &std::path::Path,
    file_name: &str,
    dek_slot_fips: bool,
    cell_fips: bool,
) -> (std::path::PathBuf, Id) {
    use vaelguard_client::vgdb1_io::build_vgdb1_slots_from_rows;
    use vaelguard_core::{
        ActorKind, CreateSecretRequest, EncryptionMode, InstanceFlavor, KeyEpochLayer, KeyStatus,
        PathSegment, PrincipalKind, ScopeStatus, SecretAddressWrite, SlotLayer, StoreFormat, Vault,
        VaultKeyEpoch, VaultKeySlot, VaultKind, VaultLocalUnlockSlot, VaultScope, VaultSecret,
        VaultSlug, VaultStore, Vgpm2Codec, Vgpm2Payload, WrappedDekBody, slot_for_optional,
    };
    use vaelguard_seal::{
        ContextAad, DEFAULT_FIPS_PBKDF2_ITERATIONS, DEFAULT_VGDB1_CHUNK_SIZE, HeaderExt,
        KeyMaterial, SealConfig, VgEnvelope,
    };
    use vaelguard_store::sqlite::{
        LocalSqliteBootstrap, OpenOptions, RamSqlitePool, VaultSqlitePool,
        bootstrap_local_singleton, open_with_pool,
    };

    let local_mk = KeyBytes::new([0x11u8; 32]);
    let dek = KeyBytes::new([0x22u8; 32]);
    let scope_id = Id::now_v7();
    let vault_id = Id::now_v7();
    let dek_id = Id::now_v7();
    let key_slot_id = Id::now_v7();
    let unlock_slot_id = Id::now_v7();
    let secret_id = Id::now_v7();
    let seal_id = Id::now_v7();
    let db_id = *unlock_slot_id.as_bytes();
    let now = floor_micros(Timestamp::now_utc()).unwrap();

    let dek_aad = ContextAad::key_slot(
        scope_id,
        vault_id,
        SlotLayer::VaultDek,
        key_slot_id,
        dek_id,
        1,
        PrincipalKind::LocalMk,
        scope_id,
        None,
    )
    .expect("dek slot aad");
    let dek_body = WrappedDekBody {
        dek: KeyBytes::new(*dek.expose()),
    }
    .encode();
    let dek_config = if dek_slot_fips {
        SealConfig::symmetric_fips()
    } else {
        SealConfig::symmetric_default()
    };
    let wrapped_dek = VgEnvelope::seal(
        &dek_config,
        KeyMaterial::Symmetric(&local_mk),
        &HeaderExt {
            dek_id: Some(dek_id),
            dek_epoch: Some(1),
            slot_id: Some(key_slot_id),
            ..HeaderExt::default()
        },
        &dek_aad,
        dek_body.expose(),
    )
    .expect("seal dek slot");

    let pool = RamSqlitePool::open_ram_new().await.expect("open ram pool");
    let store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool)),
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open ram store");
    let bootstrap = LocalSqliteBootstrap {
        scope: VaultScope {
            id: scope_id,
            flavor: InstanceFlavor::User,
            status: ScopeStatus::Active,
            created_at: now,
            updated_at: now,
            row_version: 1,
        },
        vault: Vault {
            id: vault_id,
            scope_id,
            slug: VaultSlug::parse("default").expect("valid slug"),
            name: "Default".to_owned(),
            description: None,
            vault_kind: VaultKind::Personal,
            encryption_mode: EncryptionMode::ServerSealed,
            current_inner_key_id: dek_id,
            current_outer_key_id: None,
            rekey_required: false,
            sync_seq: 0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            row_version: 1,
        },
        epochs: vec![VaultKeyEpoch {
            vault_id,
            id: dek_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            created_at: now,
            retired_at: None,
        }],
        slots: vec![VaultKeySlot {
            vault_id,
            id: key_slot_id,
            key_id: dek_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            principal_kind: PrincipalKind::LocalMk,
            principal_id: scope_id,
            recipient_key_id: None,
            wrapped_key: wrapped_dek,
            status: KeyStatus::Active,
            expires_at: None,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        }],
    };
    bootstrap_local_singleton(store.provider(), false, false, &bootstrap)
        .await
        .expect("bootstrap manual container");

    let pw = SecretBytes::from_slice(b"fips-cell-password-1");
    let factors = [LocalFactorInput::Password(&pw)];
    let (manifest, wrapped_mk) = combine_factors_and_seal_local_mk_fips(
        &db_id,
        unlock_slot_id,
        1,
        &local_mk,
        &factors,
        DEFAULT_FIPS_PBKDF2_ITERATIONS,
    )
    .expect("seal fips unlock slot");
    store
        .create_local_unlock_slot(&VaultLocalUnlockSlot {
            id: unlock_slot_id,
            slot_label: "slot1".to_owned(),
            factor_manifest: manifest,
            wrapped_local_mk: Some(wrapped_mk),
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        })
        .await
        .expect("insert unlock slot");

    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(
        b"fips-cell-secret-value",
    )))
    .expect("encode cell");
    let cell_aad = ContextAad::secret_value(scope_id, vault_id, secret_id, seal_id, dek_id, 1)
        .expect("cell aad");
    let cell_config = if cell_fips {
        SealConfig::symmetric_fips()
    } else {
        SealConfig::symmetric_default()
    };
    let value_cipher = VgEnvelope::seal(
        &cell_config,
        KeyMaterial::Symmetric(&dek),
        &HeaderExt {
            dek_id: Some(dek_id),
            dek_epoch: Some(1),
            ..HeaderExt::default()
        },
        &cell_aad,
        encoded.expose(),
    )
    .expect("seal secret cell");
    let leaf = PathSegment::parse("fips-cell").expect("valid leaf");
    let secret = VaultSecret {
        id: secret_id,
        vault_id,
        group_id: None,
        group_slot: slot_for_optional(None),
        leaf_key: leaf.clone(),
        secret_type: "login".to_owned(),
        template_revision: 1,
        url: None,
        url_origin: None,
        username: None,
        sort_order: 0,
        icon_id: None,
        row_version: 1,
        created_at: now,
        updated_at: now,
        deleted_at: None,
        expires_at: None,
        disabled: false,
        created_by_kind: ActorKind::User,
        created_by_id: Some(scope_id),
        updated_by_kind: ActorKind::User,
        updated_by_id: Some(scope_id),
        value_cipher,
        value_seal_id: seal_id,
        value_key_id: dek_id,
        value_outer_key_id: None,
        notes_cipher: None,
        notes_seal_id: None,
        notes_key_id: None,
        notes_outer_key_id: None,
    };
    secret.validate().expect("valid secret row");
    store
        .create_secret(CreateSecretRequest {
            scope_id,
            secret,
            address: SecretAddressWrite::ByGroup {
                group_id: None,
                leaf_key: leaf,
            },
            fields: Vec::new(),
            tags: Vec::new(),
            audit: None,
        })
        .await
        .expect("insert secret row");

    let slot_rows = store
        .list_local_unlock_slots()
        .await
        .expect("list unlock slots");
    let sqlite_bytes = pool.snapshot_bytes().await.expect("snapshot sqlite");
    let (_, unlock_slots) =
        build_vgdb1_slots_from_rows(&slot_rows, &[], Some(db_id), true, Vgdb1KdfPolicy::Fips)
            .expect("build header slots");
    let sealed = vaelguard_seal::seal_vgdb1_container(
        &vaelguard_seal::Vgdb1SealParams {
            flags: VGDB1_FLAG_FIPS_MODE,
            cipher_suite: Vgdb1CipherSuite::Aes256CtrHmacSha256,
            kdf_policy: Vgdb1KdfPolicy::Fips,
            chunk_size: DEFAULT_VGDB1_CHUNK_SIZE,
            db_id,
            generation: 1,
            unlock_slots,
        },
        &local_mk,
        &sqlite_bytes,
    )
    .expect("seal fips container");
    let path = dir.join(file_name);
    std::fs::write(&path, sealed).expect("write container");
    drop(store);
    pool.close_and_zeroize();
    (path, secret_id)
}

#[tokio::test]
async fn fips_mode_client_fails_closed_on_non_fips_dek_slot_and_secret_cell() {
    let dir = canonical_tempdir().unwrap();
    let pw = SecretBytes::from_slice(b"fips-cell-password-1");
    let factors = [LocalFactorInput::Password(&pw)];

    // Case 1: non-FIPS DEK slot envelope inside a FIPS container/client.
    let (path_dek, secret_dek) =
        build_manual_fips_container(dir.path(), "fips-dek-standard.vgdb", false, false).await;
    let client_dek = LocalVaultClient::unlock_with_options(&path_dek, None, &factors, false, true)
        .await
        .expect("FIPS unlock slot and container must open");
    assert!(client_dek.is_fips_mode());
    let dek_err = client_dek
        .reveal_secret(secret_dek)
        .await
        .expect_err("non-FIPS DEK slot must fail closed in FIPS mode");
    assert!(
        matches!(dek_err, ClientError::FipsDisallowed(_)),
        "expected FipsDisallowed for non-FIPS DEK slot, got {dek_err:?}"
    );
    drop(client_dek);

    // Case 2: FIPS DEK slot, but the secret cell itself is non-FIPS.
    let (path_cell, secret_cell) =
        build_manual_fips_container(dir.path(), "fips-cell-standard.vgdb", true, false).await;
    let client_cell =
        LocalVaultClient::unlock_with_options(&path_cell, None, &factors, false, true)
            .await
            .expect("FIPS unlock slot and container must open");
    assert!(client_cell.is_fips_mode());
    let cell_err = client_cell
        .reveal_secret(secret_cell)
        .await
        .expect_err("non-FIPS secret cell must fail closed in FIPS mode");
    assert!(
        matches!(cell_err, ClientError::FipsDisallowed(_)),
        "expected FipsDisallowed for non-FIPS secret cell, got {cell_err:?}"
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
