//! Milestone M2 integration & unit tests for `VGDB1` containers, `FIPS_MODE` enforcement,
//! plaintext-to-VGDB1 upgrades, concurrent CAS conflict, encrypted backups, `dotenv`, and
//! `shell_trust`.

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, ClientError, ClipboardBackend as _, ClipboardDigestMode,
    DetectedContainer, DotenvValue, InMemoryClipboard, InitVgdbOptions, LocalVaultClient,
    MergeStrategy, ProviderUnlockInputs, SHELL_CONFIG_FILENAME, ShellTrustStatus, ShellTrustStore,
    TimedClipboard, VgdbContainerMode, check_password_offline_for_mode,
    check_password_online_hibp_for_mode, discover_shell_config, export_vault_age, import_vault_age,
    load_shell_trust_store, merge_vgdb, merge_vgdb_with_options, parse_dotenv_bytes,
    parse_shell_config_toml, parse_shell_trust_json, read_vgdb1_header_unverified,
    save_shell_trust_store, sidecar_lock_path, sniff_container_format, sync_vault,
    unlock_with_required_providers_with_options, validate_shell_env_var,
};
use vaelguard_core::{
    Id, KeyBody, KeyBodyFormat, KeyBytes, KeyUsage, KeyVisibility, LocalFactorKind, LoginBody,
    PasskeyAlg, PasskeyBody, Payload, SecretBody, SecretBytes, SecretText, SshKeyAlg,
    SshPrivateKey, Timestamp, TotpAlg, TotpConfig, VaultKind, VaultSecretKind, floor_micros,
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

    let vault = client
        .create_vault("app", "App", None, VaultKind::Personal)
        .await
        .expect("create vault");
    let item = client
        .create_secret_payload(
            vault.id,
            None,
            "db/password",
            Some("DB Password"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                b"super-secret-value-1",
            ))),
            None,
            None,
        )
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

    // Reload from disk and decrypt secret.
    let mut reopened = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("unlock VGDB1");
    assert!(reopened.is_vgdb1_container());
    assert!(!reopened.is_fips_mode());
    let revealed = reopened
        .reveal_secret_payload(vault.id, item.id, None)
        .await
        .expect("reveal");
    match revealed {
        Payload::Secret(SecretBody::Opaque(s)) => assert_eq!(s.expose(), b"super-secret-value-1"),
        other => panic!("unexpected payload: {other:?}"),
    }
    reopened.lock();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn vgdb1_fips_suite2_and_comprehensive_fips_disallowed_enforcement() {
    let dir = canonical_tempdir().unwrap();
    let fips_path = dir.path().join("fips.vgdb");
    let std_path = dir.path().join("std.vgdb");
    let pw = SecretBytes::from_slice(b"correct-horse-fips-mode-99");
    let factors = [LocalFactorInput::Password(&pw)];

    // Initialize non-FIPS standard VGDB1 and verify require_fips = true refuses unlocking it.
    let std_client = LocalVaultClient::init(&std_path, "slot1", &factors, TEST_PASS_PARAMS, false)
        .await
        .expect("init std");
    let _std_vault = std_client
        .create_vault("std", "Std", None, VaultKind::Personal)
        .await
        .expect("create std vault");
    drop(std_client);
    let req_fips_err =
        LocalVaultClient::unlock_with_options(&std_path, None, &factors, false, true)
            .await
            .expect_err("require_fips must refuse non-FIPS DB");
    assert!(matches!(req_fips_err, ClientError::FipsDisallowed(_)));

    // Initialize strict FIPS VGDB1 (Suite 2 AES-256-CTR + HMAC-SHA256 + FLAG_FIPS_MODE).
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

    // Header on disk must carry FLAG_FIPS_MODE, Suite 2, and PBKDF2-SHA256.
    let hdr = read_vgdb1_header_unverified(&fips_path).expect("read header");
    assert_ne!(hdr.flags & VGDB1_FLAG_FIPS_MODE, 0);
    assert_eq!(hdr.cipher_suite, Vgdb1CipherSuite::Aes256CtrHmacSha256);
    assert_eq!(hdr.kdf_policy, Vgdb1KdfPolicy::Fips);

    // Reject --litestream + VGDB1 cleanly.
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

    let vault = fips_client
        .create_vault("fips-vault", "FIPS Vault", None, VaultKind::Personal)
        .await
        .expect("create vault");

    // 1. Disallow Argon2id & XChaCha20 at seal boundary + FIPS KDF combinator.
    let sealed_nonfips = SealConfig::symmetric_default();
    let test_aad =
        vaelguard_seal::ContextAad::local_mk(&[1u8; 16], Id::now_v7(), &[2u8; 32], 1).expect("aad");
    let fips_open_err = vaelguard_seal::VgEnvelope::seal(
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
        &fips_open_err,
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

    // 2. Disallow SHA-1 TOTP creation (and omitted-algorithm otpauth:// URI) & evaluation.
    let sha1_login_err = fips_client
        .create_secret_payload(
            vault.id,
            None,
            "auth/sha1-totp",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Login(LoginBody {
                username: SecretBytes::from_slice(b"alice"),
                password: SecretBytes::from_slice(b"pw"),
                totp: Some(TotpConfig {
                    alg: TotpAlg::Sha1,
                    digits: 6,
                    period_secs: 30,
                    secret: SecretBytes::from_slice(b"12345678901234567890"),
                }),
                urls: vec![],
                recovery_codes: vec![],
                custom_fields: vec![],
                notes: SecretBytes::from_slice(b""),
            }),
            None,
            None,
        )
        .await
        .expect_err("SHA-1 TOTP creation must fail with FipsDisallowed");
    assert!(matches!(sha1_login_err, ClientError::FipsDisallowed(_)));
    assert!(matches!(
        OtpAuthUri::parse_with_fips(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            true,
        ),
        Err(SealError::FipsDisallowed(_))
    ));
    let totp_secret = SecretBytes::from_slice(b"12345678901234567890");
    assert!(matches!(
        compute_totp_fips(TotpAlg::Sha1.into(), &totp_secret, 60, 30, 6, true),
        Err(SealError::FipsDisallowed(_))
    ));

    // SHA-256 TOTP succeeds in FIPS mode.
    let sha256_item = fips_client
        .create_secret_payload(
            vault.id,
            None,
            "auth/sha256-totp",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Login(LoginBody {
                username: SecretBytes::from_slice(b"alice"),
                password: SecretBytes::from_slice(b"pw"),
                totp: Some(TotpConfig {
                    alg: TotpAlg::Sha256,
                    digits: 6,
                    period_secs: 30,
                    secret: SecretBytes::from_slice(b"12345678901234567890123456789012"),
                }),
                urls: vec![],
                recovery_codes: vec![],
                custom_fields: vec![],
                notes: SecretBytes::from_slice(b""),
            }),
            None,
            None,
        )
        .await
        .expect("SHA-256 TOTP must succeed in FIPS mode");
    let code = fips_client
        .compute_secret_totp(vault.id, sha256_item.id, 60)
        .await
        .expect("compute SHA-256 TOTP");
    assert_eq!(code.code.as_str().len(), 6);

    // 3. Disallow Ed25519 Passkey.
    let pk_seed = [0x44u8; 32];
    let pk_pub = SigningKey::from_bytes(&pk_seed)
        .verifying_key()
        .to_bytes()
        .to_vec();
    let ed_pk_err = fips_client
        .create_passkey(
            vault.id,
            None,
            "auth/ed-pk",
            None,
            PasskeyBody {
                rp_id: SecretText::new("example.com"),
                rp_name: SecretText::new("Example"),
                user_name: SecretText::new("alice"),
                user_handle: SecretBytes::from_slice(b"u1"),
                credential_id: SecretBytes::from_slice(b"c1"),
                alg: PasskeyAlg::Ed25519,
                private_key: KeyBytes::new(pk_seed),
                public_key: pk_pub.clone(),
                sign_count: 0,
                backup_eligible: false,
                backup_state: false,
                custom_fields: vec![],
            },
        )
        .await
        .expect_err("Ed25519 passkey must be rejected in FIPS");
    assert!(matches!(ed_pk_err, ClientError::FipsDisallowed(_)));

    // 4. Disallow Ed25519 SSH key and KeyUsage::Age.
    let ssh_ed_err = fips_client
        .create_secret_payload(
            vault.id,
            None,
            "keys/ssh-ed",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Ssh,
                visibility: KeyVisibility::Private,
                algorithm: "ssh-ed25519".to_owned(),
                format: KeyBodyFormat::SshParsed {
                    alg: SshKeyAlg::Ed25519,
                    pub_blob: pk_pub,
                    comment: "test".to_owned(),
                    private: Some(SshPrivateKey::Ed25519 {
                        seed: KeyBytes::new(pk_seed),
                    }),
                },
            }),
            None,
            None,
        )
        .await
        .expect_err("Ed25519 SSH key must be rejected in FIPS");
    assert!(matches!(ssh_ed_err, ClientError::FipsDisallowed(_)));

    let age_key_err = fips_client
        .create_secret_payload(
            vault.id,
            None,
            "keys/age-key",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Age,
                visibility: KeyVisibility::Private,
                algorithm: "age".to_owned(),
                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                    b"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ47G8Q",
                )),
            }),
            None,
            None,
        )
        .await
        .expect_err("KeyUsage::Age must be rejected in FIPS");
    assert!(matches!(age_key_err, ClientError::FipsDisallowed(_)));

    // 5. Disallow `age` export/import, HIBP/offline leak check, `sync_vault`, Litestream, and non-FIPS->FIPS merge.
    let archive_path = dir.path().join("out.vga1.age");
    let age_pw = SecretText::new("age-archive-pass");
    let exp_err = export_vault_age(
        &fips_client,
        vault.id,
        &archive_path,
        &AgeExportTarget::Passphrase(age_pw.clone()),
        false,
    )
    .await
    .expect_err("age export must be rejected in FIPS");
    assert!(matches!(exp_err, ClientError::FipsDisallowed(_)));
    let imp_err = import_vault_age(
        &fips_client,
        "imp",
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
    let sync_err = sync_vault(&fips_client, vault.id, &remote, Id::now_v7())
        .await
        .expect_err("sync_vault must be rejected in FIPS");
    assert!(matches!(sync_err, ClientError::FipsDisallowed(_)));

    // Merge non-FIPS source into FIPS destination must fail with FipsDisallowed.
    let std_src = LocalVaultClient::unlock(&std_path, None, &factors, false)
        .await
        .expect("unlock std_src");
    let merge_err = merge_vgdb(&fips_client, &std_src, "std", MergeStrategy::KeepBoth)
        .await
        .expect_err("non-FIPS -> FIPS merge must be rejected");
    assert!(matches!(merge_err, ClientError::FipsDisallowed(_)));

    // Reopen FIPS DB with require_fips=true and verify encrypted backup_to writes a VGDB1 container (0600).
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

    // Unlock via providers with require_fips = true succeeds on FIPS DB and rejects non-FIPS DB.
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
#[allow(clippy::too_many_lines)]
async fn seal_plaintext_vgdb_upgrades_standard_and_fips_and_rejects_non_fips_items() {
    let dir = canonical_tempdir().unwrap();
    let plain_std = dir.path().join("legacy-std.vgdb");
    let plain_bad = dir.path().join("legacy-ed25519.vgdb");
    let pw = SecretBytes::from_slice(b"legacy-plaintext-password-01");
    let factors = [LocalFactorInput::Password(&pw)];

    // Create a legacy plaintext SQLite `.vgdb` and populate an AES/opaque secret.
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
    let v1 = c1
        .create_vault("legacy", "Legacy", None, VaultKind::Personal)
        .await
        .expect("create vault");
    let item1 = c1
        .create_secret_payload(
            v1.id,
            None,
            "api/token",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"tok-123"))),
            None,
            None,
        )
        .await
        .expect("create item");
    drop(c1);
    assert_eq!(
        sniff_container_format(&plain_std).unwrap(),
        DetectedContainer::PlainSqlite
    );

    // Upgrade plaintext -> VGDB1 FIPS.
    let mut upgraded = LocalVaultClient::seal_plaintext_vgdb(&plain_std, &factors, true)
        .await
        .expect("seal_plaintext_vgdb fips");
    assert!(upgraded.is_vgdb1_container());
    assert!(upgraded.is_fips_mode());
    let revealed = upgraded
        .reveal_secret_payload(v1.id, item1.id, None)
        .await
        .expect("reveal after upgrade");
    match revealed {
        Payload::Secret(SecretBody::Opaque(s)) => assert_eq!(s.expose(), b"tok-123"),
        other => panic!("unexpected: {other:?}"),
    }
    upgraded.lock();
    assert_eq!(
        sniff_container_format(&plain_std).unwrap(),
        DetectedContainer::Vgdb1
    );

    // Create plaintext `.vgdb` containing an Ed25519 passkey; FIPS upgrade MUST refuse with FipsDisallowed!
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
    let v2 = c2
        .create_vault("bad", "Bad", None, VaultKind::Personal)
        .await
        .expect("create vault 2");
    let seed = [0x44u8; 32];
    let pubk = SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes()
        .to_vec();
    c2.create_passkey(
        v2.id,
        None,
        "auth/legacy-ed",
        None,
        PasskeyBody {
            rp_id: SecretText::new("example.com"),
            rp_name: SecretText::new("Example"),
            user_name: SecretText::new("bob"),
            user_handle: SecretBytes::from_slice(b"u2"),
            credential_id: SecretBytes::from_slice(b"c2"),
            alg: PasskeyAlg::Ed25519,
            private_key: KeyBytes::new(seed),
            public_key: pubk,
            sign_count: 0,
            backup_eligible: false,
            backup_state: false,
            custom_fields: vec![],
        },
    )
    .await
    .expect("create legacy ed25519 passkey");
    drop(c2);

    let refuse_fips = LocalVaultClient::seal_plaintext_vgdb(&plain_bad, &factors, true)
        .await
        .expect_err("Ed25519 passkey must block FIPS seal upgrade");
    assert!(matches!(refuse_fips, ClientError::FipsDisallowed(_)));
    // File must remain untouched plaintext SQLite!
    assert_eq!(
        sniff_container_format(&plain_bad).unwrap(),
        DetectedContainer::PlainSqlite
    );
    // Standard (non-FIPS) VGDB1 seal upgrade succeeds cleanly.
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
    let vault = c0
        .create_vault("cas", "CAS", None, VaultKind::Personal)
        .await
        .expect("vault");
    drop(c0);

    let writer1 = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("writer1 unlock");
    let writer2 = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("writer2 unlock");

    // Writer 1 mutates first (generation increments on disk).
    writer1
        .create_secret_payload(
            vault.id,
            None,
            "w1/secret",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"from-w1"))),
            None,
            None,
        )
        .await
        .expect("writer1 write succeeds");

    // Writer 2 holds stale loaded_generation and MUST fail with ClientError::Conflict!
    let err = writer2
        .create_secret_payload(
            vault.id,
            None,
            "w2/secret",
            None,
            vec![],
            None,
            None,
            false,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"from-w2"))),
            None,
            None,
        )
        .await
        .expect_err("stale writer2 commit must fail with Conflict");
    assert!(matches!(
        err,
        ClientError::Conflict | ClientError::Store(vaelguard_core::StoreError::Conflict)
    ));

    // Sidecar lockfile path matches spec `<parent>/.<name>.vgdb.lock`.
    let expected_lock = dir.path().join(".cas.vgdb.lock");
    assert_eq!(
        sidecar_lock_path(&db_path).expect("sidecar lock path"),
        expected_lock
    );

    // Reloading confirms writer 1's item survived intact.
    let verifier = LocalVaultClient::unlock(&db_path, None, &factors, false)
        .await
        .expect("verifier unlock");
    let items = verifier
        .list_secrets(vault.id, Some(VaultSecretKind::Secret), false, None)
        .await
        .expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].path, "w1/secret");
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
    let _src_vault = src
        .create_vault("shared", "Shared", None, VaultKind::Personal)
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
    let err = merge_vgdb_with_options(&dst, &src, "shared", MergeStrategy::KeepBoth, true)
        .await
        .expect_err("require_fips merge must fail");
    assert!(matches!(err, ClientError::FipsDisallowed(_)));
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

    // NUL bytes and oversized files must be rejected.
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

    // Unknown fields and blocked env vars in `.vaelguard.toml` must fail closed.
    assert!(parse_shell_config_toml(b"unknown_key = 1\n").is_err());
    assert!(parse_shell_config_toml(b"[env]\n__VAELGUARD_X = '1'\n").is_err());

    // Blocked env vars: spec §3.3 full matrix.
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

    // Discover from subdirectory & verify Trust -> Modified -> Untrust lifecycle.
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

    // Item 6: untrust_path works even after `.vaelguard.toml` has been deleted, and duplicate config_path is rejected.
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
    // Item 10: bare `\r` inside a `#` comment MUST be rejected (not swallow following line).
    assert!(matches!(
        parse_dotenv_bytes(b"# comment\rEVIL=1\n"),
        Err(ClientError::InvalidInput(_))
    ));

    // Exact 64 KiB value accepted; 64 KiB + 1 rejected.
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
#[allow(clippy::too_many_lines)]
async fn reviewer_m2_fixes_header_budget_fido2_revoked_p256_yubikey_parent_dir_and_cas() {
    use vaelguard_client::vgdb1_io::{Vgdb1DiskPersister, build_vgdb1_slots_from_rows};
    use vaelguard_core::{KeyStatus, StoreError, VaultLocalUnlockSlot};
    use vaelguard_seal::{
        DEFAULT_VGDB1_CHUNK_SIZE, FactorManifest, MAX_VGDB1_HEADER_BYTES, OpenLimits,
        VGDB1_FIXED_HEADER_LEN, VGDB1_HEADER_MAC_LEN, Vgdb1CipherSuite, YubiKeyResponse,
    };
    use vaelguard_store::sqlite::{RamSnapshot, Vgdb1Persister};

    let dir = canonical_tempdir().unwrap();

    // Item 1: fixed slot wire budget is 28 bytes (matching seal/src/vgdb1.rs), so exact
    // MAX_VGDB1_HEADER_BYTES is accepted & matches `seal_vgdb1_container`, and +1 byte fails
    // pre-commit with StoreError::Invalid.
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
    let mut rows = Vec::new();
    let mut hint_rows = Vec::new();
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
        let mut slot_hints = Vec::new();
        for f_idx in 0..8u8 {
            let h_cost = 4 + big_hint_json.len();
            if total_bytes + slot_cost + h_cost <= avail {
                slot_cost += h_cost;
                slot_hints.push(vaelguard_core::VaultLocalFactorHint {
                    slot_id,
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
            wrapped_local_mk: w_bytes,
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        });
        hint_rows.extend(slot_hints);
    }
    let mut rem = avail - total_bytes;
    assert!(rem < 4 + big_hint_json.len());
    let hint_overhead = "{\"rp_id\":\"example.com\",\"credential_id\":\"\"}".len();
    if rem >= 4 + hint_overhead + 2 {
        let cred_len = ((rem - 4 - hint_overhead) / 2) * 2;
        let target_slot_id = rows.last().unwrap().id;
        let used_idx = hint_rows
            .iter()
            .filter(|h| h.slot_id == target_slot_id)
            .count();
        if used_idx < 8 {
            let exact_hint = format!(
                "{{\"rp_id\":\"example.com\",\"credential_id\":\"{}\"}}",
                "b".repeat(cred_len)
            );
            assert_eq!(exact_hint.len(), hint_overhead + cred_len);
            hint_rows.push(vaelguard_core::VaultLocalFactorHint {
                slot_id: target_slot_id,
                factor_idx: u8::try_from(used_idx).unwrap(),
                factor_kind: LocalFactorKind::Fido2HmacSecret,
                hint_json: exact_hint,
            });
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

    let mut overflow_rows = rows;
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

    // Item 2: `seal_plaintext_vgdb --fips` preserves `Fido2HmacSecret` salt AND cleanly re-seals
    // revoked FIPS-legal keys (e.g. revoked P-256 key).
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
    let v_plain = c_plain
        .create_vault("k", "Keys", None, VaultKind::Personal)
        .await
        .expect("vault");
    let p256_item = c_plain
        .create_secret_payload(
            v_plain.id,
            None,
            "keys/revoked-p256",
            Some("Old P256"),
            vec![],
            None,
            None,
            false,
            None,
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Signing,
                visibility: KeyVisibility::Private,
                algorithm: "ecdsa-p256".to_owned(),
                format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"p256-raw-key-bytes")),
            }),
            None,
            None,
        )
        .await
        .expect("create p256 key");
    c_plain
        .revoke_key_secret(v_plain.id, p256_item.id, p256_item.row_version)
        .await
        .expect("revoke p256 key");
    drop(c_plain);

    let sealed_fips = LocalVaultClient::seal_plaintext_vgdb(&fido_plain, &factors, true)
        .await
        .expect("seal_plaintext_vgdb --fips must preserve FIDO2 salt and handle revoked P-256 key");
    assert!(sealed_fips.is_fips_mode());
    assert!(sealed_fips.is_vgdb1_container());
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

    // Re-unlock with original factors works cleanly.
    let reopened = LocalVaultClient::unlock_with_options(&fido_plain, None, &factors, false, true)
        .await
        .expect("unlock upgraded VGDB1 with original FIDO2 factor");
    assert!(reopened.is_fips_mode());

    // Item 7: YubiKey factor in `unlock_with_options` with `require_fips = true` returns `FipsDisallowed`.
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

    // Item 8: bare filename sidecar path AND existing 0o755 parent directory is NOT chmod-ed to 0o700.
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

    // Item 9: non-NotFound error on target path with expected_gen == 0 must NOT be treated as new file.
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
            hints: vec![],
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

    // 1. TimedClipboard always uses HMAC-SHA256 regardless of constructor or set_digest_mode.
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

    // 3. generate_litestream_config propagates sniff/header errors on existing corrupt files.
    let corrupt_file = dir.path().join("corrupt.sqlite");
    std::fs::write(&corrupt_file, b"NOT_A_VALID_DB_MAGIC").unwrap();
    assert!(generate_litestream_config(&corrupt_file, "s3://bucket/key").is_err());

    let truncated_vgdb1 = dir.path().join("truncated-vgdb1.vgdb");
    std::fs::write(&truncated_vgdb1, b"VGDB1\0truncated").unwrap();
    assert!(generate_litestream_config(&truncated_vgdb1, "s3://bucket/key").is_err());

    // 4. load_shell_trust_store rejects group/world-writable shell_trust.json and parent dir on Unix.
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
