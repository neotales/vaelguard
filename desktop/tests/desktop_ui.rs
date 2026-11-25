//! Automated E2E, theme, AccessKit accessibility, and headless GPU render tests for `vaelsguard-desktop`.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::sync::Arc;

use rune::accesskit::Action as Ak;
use rune::render::{Gpu, OFFSCREEN_FORMAT, Offscreen, Renderer};
use rune::{Env, Runtime};
use serde_json::Value;
use tempfile::tempdir;
use tokio::net::TcpListener;
use vaelsguard_client::ClientError;
use vaelsguard_core::api::{
    Base64Bytes, CertMetaInputDto, CertificatePayloadDto, CreateItemRequestDto, ItemPayloadDto,
    KeyFormatDto, KeyPayloadDto, LoginPayloadDto, NotePayloadDto, SecretFieldDto, SecretPayloadDto,
    UpdateItemRequestDto, WireSecretBytes, WireSecretText,
};
use vaelsguard_core::{
    CertEncoding, KeyBytes, KeyUsage, KeyVisibility, SecretBytes, SecretText, VaultItemKind,
    VaultKind,
};
use vaelsguard_desktop::{
    BackendMode, DesktopApp, DesktopBackend, ExpiryState, MAX_THEME_JSON_BYTES, RevealedPayload,
    ThemeLoadError, ThemePreset, ThemeState, app_spec, classify_expiry, load_theme_json,
    preset_theme_json, view,
};
use vaelsguard_seal::LocalPasswordParams;
use vaelsguard_server::{KEY_LEN, Settings, app_with};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

fn find_a11y_node<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    if v["key"] == key {
        return Some(v);
    }
    v["children"]
        .as_array()?
        .iter()
        .find_map(|c| find_a11y_node(c, key))
}

fn ssh_ed25519_public_blob(pub_bytes: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    let tag = b"ssh-ed25519";
    out.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&32u32.to_be_bytes());
    out.extend_from_slice(&pub_bytes);
    out
}

async fn spawn_live_server(
    dir: &std::path::Path,
) -> (String, KeyBytes, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");
    let origin = base_url.clone();
    let host = format!("127.0.0.1:{port}");

    let mut auth_key = [0u8; KEY_LEN];
    auth_key[0] = 0x42;
    let kek = KeyBytes::new([0x33u8; 32]);

    let settings = Settings::new(dir.join("server.sqlite"))
        .with_key(auth_key)
        .with_admin("owner@example.com", "OwnerPassword#2026!")
        .with_allowed_hosts([host])
        .with_allowed_origins([origin])
        .with_initial_vault_kek(KeyBytes::new(*kek.expose()));

    let router = app_with(settings).await.unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    (base_url, kek, handle)
}

#[test]
fn theme_presets_and_custom_json_validation() {
    let mut state = ThemeState::default();
    assert_eq!(state.preset(), Some(ThemePreset::Dark));
    assert_eq!(state.active_label(), "Vaelsguard Dark");
    let dark_kit = state.kit();
    assert!(dark_kit.c.text_base.luminance() > dark_kit.c.bg_base.luminance());

    // Switch live to Light preset.
    state.set_preset(ThemePreset::Light);
    assert_eq!(state.preset(), Some(ThemePreset::Light));
    assert_eq!(state.active_label(), "Vaelsguard Light");
    let light_kit = state.kit();
    assert!(light_kit.c.bg_base.luminance() > light_kit.c.text_base.luminance());

    // Switch live to High Contrast preset.
    state.set_preset(ThemePreset::HighContrast);
    assert_eq!(state.preset(), Some(ThemePreset::HighContrast));
    let hc_kit = state.kit();
    assert!(hc_kit.forced.is_some());
    let hc_contrast =
        (hc_kit.c.text_base.luminance() + 0.05) / (hc_kit.c.bg_base.luminance() + 0.05);
    assert!(
        hc_contrast >= 18.0,
        "expected >= 18:1 contrast, got {hc_contrast}"
    );

    // Every built-in preset produces valid Rune theme JSON.
    for preset in ThemePreset::ALL {
        let json = preset_theme_json(preset);
        let parsed = load_theme_json(&json, preset.is_dark()).unwrap();
        assert_eq!(parsed.name, preset.label());
    }

    // Custom valid JSON theme loads and activates cleanly.
    let custom_json = r##"{
        "name": "Nordic Slate",
        "blend": { "mode": "srgb", "over": "bg" },
        "dark": {
            "bg": "#11161d",
            "surface": "#1a222d",
            "text": "#eef2f7",
            "accent": "#38bdf8",
            "danger": "#f87171"
        }
    }"##;
    state.apply_json(custom_json, true).unwrap();
    assert_eq!(state.preset(), None);
    assert_eq!(state.active_label(), "Nordic Slate");
    let custom_kit = state.kit();
    assert!(custom_kit.c.text_base.luminance() > custom_kit.c.bg_base.luminance());

    // Invalid JSON must be rejected without mutating the active theme.
    let invalid_err = state.apply_json("{not valid json", true).unwrap_err();
    assert!(matches!(invalid_err, ThemeLoadError::InvalidTheme(_)));
    assert_eq!(state.active_label(), "Nordic Slate");

    // Missing required token (`accent`) must return MissingToken without panicking.
    let missing_tok_json = r##"{
        "name": "Incomplete",
        "dark": { "bg": "#111111", "text": "#ffffff" }
    }"##;
    let tok_err = load_theme_json(missing_tok_json, true).unwrap_err();
    assert_eq!(tok_err, ThemeLoadError::MissingToken("accent"));

    // Missing requested appearance section must fail gracefully.
    let light_err = load_theme_json(custom_json, false).unwrap_err();
    assert!(matches!(light_err, ThemeLoadError::InvalidTheme(_)));

    // Oversized custom theme JSON (> MAX_THEME_JSON_BYTES) must be rejected without mutating state.
    let padding = " ".repeat(MAX_THEME_JSON_BYTES + 32);
    let oversized_json = format!(
        "{{\"name\":\"Big\",{padding}\"dark\":{{\"bg\":\"#000\",\"text\":\"#fff\",\"accent\":\"#0ff\"}}}}"
    );
    let oversized_err = state.apply_json(&oversized_json, true).unwrap_err();
    assert!(matches!(oversized_err, ThemeLoadError::Oversized { .. }));
    assert_eq!(state.active_label(), "Nordic Slate");

    // Non-ASCII 3-byte hex string like "#éa" must fail cleanly without panicking in rune-core's hex().
    let non_ascii_hex = r##"{
        "name": "BadUtf8Hex",
        "dark": { "bg": "#éa", "text": "#ffffff", "accent": "#38bdf8" }
    }"##;
    let hex_err = load_theme_json(non_ascii_hex, true).unwrap_err();
    assert!(matches!(hex_err, ThemeLoadError::InvalidTheme(_)));

    // Non-numeric value in "numbers" must be rejected.
    let non_numeric_num = r##"{
        "name": "BadNumberType",
        "numbers": { "radius": "12" },
        "dark": { "bg": "#111111", "text": "#ffffff", "accent": "#38bdf8" }
    }"##;
    let num_type_err = load_theme_json(non_numeric_num, true).unwrap_err();
    assert!(matches!(num_type_err, ThemeLoadError::InvalidTheme(_)));

    // f64 that overflows f32::INFINITY (e.g. 1e300) in "numbers" must be rejected before Rune.
    let overflow_num = r##"{
        "name": "OverflowNumber",
        "numbers": { "radius": 1e300 },
        "dark": { "bg": "#111111", "text": "#ffffff", "accent": "#38bdf8" }
    }"##;
    let overflow_err = load_theme_json(overflow_num, true).unwrap_err();
    assert!(matches!(overflow_err, ThemeLoadError::InvalidTheme(_)));
}

#[tokio::test]
async fn backend_e2e_local_2fa_crud_backup_litestream_and_remote_sync() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("desktop-local.sqlite");
    let keyfile_path = dir.path().join("desktop.keyfile");
    std::fs::write(&keyfile_path, vec![0xA5u8; 64]).unwrap();

    let pw = SecretBytes::from_slice(b"correct-horse-battery-staple-2026");
    let mut backend = DesktopBackend::new();

    // 1. Local 1-file SQLite init with 2FA (passphrase + keyfile).
    backend
        .init_local(
            &db_path,
            "passphrase+keyfile",
            Some(&pw),
            Some(keyfile_path.as_path()),
            None,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    assert!(backend.is_local_unlocked());
    assert_eq!(backend.unlock_slots().len(), 1);

    // 2. Multi-vault creation.
    let personal = backend
        .create_vault("personal", "Personal", None, VaultKind::Personal)
        .await
        .unwrap();
    let work = backend
        .create_vault(
            "work",
            "Work Ops",
            Some("Production keys & certs"),
            VaultKind::Shared,
        )
        .await
        .unwrap();
    assert_eq!(backend.vaults().len(), 2);

    // 3. CRUD across all 5 item kinds: Secret, Certificate, Key, Login, Note.
    let secret_item = backend
        .create_item(
            personal.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Secret,
                path: "db/postgres".to_owned(),
                folder_id: None,
                title: Some("Postgres DB".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![
                        SecretFieldDto {
                            name: "username".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"pg_admin")),
                        },
                        SecretFieldDto {
                            name: "password".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v1")),
                        },
                    ],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    // Update secret item to v2.
    let updated_secret = backend
        .update_item(
            personal.id,
            secret_item.id,
            UpdateItemRequestDto {
                expected_row_version: secret_item.row_version,
                version_id: None,
                path: "db/postgres".to_owned(),
                folder_id: None,
                title: Some("Postgres DB".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v2")),
                    }],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();
    assert_eq!(updated_secret.current_version_num, 2);

    let cert_item = backend
        .create_item(
            work.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Certificate,
                path: "tls/ingress".to_owned(),
                folder_id: None,
                title: Some("Ingress TLS".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: Some("2020-01-01T00:00:00.000000Z".to_owned()),
                payload: Some(ItemPayloadDto::Certificate(CertificatePayloadDto {
                    encoding: CertEncoding::Der,
                    leaf: Base64Bytes(vec![
                        0x30, 0x0b, 0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x01,
                        0x00,
                    ]),
                    chain: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: Some(CertMetaInputDto {
                    encoding: Some(CertEncoding::Der),
                    fingerprint: None,
                    subject: "CN=edge.internal".to_owned(),
                    issuer: "CN=root-ca.internal".to_owned(),
                    serial: "0A1B".to_owned(),
                    not_before: "2019-01-01T00:00:00.000000Z".to_owned(),
                    not_after: "2020-01-01T00:00:00.000000Z".to_owned(),
                }),
                login_index: vec![],
            },
        )
        .await
        .unwrap();
    assert_eq!(
        classify_expiry(cert_item.expires_at.as_deref()),
        ExpiryState::Expired
    );

    let _ssh_pub_item = backend
        .create_item(
            work.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Key,
                path: "ssh/bastion-pub".to_owned(),
                folder_id: None,
                title: Some("Bastion SSH".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Ssh,
                    visibility: KeyVisibility::Public,
                    algorithm: "ssh-ed25519".to_owned(),
                    body: KeyFormatDto::SshParsed {
                        alg: vaelsguard_core::api::SshKeyAlgDto::Ed25519,
                        pub_blob: Base64Bytes(ssh_ed25519_public_blob([0x22u8; 32])),
                        comment: "bastion@ops".to_owned(),
                        private: None,
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let priv_key_item = backend
        .create_item(
            work.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Key,
                path: "signing/artifact".to_owned(),
                folder_id: None,
                title: Some("Artifact Signing Key".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Signing,
                    visibility: KeyVisibility::Private,
                    algorithm: "hmac-sha256".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(&[0x77u8; 32])),
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let _login_item = backend
        .create_item(
            personal.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Login,
                path: "forge/admin".to_owned(),
                folder_id: None,
                title: Some("Git Forge".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::new(SecretText::new("ops-admin")),
                    password: WireSecretText::new(SecretText::new("forge-pw-99")),
                    totp: None,
                    urls: vec![WireSecretText::new(SecretText::new("https://git.internal"))],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: WireSecretText::new(SecretText::new("")),
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let _note_item = backend
        .create_item(
            work.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Note,
                path: "runbook/recovery".to_owned(),
                folder_id: None,
                title: Some("Recovery Runbook".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(SecretText::new("Verify quorum before failover.")),
                    tags: vec![],
                    custom_fields: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    // 4. Inspect metadata, Reveal, Hide & Wipe, Key revocation.
    let cert_detail = backend.select_item(work.id, cert_item.id).await.unwrap();
    assert_eq!(
        cert_detail.cert_meta.as_ref().unwrap().subject,
        "CN=edge.internal"
    );

    let revealed = backend
        .reveal_item(personal.id, secret_item.id, None)
        .await
        .unwrap();
    assert_eq!(revealed.as_display_text(), "password: s3cr3t-v2");
    match &revealed.payload {
        RevealedPayload::SecretKv { fields } => {
            assert_eq!(fields[0].value.expose(), b"s3cr3t-v2");
        }
        other => panic!("unexpected revealed payload: {other:?}"),
    }
    assert!(!format!("{backend:?}").contains("s3cr3t-v2"));
    assert!(!format!("{backend:?}").contains("correct-horse-battery-staple-2026"));
    backend.hide_revealed();
    assert!(backend.revealed().is_none());

    // Revoke private key and verify reveal fails with KeyRevoked.
    let key_detail = backend
        .select_item(work.id, priv_key_item.id)
        .await
        .unwrap();
    let key_rv = key_detail.key_meta.as_ref().unwrap().row_version;
    backend
        .revoke_key(work.id, priv_key_item.id, key_rv)
        .await
        .unwrap();
    let rev_err = backend
        .reveal_item(work.id, priv_key_item.id, None)
        .await
        .unwrap_err();
    assert!(matches!(rev_err, ClientError::KeyRevoked));

    // 5. Add recovery slot, VACUUM INTO backup, Litestream YAML, and Lock zeroization.
    let recovery_key = KeyBytes::new([0xC3u8; 32]);
    backend
        .add_recovery_slot("paper-recovery", &recovery_key, TEST_PASS_PARAMS)
        .await
        .unwrap();
    assert_eq!(backend.unlock_slots().len(), 2);

    let backup_path = dir.path().join("desktop-backup.sqlite");
    backend.backup_to(&backup_path).await.unwrap();
    assert!(backup_path.exists());

    let yaml = backend
        .generate_litestream_config("s3://vaelsguard-bucket/desktop")
        .unwrap();
    assert!(yaml.contains("dbs:"));
    assert!(yaml.contains("s3://vaelsguard-bucket/desktop"));
    assert!(backend.generate_litestream_config("ftp://bad").is_err());

    backend.lock();
    assert!(!backend.is_local_unlocked());
    assert!(backend.revealed().is_none());
    assert!(backend.vaults().is_empty());
    assert!(backend.items().is_empty());
    assert!(matches!(
        backend.reveal_item(personal.id, secret_item.id, None).await,
        Err(ClientError::Locked)
    ));

    // 6. Restore / unlock the VACUUM INTO backup using recovery key alone.
    let mut restored_backend = DesktopBackend::new();
    restored_backend
        .unlock_local(
            &backup_path,
            None,
            None,
            None,
            None,
            Some(&recovery_key),
            false,
        )
        .await
        .unwrap();
    assert!(restored_backend.is_local_unlocked());
    assert_eq!(restored_backend.vaults().len(), 2);

    // 7. Remote vaelsguard-server connect, lock/unlock, API keys, roles/members/audit & sync_vault!
    let (base_url, kek, server_handle) = spawn_live_server(dir.path()).await;
    let admin_pw = SecretText::new("OwnerPassword#2026!");
    restored_backend
        .connect_remote_password(&base_url, "owner@example.com", &admin_pw)
        .await
        .unwrap();
    assert!(restored_backend.is_remote_connected());
    assert!(!restored_backend.remote_status().unwrap().locked);
    assert!(!restored_backend.roles().is_empty());
    assert!(!restored_backend.members().is_empty());

    // Lock & Unlock via KEK hex.
    let locked_status = restored_backend.lock_remote().await.unwrap();
    assert!(locked_status.locked);
    let mut kek_hex = String::with_capacity(64);
    for b in kek.expose() {
        use std::fmt::Write as _;
        let _ = write!(&mut kek_hex, "{b:02x}");
    }
    let unlocked_status = restored_backend
        .unlock_remote_hex(SecretText::new(kek_hex), Some("test-kek".to_owned()))
        .await
        .unwrap();
    assert!(!unlocked_status.locked);

    // Create API key, authenticate a remote session with it, then revoke it.
    let created_key = restored_backend
        .create_remote_api_key(
            "desktop-sync",
            vec![
                "vault:read".to_owned(),
                "vault:write".to_owned(),
                "audit:read".to_owned(),
            ],
            None,
        )
        .await
        .unwrap();
    let api_key_id = created_key.meta.id;
    let api_key_secret = created_key.secret_key.clone();
    let api_key_raw_copy = api_key_secret.as_str().to_owned();
    assert!(format!("{created_key:?}").contains("[redacted]"));
    assert!(!format!("{restored_backend:?}").contains(&api_key_raw_copy));
    assert!(!format!("{restored_backend:?}").contains("OwnerPassword#2026!"));

    let mut api_backend = DesktopBackend::new();
    api_backend.set_mode(BackendMode::Remote);
    api_backend
        .connect_remote_api_key(&base_url, api_key_secret)
        .await
        .unwrap();
    let remote_vault = api_backend
        .create_vault(
            "cloud-personal",
            "Cloud Personal",
            None,
            VaultKind::Personal,
        )
        .await
        .unwrap();
    assert!(!api_backend.audit().is_empty());
    assert!(!restored_backend.remote_audit().is_empty());

    restored_backend.refresh_remote_metadata().await.unwrap();

    // Sync local `personal` vault to remote `cloud-personal` vault!
    let report1 = restored_backend
        .sync_vault_with_remote(personal.id, remote_vault.id)
        .await
        .unwrap();
    assert!(
        report1.pushed >= 2,
        "expected local Secret + Login pushed, got {report1:?}"
    );
    assert!(report1.conflicts.is_empty());

    // Add an item remotely and pull it into local via sync_vault_with_remote.
    api_backend
        .create_item(
            remote_vault.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Note,
                path: "cloud/welcome".to_owned(),
                folder_id: None,
                title: Some("Cloud Note".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(SecretText::new("Synced from server")),
                    tags: vec![],
                    custom_fields: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let report2 = restored_backend
        .sync_vault_with_remote(personal.id, remote_vault.id)
        .await
        .unwrap();
    assert!(
        report2.pulled >= 1,
        "expected remote note pulled, got {report2:?}"
    );
    restored_backend.select_vault(personal.id).await.unwrap();
    assert!(
        restored_backend
            .items()
            .iter()
            .any(|it| it.path == "cloud/welcome"),
        "synced remote note must exist in local vault"
    );

    restored_backend
        .revoke_remote_api_key(api_key_id)
        .await
        .unwrap();
    assert!(
        restored_backend
            .api_keys()
            .iter()
            .find(|k| k.id == api_key_id)
            .unwrap()
            .revoked_at
            .is_some()
    );

    assert!(restored_backend.last_created_api_key().is_some());
    let locked_again = restored_backend.lock_remote().await.unwrap();
    assert!(locked_again.locked);
    assert!(restored_backend.last_created_api_key().is_none());

    server_handle.abort();
}

#[test]
fn headless_rune_ui_accessibility_and_gpu_render() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ui-vault.sqlite");
    let pw = SecretBytes::from_slice(b"ui-test-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    let (vault_id, secret_id) = rt_tokio.block_on(async {
        backend
            .init_local(
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                None,
                TEST_PASS_PARAMS,
                false,
            )
            .await
            .unwrap();
        let personal = backend
            .create_vault("personal", "Personal", None, VaultKind::Personal)
            .await
            .unwrap();
        let sec = backend
            .create_item(
                personal.id,
                CreateItemRequestDto {
                    id: None,
                    version_id: None,
                    item_kind: VaultItemKind::Secret,
                    path: "api/stripe".to_owned(),
                    folder_id: None,
                    title: Some("Stripe Key".to_owned()),
                    tags: vec![],
                    summary: None,
                    disabled: false,
                    expires_at: None,
                    payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::Opaque {
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"sk_test_123456")),
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: None,
                    login_index: vec![],
                },
            )
            .await
            .unwrap();
        let _cert = backend
            .create_item(
                personal.id,
                CreateItemRequestDto {
                    id: None,
                    version_id: None,
                    item_kind: VaultItemKind::Certificate,
                    path: "tls/api".to_owned(),
                    folder_id: None,
                    title: Some("API Cert".to_owned()),
                    tags: vec![],
                    summary: None,
                    disabled: false,
                    expires_at: Some("2020-01-01T00:00:00.000000Z".to_owned()),
                    payload: Some(ItemPayloadDto::Certificate(CertificatePayloadDto {
                        encoding: CertEncoding::Der,
                        leaf: Base64Bytes(vec![
                            0x30, 0x0b, 0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x01,
                            0x00,
                        ]),
                        chain: vec![],
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: Some(CertMetaInputDto {
                        encoding: Some(CertEncoding::Der),
                        fingerprint: None,
                        subject: "CN=api.internal".to_owned(),
                        issuer: "CN=ca.internal".to_owned(),
                        serial: "01".to_owned(),
                        not_before: "2019-01-01T00:00:00.000000Z".to_owned(),
                        not_after: "2020-01-01T00:00:00.000000Z".to_owned(),
                    }),
                    login_index: vec![],
                },
            )
            .await
            .unwrap();
        (personal.id, sec.id)
    });
    let _ = vault_id;

    let app = DesktopApp::with_runtime(rt_tokio, backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // 1. Verify AccessKit accessibility tree for header, vaults, kind tabs, and entries.
    let tree = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&tree, "app-title").unwrap()["role"],
        "heading"
    );
    assert!(find_a11y_node(&tree, "header-bar").is_some());
    assert!(find_a11y_node(&tree, "mode-switcher").is_some());
    assert_eq!(
        find_a11y_node(&tree, "status-badge").unwrap()["name"],
        "Local Unlocked"
    );
    assert!(find_a11y_node(&tree, "theme-selector-trigger").is_some());
    assert!(find_a11y_node(&tree, "lock-toggle-btn").is_some());
    assert!(find_a11y_node(&tree, "backup-sync-btn").is_some());
    assert!(find_a11y_node(&tree, "vault-personal").is_some());
    assert!(find_a11y_node(&tree, "kind-secret").is_some());
    assert!(find_a11y_node(&tree, "kind-certificate").is_some());
    assert!(find_a11y_node(&tree, "kind-key").is_some());
    assert!(find_a11y_node(&tree, "kind-login").is_some());
    assert!(find_a11y_node(&tree, "kind-note").is_some());

    let entry_key = format!("entry-{secret_id}");
    assert!(find_a11y_node(&tree, &entry_key).is_some());

    // 2. Click entry -> Reveal -> verify AccessKit hides revealed secret -> SecretCopy -> Hide & Wipe.
    assert!(rt.accessibility_action(&entry_key, Ak::Click, None));
    rt.frame(0.0);
    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "reveal-toggle-btn").is_some());
    assert!(find_a11y_node(&tree, "copy-secret-btn").is_some());
    assert!(find_a11y_node(&tree, "masked-secret-placeholder").is_some());

    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let revealed = rt.state.backend.revealed().unwrap();
    assert_eq!(revealed.as_display_text(), "sk_test_123456");
    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "revealed-payload-box").is_some());
    assert!(
        !tree.to_string().contains("sk_test_123456"),
        "AccessKit tree must NEVER contain revealed secret plaintext"
    );

    assert!(rt.accessibility_action("copy-secret-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.active_copy.is_some());

    // Hide & wipe revealed secret.
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_none());

    // 3. Filter entries by Certificate tab.
    assert!(rt.accessibility_action("kind-certificate", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.items().len(), 1);
    assert_eq!(
        rt.state.backend.items()[0].item_kind,
        VaultItemKind::Certificate
    );

    // 4. Switch themes Dark -> Light -> HighContrast and render a full headless GPU frame via Gpu::headless().
    assert_eq!(rt.state.theme.preset(), Some(ThemePreset::Dark));
    rt.update(|s, _| s.theme.set_preset(ThemePreset::Light));
    rt.frame(0.0);
    assert_eq!(rt.state.theme.preset(), Some(ThemePreset::Light));
    assert_eq!(rt.state.theme.active_label(), "Vaelsguard Light");

    rt.update(|s, _| s.theme.set_preset(ThemePreset::HighContrast));
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(rt.state.theme.preset(), Some(ThemePreset::HighContrast));
    assert!(!rt.instances.is_empty());

    let gpu = Gpu::headless();
    let mut renderer = Renderer::new(&gpu.device, OFFSCREEN_FORMAT);
    let target = Offscreen::new(&gpu.device, 1280, 820);
    renderer.prepare(
        &gpu.device,
        &gpu.queue,
        &mut rt.text.atlas,
        &rt.instances,
        (1280, 820),
    );
    let mut encoder = gpu.device.create_command_encoder(&Default::default());
    renderer.draw(&mut encoder, &target.view, [0.0; 4]);
    target.copy(&mut encoder);
    gpu.queue.submit([encoder.finish()]);
    let pixels = target.read(&gpu.device);
    assert_eq!(pixels.len(), 1280 * 820 * 4);
    let (px_chunks, _) = pixels.as_chunks::<4>();
    assert!(
        px_chunks
            .iter()
            .any(|px| px[3] > 0 && px.as_slice() != &pixels[..4]),
        "headless GPU frame must render distinct UI pixels"
    );

    // 5. Populate sensitive fields, verify redacted Debug, then call on_lock() and verify full wipe.
    rt.update(|s, _| {
        s.local_passphrase_edit.replace_text("PendingPassphrase#1");
        s.entry_secret_edit.replace_text("PendingEntrySecret#2");
        s.entry_username_edit.replace_text("PendingUser#2b");
        s.entry_url_edit.replace_text("https://secret.example.test");
        s.remote_auth_secret_edit.replace_text("PendingRemoteKey#3");
    });
    let app_dbg = format!("{:?}", rt.state);
    assert!(!app_dbg.contains("PendingPassphrase#1"));
    assert!(!app_dbg.contains("PendingEntrySecret#2"));
    assert!(!app_dbg.contains("PendingUser#2b"));
    assert!(!app_dbg.contains("PendingRemoteKey#3"));

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    assert!(!rt.state.backend.is_local_unlocked());
    assert!(!rt.state.backend.is_remote_connected());
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.state.active_copy.is_none());
    assert!(rt.state.local_passphrase_edit.text.is_empty());
    assert!(rt.state.entry_secret_edit.text.is_empty());
    assert!(rt.state.entry_username_edit.text.is_empty());
    assert!(rt.state.entry_url_edit.text.is_empty());
    assert!(rt.state.remote_auth_secret_edit.text.is_empty());

    let tree = rt.accessibility_json();
    let pw_box = find_a11y_node(&tree, "local-passphrase-input").unwrap();
    let inner_pw = find_a11y_node(pw_box, "input").unwrap();
    assert_eq!(inner_pw["role"], "password-input");
    // Simulate typing into the secure field and ensure plaintext never appears in the a11y tree.
    rt.update(|s, _| s.local_passphrase_edit.replace_text("TopSecretPass#99"));
    rt.frame(0.0);
    let tree_after = rt.accessibility_json();
    let json_dump = tree_after.to_string();
    assert!(
        !json_dump.contains("TopSecretPass#99"),
        "secure TextInput must never expose plaintext in accessibility tree"
    );

    let spec = app_spec();
    assert_eq!(spec.title, "Vaelsguard");
    assert_eq!(spec.size, (1280.0, 820.0));
}
