//! End-to-end integration tests for `vaelguard-client`:
//! - `RemoteClient` over a live Axum `TcpListener` (session+CSRF & API key auth, `vg://` resolution)
//! - `LocalVaultClient` composite 2FA unlock, multi-vault & all 5 kinds, slot lifecycle, `lock()`
//! - `backup_to` (`VACUUM INTO`) & `generate_litestream_config`
//! - `sync_vault` bidirectional local <-> remote sync with `<path>-conflict-<ts>` preservation

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::time::Duration;

use ed25519_dalek::SigningKey;
use tokio::net::TcpListener;
use vaelguard_client::{
    ClientError, LocalVaultClient, RemoteClient, generate_litestream_config, sync_vault,
};
use vaelguard_core::api::{
    Base64Bytes, CertMetaInputDto, CertificatePayloadDto, CreateApiKeyRequestDto,
    CreateSecretRequestDto, CreateVaultRequestDto, KeyFormatDto, KeyPayloadDto, LoginPayloadDto,
    NotePayloadDto, RevealSecretResponseDto, SecretFieldDto, SecretPayloadDto, SshKeyAlgDto,
    SshPrivateKeyDto, UpdateSecretRequestDto, VaultPayloadDto, WireKeyBytes, WireSecretBytes,
    WireSecretText,
};
use vaelguard_core::{
    CertEncoding, KeyBytes, KeyUsage, KeyVisibility, SecretBytes, SecretText, VaultKind,
    VaultOwnerKind, VaultSecretKind, VgUri,
};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams};
use vaelguard_server::{KEY_LEN, Settings, app_with};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

fn ssh_ed25519_test_pub_blob() -> Vec<u8> {
    let vk = SigningKey::from_bytes(&[0x22u8; 32]).verifying_key();
    let mut out = Vec::new();
    let tag = b"ssh-ed25519";
    out.extend_from_slice(&u32::try_from(tag.len()).unwrap().to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&32u32.to_be_bytes());
    out.extend_from_slice(vk.as_bytes());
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
    auth_key[0] = 0x51;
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

#[tokio::test]
async fn local_composite_unlock_crud_backup_and_litestream() {
    let dir = canonical_tempdir().unwrap();
    let db_path = dir.path().join("local-vault.sqlite");
    let pw1 = SecretBytes::from_slice(b"correct-horse-battery-staple");
    let kf1 = SecretBytes::from_slice(&[0x7Au8; 32]);
    let factors_primary = [
        LocalFactorInput::Password(&pw1),
        LocalFactorInput::KeyFileBytes(&kf1),
    ];

    let mut client = LocalVaultClient::init(
        &db_path,
        "yubikey+passphrase",
        &factors_primary,
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .unwrap();

    // Multi-vault support on one local DB.
    let personal = client
        .create_vault("personal", "Personal", None, VaultKind::Personal)
        .await
        .unwrap();
    let work = client
        .create_vault(
            "work",
            "Work",
            Some("Production credentials"),
            VaultKind::Shared,
        )
        .await
        .unwrap();
    assert_eq!(client.list_vaults().await.unwrap().len(), 2);

    // All 5 item kinds in local vaults + folder creation.
    let folder = client
        .create_folder(personal.id, None, "Infra", None, None)
        .await
        .unwrap();

    client
        .create_secret(
            personal.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "db/prod".to_owned(),
                folder_id: Some(folder.id),
                title: Some("Prod DB".to_owned()),
                tags: vec!["postgres".to_owned()],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![
                        SecretFieldDto {
                            name: "username".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"pg_app")),
                        },
                        SecretFieldDto {
                            name: "password".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-pg-pass")),
                        },
                    ],
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    client
        .create_secret(
            personal.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Login,
                path: "github/work".to_owned(),
                folder_id: None,
                title: Some("GitHub".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::new(SecretText::new("octocat")),
                    password: WireSecretText::new(SecretText::new("gh-pw-99")),
                    totp: None,
                    hotp: None,
                    urls: vec![WireSecretText::new(SecretText::new("https://github.com"))],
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

    client
        .create_secret(
            work.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Certificate,
                path: "tls/edge".to_owned(),
                folder_id: None,
                title: Some("Edge TLS".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Certificate(CertificatePayloadDto {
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
                    subject: "CN=edge.example".to_owned(),
                    issuer: "CN=root.example".to_owned(),
                    serial: "01".to_owned(),
                    not_before: "2026-01-01T00:00:00.000000Z".to_owned(),
                    not_after: "2027-01-01T00:00:00.000000Z".to_owned(),
                }),
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    client
        .create_secret(
            work.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "ssh/deploy".to_owned(),
                folder_id: None,
                title: Some("Deploy SSH".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Ssh,
                    visibility: KeyVisibility::Private,
                    algorithm: "ssh-ed25519".to_owned(),
                    body: KeyFormatDto::SshParsed {
                        alg: SshKeyAlgDto::Ed25519,
                        pub_blob: Base64Bytes(ssh_ed25519_test_pub_blob()),
                        comment: "deploy@prod".to_owned(),
                        private: Some(SshPrivateKeyDto::Ed25519 {
                            seed: WireKeyBytes::new(KeyBytes::new([0x22u8; 32])),
                        }),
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

    client
        .create_secret(
            work.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Note,
                path: "runbook/failover".to_owned(),
                folder_id: None,
                title: Some("Failover".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(SecretText::new("Promote replica first.")),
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

    // vg:// resolution across vaults and #field extraction
    let db_pw_uri = VgUri::parse("vg://personal/secrets/db/prod#password").unwrap();
    assert_eq!(
        client.resolve_vg_uri(&db_pw_uri).await.unwrap().expose(),
        b"s3cr3t-pg-pass"
    );
    let login_user_uri = VgUri::parse("vg://personal/logins/github/work#username").unwrap();
    assert_eq!(
        client
            .resolve_vg_uri(&login_user_uri)
            .await
            .unwrap()
            .expose(),
        b"octocat"
    );
    let note_uri = VgUri::parse("vg://work/notes/runbook/failover").unwrap();
    assert_eq!(
        client.resolve_vg_uri(&note_uri).await.unwrap().expose(),
        b"Promote replica first."
    );

    // Add recovery slot + verify backup_to (`VACUUM INTO`) preserves both unlock slots.
    let recovery_bytes = KeyBytes::new([0xC3u8; 32]);
    let recovery_slot = client
        .add_unlock_slot(
            "paper-recovery-key",
            &[LocalFactorInput::Recovery(&recovery_bytes)],
            TEST_PASS_PARAMS,
        )
        .await
        .unwrap();
    assert_eq!(client.list_unlock_slots().await.unwrap().len(), 2);

    let backup_path = dir.path().join("backup-vault.sqlite");
    client.backup_to(&backup_path).await.unwrap();
    assert!(backup_path.exists());

    // Litestream YAML generation + rejection of unsafe values.
    let yaml = generate_litestream_config(&db_path, "s3://my-vault-bucket/replica").unwrap();
    assert!(yaml.contains("dbs:"));
    assert!(yaml.contains("s3://my-vault-bucket/replica"));
    assert!(generate_litestream_config(&db_path, "not-a-url").is_err());

    // Revoke recovery slot; revoking the sole remaining primary slot is refused!
    client
        .revoke_unlock_slot(recovery_slot.id, recovery_slot.row_version)
        .await
        .unwrap();
    let active_slots: Vec<_> = client
        .list_unlock_slots()
        .await
        .unwrap()
        .into_iter()
        .filter(|s| s.status == vaelguard_core::KeyStatus::Active)
        .collect();
    assert_eq!(active_slots.len(), 1);
    assert!(
        client
            .revoke_unlock_slot(active_slots[0].id, active_slots[0].row_version)
            .await
            .is_err()
    );

    // Explicit lock zeroizes local_mk and blocks operations.
    client.lock();
    assert!(client.is_locked());
    assert!(matches!(
        client.list_vaults().await,
        Err(ClientError::Locked)
    ));

    // Wrong 2FA combination fails; correct 2FA unlocks; backup unlocks via recovery key!
    let wrong_kf = SecretBytes::from_slice(&[0x00u8; 32]);
    assert!(matches!(
        LocalVaultClient::unlock(
            &db_path,
            None,
            &[
                LocalFactorInput::Password(&pw1),
                LocalFactorInput::KeyFileBytes(&wrong_kf),
            ],
            false
        )
        .await,
        Err(ClientError::AuthFailed)
    ));

    let unlocked = LocalVaultClient::unlock(&db_path, None, &factors_primary, false)
        .await
        .unwrap();
    assert_eq!(
        unlocked.resolve_vg_uri(&db_pw_uri).await.unwrap().expose(),
        b"s3cr3t-pg-pass"
    );

    let unlocked_backup = LocalVaultClient::unlock(
        &backup_path,
        Some(recovery_slot.id),
        &[LocalFactorInput::Recovery(&recovery_bytes)],
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        unlocked_backup
            .resolve_vg_uri(&note_uri)
            .await
            .unwrap()
            .expose(),
        b"Promote replica first."
    );
}

#[tokio::test]
async fn remote_client_session_and_api_key_and_bidirectional_sync_with_conflicts() {
    let dir = canonical_tempdir().unwrap();
    let (base_url, _kek, server_handle) = spawn_live_server(dir.path()).await;

    // 1. RemoteClient session+CSRF sign-in -> issue API key -> use API key RemoteClient.
    let session_client = RemoteClient::new(&base_url).unwrap();
    let health = session_client.health().await.unwrap();
    assert!(health.vault);
    assert_eq!(health.locked, Some(false));

    let admin_pw = SecretText::new("OwnerPassword#2026!");
    session_client
        .sign_in("owner@example.com", &admin_pw)
        .await
        .unwrap();
    let me_session = session_client.me().await.unwrap();
    assert!(me_session.is_admin);

    let issued_key = session_client
        .create_api_key(&CreateApiKeyRequestDto {
            name: "sdk-sync-key".to_owned(),
            user_id: None,
            scopes: vec![
                "vault:read".to_owned(),
                "vault:reveal".to_owned(),
                "vault:write".to_owned(),
                "vault:delete".to_owned(),
            ],
            expires_at: None,
        })
        .await
        .unwrap();

    let api_client = RemoteClient::with_api_key(&base_url, issued_key.key.into_inner()).unwrap();
    let me_api = api_client.me().await.unwrap();
    assert_eq!(me_api.token_id, Some(issued_key.api_key.id));

    let remote_vault = api_client
        .create_vault(&CreateVaultRequestDto {
            id: None,
            slug: "team-shared".to_owned(),
            name: "Team Shared".to_owned(),
            description: None,
            vault_kind: Some(VaultKind::Shared),
            owner_kind: Some(VaultOwnerKind::Tenant),
            encryption_mode: None,
            dek_id: None,
            initial_slots: vec![],
        })
        .await
        .unwrap();

    // Seed an initial remote item.
    let remote_only = api_client
        .create_secret(
            remote_vault.id,
            &CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "cloud/token".to_owned(),
                folder_id: None,
                title: Some("Cloud Token".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"remote-v1")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    // Verify RemoteClient::resolve_vg_uri works end-to-end.
    let cloud_uri = VgUri::parse("vg://team-shared/secrets/cloud/token").unwrap();
    assert_eq!(
        api_client
            .resolve_vg_uri(&cloud_uri)
            .await
            .unwrap()
            .expose(),
        b"remote-v1"
    );

    // 2. Initialize local vault and add a local-only item, then sync!
    let local_db = dir.path().join("sync-local.sqlite");
    let local_pw = SecretBytes::from_slice(b"sync-local-password-2026");
    let local = LocalVaultClient::init(
        &local_db,
        "local-pw",
        &[LocalFactorInput::Password(&local_pw)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .unwrap();
    let local_vault = local
        .create_vault("team-shared", "Team Shared", None, VaultKind::Shared)
        .await
        .unwrap();
    local
        .create_secret(
            local_vault.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "laptop/key".to_owned(),
                folder_id: None,
                title: Some("Laptop Key".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"local-v1")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    let first_sync = sync_vault(&local, local_vault.id, &api_client, remote_vault.id)
        .await
        .unwrap();
    assert_eq!(first_sync.pulled, 1);
    assert_eq!(first_sync.pushed, 1);
    assert_eq!(
        first_sync.conflicts,
        [] as [vaelguard_client::SyncConflict; 0]
    );

    // Confirm both sides now hold both secrets.
    let laptop_uri = VgUri::parse("vg://team-shared/secrets/laptop/key").unwrap();
    assert_eq!(
        api_client
            .resolve_vg_uri(&laptop_uri)
            .await
            .unwrap()
            .expose(),
        b"local-v1"
    );
    assert_eq!(
        local.resolve_vg_uri(&cloud_uri).await.unwrap().expose(),
        b"remote-v1"
    );

    // 3. Create a true dual-modification conflict on `cloud/token`!
    tokio::time::sleep(Duration::from_millis(20)).await;
    let remote_items = api_client
        .list_items(remote_vault.id, Some(VaultSecretKind::Secret), false, None)
        .await
        .unwrap();
    let remote_cloud = remote_items
        .into_iter()
        .find(|i| i.id == remote_only.id)
        .unwrap();
    api_client
        .update_secret(
            remote_vault.id,
            remote_cloud.secret_kind,
            remote_cloud.id,
            &UpdateSecretRequestDto {
                expected_row_version: remote_cloud.row_version,
                version_id: None,
                path: "cloud/token".to_owned(),
                folder_id: None,
                title: Some("Cloud Token".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"remote-v2-wins-path")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    let local_items = local
        .list_secrets(local_vault.id, Some(VaultSecretKind::Secret), false, None)
        .await
        .unwrap();
    let local_cloud = local_items
        .into_iter()
        .find(|i| i.path == "cloud/token")
        .unwrap();
    local
        .update_secret(
            local_vault.id,
            local_cloud.id,
            UpdateSecretRequestDto {
                expected_row_version: local_cloud.row_version,
                version_id: None,
                path: "cloud/token".to_owned(),
                folder_id: None,
                title: Some("Cloud Token".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"local-v2-conflict-copy")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    let conflict_sync = sync_vault(&local, local_vault.id, &api_client, remote_vault.id)
        .await
        .unwrap();
    assert_eq!(conflict_sync.conflicts.len(), 1);
    let conflict = &conflict_sync.conflicts[0];
    assert_eq!(conflict.path, "cloud/token");
    assert!(conflict.conflict_path.starts_with("cloud/token-conflict-"));

    // Original path holds remote value; conflict copy holds preserved local value on BOTH sides!
    assert_eq!(
        local.resolve_vg_uri(&cloud_uri).await.unwrap().expose(),
        b"remote-v2-wins-path"
    );
    let conflict_uri = VgUri::parse(&format!(
        "vg://team-shared/secrets/{}",
        conflict.conflict_path
    ))
    .unwrap();
    assert_eq!(
        local.resolve_vg_uri(&conflict_uri).await.unwrap().expose(),
        b"local-v2-conflict-copy"
    );
    match api_client
        .reveal_secret(
            remote_vault.id,
            VaultSecretKind::Secret,
            api_client
                .list_items(remote_vault.id, Some(VaultSecretKind::Secret), false, None)
                .await
                .unwrap()
                .into_iter()
                .find(|i| i.path == conflict.conflict_path)
                .unwrap()
                .id,
            None,
        )
        .await
        .unwrap()
    {
        RevealSecretResponseDto::ServerSealed {
            payload: VaultPayloadDto::Secret(SecretPayloadDto::Opaque { value, .. }),
            ..
        } => assert_eq!(value.as_secret().expose(), b"local-v2-conflict-copy"),
        other => panic!("unexpected reveal response: {other:?}"),
    }

    server_handle.abort();
}

#[tokio::test]
async fn m2_5_client_scopes_tls_litestream_uri_and_sync_hardening() {
    // 1. RemoteClient::new URL validation
    assert!(matches!(
        RemoteClient::new("http://user:pass@127.0.0.1:8787"),
        Err(ClientError::InvalidInput(_))
    ));
    assert!(matches!(
        RemoteClient::new("http://127.0.0.1:8787?foo=bar"),
        Err(ClientError::InvalidInput(_))
    ));
    assert!(matches!(
        RemoteClient::new("http://127.0.0.1:8787#frag"),
        Err(ClientError::InvalidInput(_))
    ));
    assert!(matches!(
        RemoteClient::new("http://vault.example.com"),
        Err(ClientError::InvalidInput(_))
    ));
    assert!(RemoteClient::new("https://vault.example.com").is_ok());
    assert!(RemoteClient::new("http://127.0.0.1:8787").is_ok());

    // 2. generate_litestream_config YAML/scheme validation
    let windows_yaml =
        generate_litestream_config(std::path::Path::new("C:\\vault\\db.sqlite"), "s3://b/k")
            .unwrap();
    assert!(windows_yaml.contains(r#""C:\\vault\\db.sqlite""#));
    let quoted_yaml =
        generate_litestream_config(std::path::Path::new("vault\"name.sqlite"), "s3://b/k").unwrap();
    assert!(quoted_yaml.contains(r#""vault\"name.sqlite""#));
    let dollar_yaml =
        generate_litestream_config(std::path::Path::new("vault$name.sqlite"), "s3://b/$key")
            .unwrap();
    assert!(dollar_yaml.contains(r#""vault\u0024name.sqlite""#));
    assert!(dollar_yaml.contains(r#""s3://b/\u0024key""#));
    assert!(matches!(
        generate_litestream_config(std::path::Path::new("vault\nname.sqlite"), "s3://b/k"),
        Err(ClientError::InvalidInput(_))
    ));
    assert!(matches!(
        generate_litestream_config(std::path::Path::new("vault.sqlite"), "s3://b\\key"),
        Err(ClientError::InvalidInput(_))
    ));
    assert!(matches!(
        generate_litestream_config(std::path::Path::new("/tmp/a\u{2028}b.sqlite"), "s3://b/k"),
        Err(ClientError::InvalidInput(_))
    ));
    assert!(matches!(
        generate_litestream_config(std::path::Path::new("/tmp/v.sqlite"), "https://b/k"),
        Err(ClientError::InvalidInput(_))
    ));
    let good_yaml =
        generate_litestream_config(std::path::Path::new("/tmp/vaelguard.sqlite"), "s3://b/k")
            .unwrap();
    assert!(good_yaml.contains("\"/tmp/vaelguard.sqlite\""));
    assert!(good_yaml.contains("\"s3://b/k\""));

    // 3. Live server: RemoteClient API key scopes, expires_at, RSA scalar error, and sync hardening
    let dir = canonical_tempdir().unwrap();
    let (base_url, _kek, server_handle) = spawn_live_server(dir.path()).await;

    let session_client = RemoteClient::new(&base_url).unwrap();
    session_client
        .sign_in("owner@example.com", &SecretText::new("OwnerPassword#2026!"))
        .await
        .unwrap();

    let read_only_key = session_client
        .create_api_key(&CreateApiKeyRequestDto {
            name: "ro".to_owned(),
            user_id: None,
            scopes: vec!["vault:read".to_owned()],
            expires_at: None,
        })
        .await
        .unwrap();
    let read_write_key = session_client
        .create_api_key(&CreateApiKeyRequestDto {
            name: "rw".to_owned(),
            user_id: None,
            scopes: vec!["vault:read".to_owned(), "vault:write".to_owned()],
            expires_at: None,
        })
        .await
        .unwrap();
    let reveal_key = session_client
        .create_api_key(&CreateApiKeyRequestDto {
            name: "rev".to_owned(),
            user_id: None,
            scopes: vec!["vault:read".to_owned(), "vault:reveal".to_owned()],
            expires_at: None,
        })
        .await
        .unwrap();
    let star_key = session_client
        .create_api_key(&CreateApiKeyRequestDto {
            name: "star".to_owned(),
            user_id: None,
            scopes: vec!["*".to_owned()],
            expires_at: None,
        })
        .await
        .unwrap();

    let read_only_client = RemoteClient::with_api_key(
        &base_url,
        SecretText::new(read_only_key.key.as_secret().as_str()),
    )
    .unwrap();
    let read_write_client = RemoteClient::with_api_key(
        &base_url,
        SecretText::new(read_write_key.key.as_secret().as_str()),
    )
    .unwrap();
    let rev_client = RemoteClient::with_api_key(
        &base_url,
        SecretText::new(reveal_key.key.as_secret().as_str()),
    )
    .unwrap();
    let star_client = RemoteClient::with_api_key(
        &base_url,
        SecretText::new(star_key.key.as_secret().as_str()),
    )
    .unwrap();

    assert!(read_only_client.list_vaults().await.is_ok());
    assert!(matches!(
        read_only_client
            .create_vault(&CreateVaultRequestDto {
                id: None,
                slug: "nope".to_owned(),
                name: "Nope".to_owned(),
                description: None,
                vault_kind: None,
                owner_kind: None,
                encryption_mode: None,
                dek_id: None,
                initial_slots: vec![],
            })
            .await,
        Err(ClientError::Forbidden)
    ));
    assert!(matches!(
        read_only_client.lock_server().await,
        Err(ClientError::Forbidden)
    ));
    assert!(matches!(
        read_only_client.list_api_keys().await,
        Err(ClientError::Forbidden)
    ));

    let v1 = read_write_client
        .create_vault(&CreateVaultRequestDto {
            id: None,
            slug: "sync-hardening".to_owned(),
            name: "Sync Hardening".to_owned(),
            description: None,
            vault_kind: Some(VaultKind::Shared),
            owner_kind: Some(VaultOwnerKind::Tenant),
            encryption_mode: None,
            dek_id: None,
            initial_slots: vec![],
        })
        .await
        .unwrap();
    let v2 = star_client
        .create_vault(&CreateVaultRequestDto {
            id: None,
            slug: "other-vault".to_owned(),
            name: "Other".to_owned(),
            description: None,
            vault_kind: Some(VaultKind::Shared),
            owner_kind: Some(VaultOwnerKind::Tenant),
            encryption_mode: None,
            dek_id: None,
            initial_slots: vec![],
        })
        .await
        .unwrap();

    let local_db = dir.path().join("local-hardened.sqlite");
    let pass = SecretBytes::from_slice(b"local-pass-hardened-1");
    let local = LocalVaultClient::init(
        &local_db,
        "primary",
        &[LocalFactorInput::Password(&pass)],
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .unwrap();
    let local_vault = local
        .create_vault("sync-hardening", "Sync Hardening", None, VaultKind::Shared)
        .await
        .unwrap();
    let local_infra_folder = local
        .create_folder(local_vault.id, None, "infra", None, None)
        .await
        .unwrap();

    let remote_folder = read_write_client
        .create_folder(
            v1.id,
            &vaelguard_core::api::CreateFolderRequestDto {
                id: Some(local_infra_folder.id),
                parent_id: None,
                name: Some("infra".to_owned()),
                icon: None,
                notes: None,
                inner_label_cipher: None,
                dek_epoch: None,
            },
        )
        .await
        .unwrap();
    let folder_item = read_write_client
        .create_secret(
            v1.id,
            &CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "infra/db".to_owned(),
                folder_id: Some(remote_folder.id),
                title: Some("Infra DB".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"db-secret")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    // read_write_client lacks vault:reveal -> Forbidden; rev_client succeeds!
    assert!(matches!(
        read_write_client
            .reveal_secret(v1.id, VaultSecretKind::Secret, folder_item.id, None)
            .await,
        Err(ClientError::Forbidden)
    ));
    assert!(
        rev_client
            .reveal_secret(v1.id, VaultSecretKind::Secret, folder_item.id, None)
            .await
            .is_ok()
    );

    // Expired item forbidden on RemoteClient::resolve_vg_uri
    read_write_client
        .create_secret(
            v1.id,
            &CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "expired/token".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: Some("1970-01-01T00:00:01Z".to_owned()),
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"old")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    let expired_uri = VgUri::parse("vg://sync-hardening/secrets/expired/token").unwrap();
    assert!(matches!(
        rev_client.resolve_vg_uri(&expired_uri).await,
        Err(ClientError::Forbidden)
    ));

    // RSA SSH private key refuses bare scalar extraction on resolve_vg_uri
    let mut rsa_pub_blob = Vec::new();
    let rsa_tag = b"ssh-rsa";
    rsa_pub_blob.extend_from_slice(&u32::try_from(rsa_tag.len()).unwrap().to_be_bytes());
    rsa_pub_blob.extend_from_slice(rsa_tag);
    rsa_pub_blob.extend_from_slice(&3u32.to_be_bytes());
    rsa_pub_blob.extend_from_slice(&[1, 0, 1]);
    rsa_pub_blob.extend_from_slice(&32u32.to_be_bytes());
    rsa_pub_blob.extend_from_slice(&[0x01; 32]);
    let rsa_fp = {
        use sha2::Digest as _;
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in sha2::Sha256::digest(&rsa_pub_blob) {
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    };
    read_write_client
        .create_secret(
            v1.id,
            &CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "ssh/rsa".to_owned(),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Ssh,
                    visibility: KeyVisibility::Private,
                    algorithm: "ssh-rsa".to_owned(),
                    body: KeyFormatDto::SshParsed {
                        alg: SshKeyAlgDto::Rsa,
                        pub_blob: Base64Bytes(rsa_pub_blob.clone()),
                        comment: String::new(),
                        private: Some(SshPrivateKeyDto::Rsa {
                            e_be: WireSecretBytes::new(SecretBytes::from_slice(&[1, 0, 1])),
                            p_be: WireSecretBytes::new(SecretBytes::from_slice(&[0x11; 16])),
                            q_be: WireSecretBytes::new(SecretBytes::from_slice(&[0x13; 16])),
                        }),
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: Some(vaelguard_core::api::KeyMetaInputDto {
                    key_usage: KeyUsage::Ssh,
                    key_kind: None,
                    visibility: KeyVisibility::Private,
                    algorithm: "ssh-rsa".to_owned(),
                    fingerprint: rsa_fp,
                    public_blob: Some(Base64Bytes(rsa_pub_blob)),
                    comment: None,
                }),
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();
    let rsa_uri = VgUri::parse("vg://sync-hardening/keys/ssh/rsa").unwrap();
    assert!(matches!(
        rev_client.resolve_vg_uri(&rsa_uri).await,
        Err(ClientError::InvalidInput(_))
    ));

    sync_vault(&local, local_vault.id, &star_client, v1.id)
        .await
        .unwrap();

    // Folder preserved on pull
    let local_items = local
        .list_secrets(local_vault.id, Some(VaultSecretKind::Secret), false, None)
        .await
        .unwrap();
    let synced_db = local_items.iter().find(|i| i.path == "infra/db").unwrap();
    assert_eq!(synced_db.folder_id, Some(local_infra_folder.id));

    // LocalVaultClient enforces expires_at on resolve_vg_uri
    assert!(matches!(
        local.resolve_vg_uri(&expired_uri).await,
        Err(ClientError::Forbidden)
    ));

    // Remote vault ID mismatch fails instead of overwriting binding
    assert!(matches!(
        sync_vault(&local, local_vault.id, &star_client, v2.id).await,
        Err(ClientError::Conflict)
    ));

    // Hard purge locally propagates ChangeOp::Delete to remote
    local
        .purge_secret(local_vault.id, synced_db.id, synced_db.row_version)
        .await
        .unwrap();
    sync_vault(&local, local_vault.id, &star_client, v1.id)
        .await
        .unwrap();
    let remote_after_purge = star_client
        .list_items(v1.id, Some(VaultSecretKind::Secret), true, None)
        .await
        .unwrap();
    assert!(!remote_after_purge.iter().any(|i| i.id == folder_item.id));

    // 4. RemoteClient typed resource routes E2E (slug+name, nested path, vault_id+item_id, versions, kind-mismatch, scopes)
    let created_sec = read_write_client
        .create_by_kind(
            "sync-hardening",
            VaultSecretKind::Secret,
            &CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "db/postgres".to_owned(),
                folder_id: None,
                title: Some("PG".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"pg-v1")),
                    }],
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    let updated_sec = read_write_client
        .update_by_name_or_id(
            "sync-hardening",
            VaultSecretKind::Secret,
            "db/postgres",
            &UpdateSecretRequestDto {
                expected_row_version: created_sec.row_version,
                version_id: None,
                path: "db/postgres".to_owned(),
                folder_id: None,
                title: Some("PG v2".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"pg-v2")),
                    }],
                    urls: vec![],
                    notes: WireSecretText::default(),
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
    assert_eq!(updated_sec.current_version_num, 2);

    let typed_secrets = read_only_client
        .list_by_kind("sync-hardening", VaultSecretKind::Secret, false, None)
        .await
        .unwrap();
    assert!(typed_secrets.iter().any(|s| s.id == created_sec.id));

    let by_slug_name = read_only_client
        .get_by_name_or_id("sync-hardening", VaultSecretKind::Secret, "db/postgres")
        .await
        .unwrap();
    let v1_id_str = v1.id.to_string();
    let sec_id_str = created_sec.id.to_string();
    let by_uuid = read_only_client
        .get_by_name_or_id(&v1_id_str, VaultSecretKind::Secret, &sec_id_str)
        .await
        .unwrap();
    assert_eq!(by_slug_name.secret.id, by_uuid.secret.id);

    let ver1_meta = read_only_client
        .get_version(
            "sync-hardening",
            VaultSecretKind::Secret,
            "db/postgres",
            "1",
        )
        .await
        .unwrap();
    assert_eq!(ver1_meta.version_num, 1);
    let ver_latest_meta = read_only_client
        .get_version(&v1_id_str, VaultSecretKind::Secret, &sec_id_str, "latest")
        .await
        .unwrap();
    assert_eq!(ver_latest_meta.version_num, 2);

    // Kind mismatch returns NotFound.
    assert!(matches!(
        read_only_client
            .get_by_name_or_id("sync-hardening", VaultSecretKind::Key, &sec_id_str)
            .await,
        Err(ClientError::NotFound)
    ));

    // Scope enforcement: vault:read cannot reveal typed routes.
    assert!(matches!(
        read_only_client
            .reveal_by_name_or_id(
                "sync-hardening",
                VaultSecretKind::Secret,
                "db/postgres",
                None
            )
            .await,
        Err(ClientError::Forbidden)
    ));
    assert!(matches!(
        read_only_client
            .reveal_version(
                "sync-hardening",
                VaultSecretKind::Secret,
                "db/postgres",
                "2"
            )
            .await,
        Err(ClientError::Forbidden)
    ));

    // Reveal specific version by number and by version_id UUID.
    match rev_client
        .reveal_version(
            "sync-hardening",
            VaultSecretKind::Secret,
            "db/postgres",
            "2",
        )
        .await
        .unwrap()
    {
        RevealSecretResponseDto::ServerSealed {
            version_num,
            payload: VaultPayloadDto::Secret(SecretPayloadDto::KvFields { fields, .. }),
            ..
        } => {
            assert_eq!(version_num, 2);
            assert_eq!(fields[0].value.as_secret().expose(), b"pg-v2");
        }
        other => panic!("unexpected typed reveal: {other:?}"),
    }
    match rev_client
        .reveal_version(
            &v1_id_str,
            VaultSecretKind::Secret,
            &sec_id_str,
            &ver1_meta.id.to_string(),
        )
        .await
        .unwrap()
    {
        RevealSecretResponseDto::ServerSealed {
            version_num,
            payload: VaultPayloadDto::Secret(SecretPayloadDto::KvFields { fields, .. }),
            ..
        } => {
            assert_eq!(version_num, 1);
            assert_eq!(fields[0].value.as_secret().expose(), b"pg-v1");
        }
        other => panic!("unexpected typed v1 reveal: {other:?}"),
    }

    // O(1) resolve_vg_uri works with rev_client, and vault:reveal-only key can reveal directly.
    let rev_only_key = session_client
        .create_api_key(&CreateApiKeyRequestDto {
            name: "rev-only".to_owned(),
            user_id: None,
            scopes: vec!["vault:reveal".to_owned()],
            expires_at: None,
        })
        .await
        .unwrap();
    let rev_only_client = RemoteClient::with_api_key(
        &base_url,
        SecretText::new(rev_only_key.key.as_secret().as_str()),
    )
    .unwrap();
    assert!(
        rev_only_client
            .reveal_by_name_or_id(
                "sync-hardening",
                VaultSecretKind::Secret,
                "db/postgres",
                None
            )
            .await
            .is_ok()
    );
    let pg_uri = VgUri::parse("vg://sync-hardening/secrets/db/postgres#password").unwrap();
    assert_eq!(
        rev_client.resolve_vg_uri(&pg_uri).await.unwrap().expose(),
        b"pg-v2"
    );

    // RemoteClient::restore_secret_version & update_folder.
    let restored_pg = star_client
        .restore_secret_version(
            v1.id,
            VaultSecretKind::Secret,
            created_sec.id,
            "1",
            Some(updated_sec.row_version),
        )
        .await
        .unwrap();
    assert_eq!(restored_pg.current_version_num, 3);
    assert_eq!(
        rev_client.resolve_vg_uri(&pg_uri).await.unwrap().expose(),
        b"pg-v1"
    );

    let cascade_item = read_write_client
        .create_secret(
            v1.id,
            &CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "infra/cascade-db".to_owned(),
                folder_id: Some(remote_folder.id),
                title: Some("Cascade DB".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"cascade-pw")),
                    urls: vec![],
                    notes: WireSecretText::default(),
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

    let renamed_folder = star_client
        .update_folder(
            v1.id,
            remote_folder.id,
            &vaelguard_core::api::UpdateFolderRequestDto {
                expected_row_version: remote_folder.row_version,
                parent_id: vaelguard_core::api::ParentIdPatch::Keep,
                name: Some("Platform".to_owned()),
                icon: Some("server".to_owned()),
                notes: None,
                inner_label_cipher: None,
                descendant_items: vec![],
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed_folder.name.as_deref(), Some("Platform"));
    assert_eq!(renamed_folder.icon.as_deref(), Some("server"));
    let moved_item = read_only_client
        .get_secret(v1.id, VaultSecretKind::Secret, cascade_item.id)
        .await
        .unwrap();
    assert_eq!(moved_item.secret.path, "platform/cascade-db");

    // Typed key revoke + trash/restore.
    star_client
        .revoke_key_by_name_or_id("sync-hardening", "ssh/rsa", None)
        .await
        .unwrap();
    assert!(matches!(
        rev_only_client
            .reveal_by_name_or_id("sync-hardening", VaultSecretKind::Key, "ssh/rsa", None)
            .await,
        Err(ClientError::KeyRevoked)
    ));
    star_client
        .delete_by_name_or_id(
            "sync-hardening",
            VaultSecretKind::Secret,
            "db/postgres",
            false,
            None,
        )
        .await
        .unwrap();
    star_client
        .restore_by_name_or_id("sync-hardening", VaultSecretKind::Secret, &sec_id_str, None)
        .await
        .unwrap();

    server_handle.abort();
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
