//! End-to-end integration tests for `vaelsguard-client`:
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
use tempfile::tempdir;
use tokio::net::TcpListener;
use vaelsguard_client::{
    ClientError, LocalVaultClient, RemoteClient, generate_litestream_config, sync_vault,
};
use vaelsguard_core::api::{
    Base64Bytes, CertMetaInputDto, CertificatePayloadDto, CreateApiKeyRequestDto,
    CreateItemRequestDto, CreateVaultRequestDto, ItemPayloadDto, KeyFormatDto, KeyPayloadDto,
    LoginPayloadDto, NotePayloadDto, RevealItemResponseDto, SecretFieldDto, SecretPayloadDto,
    SshKeyAlgDto, SshPrivateKeyDto, UpdateItemRequestDto, WireKeyBytes, WireSecretBytes,
    WireSecretText,
};
use vaelsguard_core::{
    CertEncoding, KeyBytes, KeyUsage, KeyVisibility, SecretBytes, SecretText, VaultItemKind,
    VaultKind, VaultOwnerKind, VgUri,
};
use vaelsguard_seal::{LocalFactorInput, LocalPasswordParams};
use vaelsguard_server::{KEY_LEN, Settings, app_with};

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
    let dir = tempdir().unwrap();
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
        .create_item(
            personal.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Secret,
                path: "db/prod".to_owned(),
                folder_id: Some(folder.id),
                title: Some("Prod DB".to_owned()),
                tags: vec!["postgres".to_owned()],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::KvFields {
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
        .create_item(
            personal.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Login,
                path: "github/work".to_owned(),
                folder_id: None,
                title: Some("GitHub".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::new(SecretText::new("octocat")),
                    password: WireSecretText::new(SecretText::new("gh-pw-99")),
                    totp: None,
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
        .create_item(
            work.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Certificate,
                path: "tls/edge".to_owned(),
                folder_id: None,
                title: Some("Edge TLS".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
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
        .create_item(
            work.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Key,
                path: "ssh/deploy".to_owned(),
                folder_id: None,
                title: Some("Deploy SSH".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Key(KeyPayloadDto {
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
        .create_item(
            work.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Note,
                path: "runbook/failover".to_owned(),
                folder_id: None,
                title: Some("Failover".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Note(NotePayloadDto {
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
        .filter(|s| s.status == vaelsguard_core::KeyStatus::Active)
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
    let dir = tempdir().unwrap();
    let (base_url, _kek, server_handle) = spawn_live_server(dir.path()).await;

    // 1. RemoteClient session+CSRF sign-in -> issue API key -> use API key RemoteClient.
    let session_client = RemoteClient::new(&base_url).unwrap();
    let health = session_client.health().await.unwrap();
    assert!(health.vault);
    assert_eq!(health.sealed, Some(false));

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
            scopes: vec!["vault:read".to_owned(), "vault:write".to_owned()],
            expires_at: None,
        })
        .await
        .unwrap();

    let api_client = RemoteClient::with_api_key(&base_url, issued_key.key.into_inner()).unwrap();
    let me_api = api_client.me().await.unwrap();
    assert_eq!(me_api.token_id, Some(issued_key.api_key.id));

    let remote_vault = api_client
        .create_vault(&CreateVaultRequestDto {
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
        .create_item(
            remote_vault.id,
            &CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Secret,
                path: "cloud/token".to_owned(),
                folder_id: None,
                title: Some("Cloud Token".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"remote-v1")),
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
        .create_item(
            local_vault.id,
            CreateItemRequestDto {
                id: None,
                version_id: None,
                item_kind: VaultItemKind::Secret,
                path: "laptop/key".to_owned(),
                folder_id: None,
                title: Some("Laptop Key".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"local-v1")),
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
        [] as [vaelsguard_client::SyncConflict; 0]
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
        .list_items(remote_vault.id, Some(VaultItemKind::Secret), false, None)
        .await
        .unwrap();
    let remote_cloud = remote_items
        .into_iter()
        .find(|i| i.id == remote_only.id)
        .unwrap();
    api_client
        .update_item(
            remote_vault.id,
            remote_cloud.id,
            &UpdateItemRequestDto {
                expected_row_version: remote_cloud.row_version,
                version_id: None,
                path: "cloud/token".to_owned(),
                folder_id: None,
                title: Some("Cloud Token".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"remote-v2-wins-path")),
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
        .list_items(local_vault.id, Some(VaultItemKind::Secret), false, None)
        .await
        .unwrap();
    let local_cloud = local_items
        .into_iter()
        .find(|i| i.path == "cloud/token")
        .unwrap();
    local
        .update_item(
            local_vault.id,
            local_cloud.id,
            UpdateItemRequestDto {
                expected_row_version: local_cloud.row_version,
                version_id: None,
                path: "cloud/token".to_owned(),
                folder_id: None,
                title: Some("Cloud Token".to_owned()),
                tags: vec![],
                summary: None,
                payload: Some(ItemPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(SecretBytes::from_slice(b"local-v2-conflict-copy")),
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
        .reveal_item(
            remote_vault.id,
            api_client
                .list_items(remote_vault.id, Some(VaultItemKind::Secret), false, None)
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
        RevealItemResponseDto::ServerSealed {
            payload: ItemPayloadDto::Secret(SecretPayloadDto::Opaque { value }),
            ..
        } => assert_eq!(value.as_secret().expose(), b"local-v2-conflict-copy"),
        other => panic!("unexpected reveal response: {other:?}"),
    }

    server_handle.abort();
}
