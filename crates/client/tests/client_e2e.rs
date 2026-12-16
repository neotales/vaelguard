//! End-to-end integration tests for `vaelguard-client` (Mark 2):
//! - local singleton `.vgdb` composite unlock, CRUD, backup, Litestream
//! - remote `/api/v1` server (`vaelguard-server`) session + API-key auth,
//!   `sync_vault` bidirectional sync with conflict copies, `ssh_sign`
//! - `StoreModeMismatch` for `remote_server` SQLite DBs and fail-closed
//!   rejection of pre-Mark-2 database family markers

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::time::Duration;

use tokio::net::TcpListener;
use vaelguard_client::{
    ClientError, InitVgdbOptions, LocalVaultClient, RemoteClient, VgdbContainerMode,
    generate_litestream_config, sync_vault,
};
use vaelguard_core::api::{
    Base64Bytes, CreateApiKeyRequestDto, CreateCertDto, CreateGroupDto, CreateSecretDto,
    CreateVaultDto, RevealSecretRequestDto, SecretFieldDto, SecretTagDto, SshSignRequestDto,
    UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    CertEncoding, FieldTypeHint, KeyBytes, KeyKind, KeyUsage, SecretBytes, SecretKey, SecretText,
};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams};
use vaelguard_server::{KEY_LEN, RateLimitSettings, Settings, app_with};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

/// Generate an OpenSSH private-key PEM fixture for `kind` via the seal crate.
fn ssh_fixture(kind: KeyKind) -> (String, String) {
    let body = vaelguard_seal::generate_key(kind, KeyUsage::Ssh, "test@vaelguard", false).unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(material) = body.format else {
        panic!("expected unified ssh key");
    };
    let pem = vaelguard_seal::encrypt_openssh_private_key_with_rounds(&material, None, 4, false)
        .unwrap()
        .to_string();
    let line = vaelguard_seal::format_openssh_public_key(&material).unwrap();
    (pem, line)
}

fn field(name: &str, hint: FieldTypeHint, encrypted: bool, value: &str) -> SecretFieldDto {
    SecretFieldDto {
        name: name.to_owned(),
        type_hint: hint,
        encrypted,
        value: Some(WireSecretText::from_str_slice(value)),
        ..SecretFieldDto::default()
    }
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
        .with_instance_flavor(vaelguard_core::InstanceFlavor::Business)
        .with_rate_limits(RateLimitSettings {
            enabled: false,
            auth_per_minute: 600,
            api_per_minute: 6000,
        })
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
    let db_path = dir.path().join("local.vgdb");
    let pw1 = SecretBytes::from_slice(b"correct-horse-battery-staple");
    let kf1 = SecretBytes::from_slice(&[0x7Au8; 32]);
    let factors_primary = [
        LocalFactorInput::Password(&pw1),
        LocalFactorInput::KeyFileBytes(&kf1),
    ];

    let mut client = LocalVaultClient::init(
        &db_path,
        "password+keyfile",
        &factors_primary,
        TEST_PASS_PARAMS,
        false,
    )
    .await
    .unwrap();
    assert!(client.is_vgdb1_container());
    assert!(!client.is_fips_mode());
    let vault = client.vault().await.unwrap();
    assert_eq!(vault.slug.as_str(), "default");
    assert_eq!(vault.id, client.vault_id());

    // Folder + login item with plain custom field, tags, notes, URL.
    let infra = client
        .create_group(CreateGroupDto {
            id: None,
            parent_id: None,
            name: "Infra".to_owned(),
            slug: Some("infra".to_owned()),
            icon_id: None,
            sort_order: 0,
        })
        .await
        .unwrap();
    let db_secret = client
        .create_secret(CreateSecretDto {
            group_id: Some(infra.id),
            leaf_key: Some("prod-db".to_owned()),
            username: Some("pg_app".to_owned()),
            url: Some("https://db.example.com".to_owned()),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                b"s3cr3t-pg-pass",
            ))),
            notes: Some(WireSecretText::from_str_slice("primary database")),
            fields: vec![field(
                "host",
                FieldTypeHint::Text,
                false,
                "db.internal.example",
            )],
            tags: vec![
                SecretTagDto {
                    key: "env".to_owned(),
                    value: "prod".to_owned(),
                },
                SecretTagDto {
                    key: "db".to_owned(),
                    value: "postgres".to_owned(),
                },
            ],
            ..CreateSecretDto::default()
        })
        .await
        .unwrap();

    // Root login item.
    let github = client
        .create_secret(CreateSecretDto {
            leaf_key: Some("github".to_owned()),
            username: Some("octocat".to_owned()),
            url: Some("https://github.com".to_owned()),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"gh-pw-99"))),
            ..CreateSecretDto::default()
        })
        .await
        .unwrap();

    // SSH secret (Ed25519 PEM, public_key auto-derived).
    let (pem, line) = ssh_fixture(KeyKind::Ed25519);
    let ssh_secret = client
        .create_secret(CreateSecretDto {
            group_id: Some(infra.id),
            leaf_key: Some("deploy-key".to_owned()),
            secret_type: "ssh".to_owned(),
            username: Some("deploy".to_owned()),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                pem.as_bytes(),
            ))),
            ..CreateSecretDto::default()
        })
        .await
        .unwrap();

    // Credit-card typed secret with sealed cvv/exp custom fields.
    let card = client
        .create_secret(CreateSecretDto {
            leaf_key: Some("card".to_owned()),
            secret_type: "credit_card".to_owned(),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                b"4111111111111111",
            ))),
            fields: vec![
                field("cvv", FieldTypeHint::Secret, true, "123"),
                field("exp", FieldTypeHint::Date, true, "2030-12"),
            ],
            ..CreateSecretDto::default()
        })
        .await
        .unwrap();
    let _ = card;

    // Top-level cert + generated key.
    let cert = client
        .create_cert(CreateCertDto {
            id: None,
            name: "edge-tls".to_owned(),
            description: None,
            encoding: CertEncoding::Der,
            fingerprint: None,
            subject: "CN=edge.example".to_owned(),
            issuer: "CN=root.example".to_owned(),
            serial: "01".to_owned(),
            not_before: "2026-01-01T00:00:00Z".to_owned(),
            not_after: "2027-01-01T00:00:00Z".to_owned(),
            key_id: None,
            leaf: Some(Base64Bytes(vec![
                0x30, 0x0b, 0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x01, 0x00,
            ])),
            chain: vec![],
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .unwrap();
    assert!(client.reveal_cert(cert.id).await.unwrap().leaf.len() > 4);
    let gen_key = client
        .generate_and_store_key("edge-p256", KeyKind::EcP256, KeyUsage::Tls, "edge")
        .await
        .unwrap();
    assert_eq!(gen_key.key_kind, Some(KeyKind::EcP256));

    // vg:// resolution: value alias, username, notes, custom field, ssh public_key.
    let db_pw_uri = vaelguard_core::VgUri::parse("vg://default/infra/prod-db#password").unwrap();
    assert_eq!(
        client.resolve_vg_uri(&db_pw_uri).await.unwrap().expose(),
        b"s3cr3t-pg-pass"
    );
    let user_uri = vaelguard_core::VgUri::parse("vg://default/infra/prod-db#username").unwrap();
    assert_eq!(
        client.resolve_vg_uri(&user_uri).await.unwrap().expose(),
        b"pg_app"
    );
    let host_uri = vaelguard_core::VgUri::parse("vg://default/infra/prod-db#host").unwrap();
    assert_eq!(
        client.resolve_vg_uri(&host_uri).await.unwrap().expose(),
        b"db.internal.example"
    );
    let pub_uri = vaelguard_core::VgUri::parse("vg://default/infra/deploy-key#public_key").unwrap();
    assert_eq!(
        client.resolve_vg_uri(&pub_uri).await.unwrap().expose(),
        line.as_bytes()
    );

    // Local SSH identities + signing (no private material exposed).
    let identities = client.list_ssh_secret_identities().await.unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].secret_id, ssh_secret.id);
    assert_eq!(identities[0].algorithm, "ssh-ed25519");
    let signed = client
        .sign_ssh_secret(ssh_secret.id, b"challenge-data")
        .await
        .unwrap();
    assert_eq!(signed.algorithm, "ssh-ed25519");
    assert_ne!(signed.signature, [] as [u8; 0]);
    assert_eq!(signed.public_key, identities[0].wire_public_blob);

    // Reveal sanity for login secret via get_secret_by_key.
    let fetched = client
        .get_secret_by_key(&SecretKey::parse("github").unwrap())
        .await
        .unwrap();
    assert_eq!(fetched.id, github.id);
    let _ = db_secret;

    // Recovery slot + VGDB1 backup (generation-1 sealed container).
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
    let backup_path = dir.path().join("backup.vgdb");
    client.backup_to(&backup_path).await.unwrap();
    assert!(backup_path.exists());
    assert!(std::fs::read(&backup_path).unwrap().starts_with(b"VGDB1\0"));

    // Litestream YAML for the standard container path + URL validation.
    let yaml = generate_litestream_config(&db_path, "s3://my-vault-bucket/replica").unwrap();
    assert!(yaml.contains("dbs:"));
    assert!(yaml.contains("s3://my-vault-bucket/replica"));
    assert!(generate_litestream_config(&db_path, "not-a-url").is_err());
    // The client method refuses VGDB1 containers (needs --plain-sqlite).
    assert!(client.generate_litestream_config("s3://b/k").is_err());

    // Revoke recovery slot; revoking the sole remaining primary slot is refused.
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
        client.list_secrets(false).await,
        Err(ClientError::Locked)
    ));
    drop(client);

    // Wrong keyfile factor fails; correct 2FA unlocks.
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
    drop(unlocked);

    // The backup taken while the recovery slot was active unlocks via it.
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
            .resolve_vg_uri(&db_pw_uri)
            .await
            .unwrap()
            .expose(),
        b"s3cr3t-pg-pass"
    );
}

#[tokio::test]
async fn remote_client_session_and_api_key_and_bidirectional_sync_with_conflicts() {
    let dir = canonical_tempdir().unwrap();
    let (base_url, _kek, server_handle) = spawn_live_server(dir.path()).await;

    // 1. Session+CSRF sign-in -> issue API key -> API-key client.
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
                "vault:ssh-sign".to_owned(),
            ],
            expires_at: None,
        })
        .await
        .unwrap();
    let api_client = RemoteClient::with_api_key(&base_url, issued_key.key.into_inner()).unwrap();
    let me_api = api_client.me().await.unwrap();
    assert_eq!(me_api.token_id, Some(issued_key.api_key.id));

    let remote_vault = api_client
        .create_vault(&CreateVaultDto {
            id: None,
            slug: "team-shared".to_owned(),
            name: "Team Shared".to_owned(),
            description: None,
            vault_kind: Some(vaelguard_core::VaultKind::Shared),
            encryption_mode: None,
            current_inner_key_id: None,
            initial_slots: vec![],
        })
        .await
        .unwrap();

    // Seed remote secrets: login token + ssh key (signing + identity listing).
    let remote_only = api_client
        .create_secret(
            remote_vault.id,
            &CreateSecretDto {
                key: Some("cloud/token".to_owned()),
                create_missing_groups: true,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"remote-v1"))),
                ..CreateSecretDto::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(remote_only.key, "cloud/token");

    let (pem, _line) = ssh_fixture(KeyKind::Ed25519);
    let remote_ssh = api_client
        .create_secret(
            remote_vault.id,
            &CreateSecretDto {
                leaf_key: Some("ed-key".to_owned()),
                secret_type: "ssh".to_owned(),
                username: Some("deploy".to_owned()),
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                    pem.as_bytes(),
                ))),
                ..CreateSecretDto::default()
            },
        )
        .await
        .unwrap();
    let remote_identities = api_client
        .list_ssh_secret_identities(remote_vault.id)
        .await
        .unwrap();
    assert_eq!(remote_identities.len(), 1);
    assert_eq!(remote_identities[0].secret_id, remote_ssh.id);
    assert_eq!(remote_identities[0].algorithm, "ssh-ed25519");
    let signed = api_client
        .ssh_sign(
            remote_vault.id,
            remote_ssh.id,
            &SshSignRequestDto {
                data: Base64Bytes(b"sign-this-message".to_vec()),
            },
        )
        .await
        .unwrap();
    assert_ne!(signed.signature.0, [] as [u8; 0]);
    assert_eq!(signed.public_key.0, remote_identities[0].wire_public_blob);

    let cloud_uri = vaelguard_core::VgUri::parse("vg://team-shared/cloud/token#value").unwrap();
    assert_eq!(
        api_client
            .resolve_vg_uri(&cloud_uri)
            .await
            .unwrap()
            .expose(),
        b"remote-v1"
    );

    // 2. Local singleton vault; sync pulls remote items and pushes local ones.
    let local_db = dir.path().join("sync-local.vgdb");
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
    assert_eq!(local.vault().await.unwrap().slug.as_str(), "default");
    local
        .create_secret(CreateSecretDto {
            key: Some("laptop/key".to_owned()),
            create_missing_groups: true,
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"local-v1"))),
            ..CreateSecretDto::default()
        })
        .await
        .unwrap();

    let first_sync = sync_vault(&local, &api_client, remote_vault.id)
        .await
        .unwrap();
    assert!(first_sync.pulled >= 1, "pulled={}", first_sync.pulled);
    assert!(first_sync.pushed >= 1, "pushed={}", first_sync.pushed);
    assert_eq!(first_sync.conflicts.len(), 0);

    let laptop_uri = vaelguard_core::VgUri::parse("vg://team-shared/laptop/key#value").unwrap();
    assert_eq!(
        api_client
            .resolve_vg_uri(&laptop_uri)
            .await
            .unwrap()
            .expose(),
        b"local-v1"
    );
    let local_cloud_uri = vaelguard_core::VgUri::parse("vg://default/cloud/token#value").unwrap();
    assert_eq!(
        local
            .resolve_vg_uri(&local_cloud_uri)
            .await
            .unwrap()
            .expose(),
        b"remote-v1"
    );
    // The pulled ssh secret is listable/signable locally too.
    let local_identities = local.list_ssh_secret_identities().await.unwrap();
    assert_eq!(local_identities.len(), 1);

    // 3. Dual-modification conflict on cloud/token.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let remote_items = api_client
        .list_secrets(remote_vault.id, false)
        .await
        .unwrap();
    let remote_cloud = remote_items
        .iter()
        .find(|i| i.id == remote_only.id)
        .unwrap();
    api_client
        .update_secret(
            remote_vault.id,
            remote_cloud.id,
            &UpdateSecretDto {
                expected_row_version: remote_cloud.row_version,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                    b"remote-v2-wins-path",
                ))),
                ..UpdateSecretDto::default()
            },
        )
        .await
        .unwrap();

    let local_cloud = local
        .get_secret_by_key(&SecretKey::parse("cloud/token").unwrap())
        .await
        .unwrap();
    local
        .update_secret(
            local_cloud.id,
            UpdateSecretDto {
                expected_row_version: local_cloud.row_version,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                    b"local-v2-conflict-copy",
                ))),
                ..UpdateSecretDto::default()
            },
        )
        .await
        .unwrap();

    let conflict_sync = sync_vault(&local, &api_client, remote_vault.id)
        .await
        .unwrap();
    assert_eq!(conflict_sync.conflicts.len(), 1);
    let conflict = &conflict_sync.conflicts[0];
    assert_eq!(conflict.path, "cloud/token");
    assert!(conflict.conflict_path.starts_with("cloud/token-conflict-"));

    assert_eq!(
        local
            .resolve_vg_uri(&local_cloud_uri)
            .await
            .unwrap()
            .expose(),
        b"remote-v2-wins-path"
    );
    let conflict_local_uri =
        vaelguard_core::VgUri::parse(&format!("vg://default/{}#value", conflict.conflict_path))
            .unwrap();
    assert_eq!(
        local
            .resolve_vg_uri(&conflict_local_uri)
            .await
            .unwrap()
            .expose(),
        b"local-v2-conflict-copy"
    );
    let remote_items = api_client
        .list_secrets(remote_vault.id, false)
        .await
        .unwrap();
    let remote_conflict = remote_items
        .iter()
        .find(|i| i.key == conflict.conflict_path)
        .expect("conflict copy on remote");
    let revealed = api_client
        .reveal_secret(
            remote_vault.id,
            remote_conflict.id,
            &RevealSecretRequestDto { row_version: None },
        )
        .await
        .unwrap();
    assert_eq!(
        revealed.value.as_secret().expose(),
        b"local-v2-conflict-copy"
    );

    server_handle.abort();
}

#[tokio::test]
async fn m2_5_client_scopes_tls_litestream_uri_and_sync_hardening() {
    // RemoteClient URL validation (TLS/scope hardening surface).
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

    let dir = canonical_tempdir().unwrap();
    let pw = SecretBytes::from_slice(b"hardening-test-password");
    let factors = [LocalFactorInput::Password(&pw)];

    // A remote_server SQLite database must be refused by the local client.
    let remote_db = dir.path().join("remote.sqlite");
    {
        let store = vaelguard_store::sqlite::open_with_options(
            &remote_db,
            vaelguard_store::sqlite::OpenOptions {
                store_format: vaelguard_core::StoreFormat::RemoteServer,
                ..vaelguard_store::sqlite::OpenOptions::default()
            },
        )
        .await
        .unwrap();
        drop(store);
    }
    let mismatch = LocalVaultClient::unlock(&remote_db, None, &factors, false)
        .await
        .expect_err("remote_server DB must be refused locally");
    assert!(
        matches!(
            mismatch,
            ClientError::Store(vaelguard_core::StoreError::StoreModeMismatch)
        ),
        "expected StoreModeMismatch, got {mismatch:?}"
    );

    // Pre-Mark-2 family marker fails closed: byte-patch the schema_family
    // marker (vgmk2 -> vgmk9, length-preserving) in a VACUUM INTO backup of
    // a valid Mark 2 plain DB, simulating a pre-Mark-2 `vault_meta` row.
    let plain_path = dir.path().join("plain.vgdb");
    let plain = LocalVaultClient::init_vgdb_with_options(
        &plain_path,
        "slot1",
        &factors,
        TEST_PASS_PARAMS,
        InitVgdbOptions {
            container: VgdbContainerMode::PlainSqlite,
            litestream_managed: true,
            ..InitVgdbOptions::default()
        },
    )
    .await
    .unwrap();
    plain
        .create_secret(CreateSecretDto {
            leaf_key: Some("marker".to_owned()),
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"v"))),
            ..CreateSecretDto::default()
        })
        .await
        .unwrap();
    // Litestream YAML works on the plain client.
    let yaml = plain
        .generate_litestream_config("s3://bucket/path")
        .unwrap();
    assert!(yaml.contains("s3://bucket/path"));
    let backup_path = dir.path().join("legacy-backup.sqlite");
    plain.backup_to(&backup_path).await.unwrap();
    drop(plain);
    // Control: the unpatched backup unlocks.
    let control = LocalVaultClient::unlock(&backup_path, None, &factors, false)
        .await
        .expect("unpatched backup unlocks");
    drop(control);
    let mut bytes = std::fs::read(&backup_path).unwrap();
    let mut patched = 0usize;
    for i in 0..bytes.len().saturating_sub(4) {
        if &bytes[i..i + 5] == b"vgmk2" {
            bytes[i + 4] = b'9';
            patched += 1;
        }
    }
    assert!(patched >= 1, "schema_family marker must appear in backup");
    std::fs::write(&backup_path, &bytes).unwrap();
    let legacy_err = LocalVaultClient::unlock(&backup_path, None, &factors, false)
        .await
        .expect_err("pre-Mark-2 family marker must fail closed");
    assert!(
        matches!(legacy_err, ClientError::Store(_)),
        "expected store error, got {legacy_err:?}"
    );
    assert_eq!(sniff_kind(&backup_path), "sqlite");

    // FIPS litestream refusal + corrupt-file sniff errors.
    let fips_path = dir.path().join("fips.vgdb");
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
    .unwrap();
    drop(fips_client);
    assert!(matches!(
        generate_litestream_config(&fips_path, "s3://bucket/key"),
        Err(ClientError::FipsDisallowed(_))
    ));
    let corrupt = dir.path().join("corrupt.sqlite");
    std::fs::write(&corrupt, b"NOT_A_VALID_DB_MAGIC").unwrap();
    assert!(generate_litestream_config(&corrupt, "s3://bucket/key").is_err());
}

fn sniff_kind(path: &std::path::Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    if bytes.starts_with(b"SQLite format 3\0") {
        "sqlite".to_owned()
    } else {
        "other".to_owned()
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
