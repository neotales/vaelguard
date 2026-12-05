//! Integration and conformance suite for `vaelguard-store-sqlite`.
#![cfg(feature = "sqlx-compat")]

#[path = "../../conformance.rs"]
mod shared;

use std::path::Path;

use neotales_dbapi::SqlitePool;
use neotales_dbapi_sqlite::{SqliteConfig, SqliteDurability, SqlitePoolProvider};
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;
use neotales_x_auth_core::{AuthStore, User};
use neotales_x_auth_store_sqlite::{
    SqliteStore as AuthSqliteStore, migrate_with_pool as migrate_auth,
};
use sqlx::{Connection, Row};
use time::Duration;
use vaelguard_core::{
    ActorKind, AgentCapability, AgentTokenConsumeRequest, AuditOutcome, BUILTIN_ICONS,
    CreateSecretRequest, EncryptionMode, EvalGrantRequest, GrantEffect, GrantPrincipalKind,
    GrantScopeKind, Id, KeyBytes, KeyStatus, LocalFactorKind, Payload, PayloadCodec, PrincipalKind,
    PutSecretVersionRequest, SecretBody, SecretBytes, SlotLayer, StoreError, StoreKind,
    VaultAgentPolicy, VaultAgentToken, VaultAttachment, VaultAttachmentMeta, VaultAuditInput,
    VaultCapability, VaultFolder, VaultGrant, VaultIcon, VaultKind, VaultLocalFactorHint,
    VaultLocalUnlockSlot, VaultOwnerKind, VaultPasskeyIndex, VaultPath, VaultSecret,
    VaultSecretKind, VaultSecretTag, VaultSecretVersion, VaultStore, VaultSyncRemote,
    WrappedDekBody,
};
use vaelguard_seal::{
    CipherId, ContextAad, HeaderExt, KeyKind, KeyMaterial, LocalFactorInput, LocalPasswordParams,
    OpenLimits, SealConfig, VgEnvelope, combine_factors_and_seal_local_mk, unlock_local_mk,
};
use vaelguard_store_sqlite::{
    OpenError, OpenOptions, SCHEMA, SCHEMA_V2, SqliteVaultStore, open, open_with_options,
    open_with_pool,
};

fn bytes_contain_slice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn separate_db_conformance_and_double_layer_envelope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_db = dir.path().join("vaelguard-vault.sqlite");
    let store = open(&vault_db).await.expect("open separate vault db");
    assert_eq!(store.store_kind(), StoreKind::Server);

    let tenant_id = Id::now_v7();
    let owner_id = Id::now_v7();
    shared::run_vault_store_conformance(&store, tenant_id, owner_id).await;
    verify_double_layer_e2ee_roundtrip(&store, tenant_id, owner_id).await;
}

async fn seed_double_layer_secret(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
    outer_dek_id: Id,
    outer_dek: &KeyBytes,
) -> (Id, ContextAad, VaultSecretVersion) {
    let (mut secret, vid) = shared::make_secret_header(
        ctx,
        None,
        VaultSecretKind::Secret,
        "double/master-api",
        None,
    );
    secret.outer_dek_epoch = Some(1);
    let inner = shared::seal_secret_payload(
        ctx,
        VaultSecretKind::Secret,
        secret.id,
        vid,
        1,
        &Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
            b"double-layer-plaintext-fixture",
        ))),
        CipherId::XChaCha20Poly1305,
    );
    let outer_aad = ContextAad::outer_secret_version(
        ctx.tenant_id,
        ctx.vault_id,
        VaultSecretKind::Secret,
        secret.id,
        vid,
        1,
        outer_dek_id,
        1,
        ctx.dek_id,
        ctx.dek_epoch,
    )
    .expect("outer aad");
    let outer_blob = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(outer_dek),
        &HeaderExt {
            dek_id: Some(outer_dek_id),
            dek_epoch: Some(1),
            ..HeaderExt::default()
        },
        &outer_aad,
        &inner,
    )
    .expect("seal outer envelope");

    let ver = VaultSecretVersion {
        id: vid,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        secret_id: secret.id,
        secret_kind: VaultSecretKind::Secret,
        version_num: 1,
        dek_id: ctx.dek_id,
        dek_epoch: ctx.dek_epoch,
        outer_dek_id: Some(outer_dek_id),
        outer_dek_epoch: Some(1),
        ciphertext: outer_blob,
        field_manifest: None,
        created_by_kind: ActorKind::User,
        created_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
    };
    let secret_id = secret.id;
    store
        .create_secret(CreateSecretRequest {
            secret,
            version: ver.clone(),
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create e2ee double secret");
    (secret_id, outer_aad, ver)
}

async fn verify_double_layer_e2ee_roundtrip(store: &SqliteVaultStore, tenant_id: Id, owner_id: Id) {
    let mut ctx = shared::TestCtx::new(1_780_001_000);
    ctx.tenant_id = tenant_id;
    ctx.owner_id = owner_id;
    let outer_dek_id = Id::now_v7();
    let outer_dek = KeyBytes::new([0x91u8; 32]);
    let vault_slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::Recovery,
        owner_id,
        CipherId::XChaCha20Poly1305,
    );
    let mut vault = shared::make_vault(&ctx, "e2ee-double", EncryptionMode::ClientE2eeDouble);
    vault.outer_dek_id = Some(outer_dek_id);
    vault.outer_dek_epoch = Some(1);
    store
        .create_vault(&vault, &[vault_slot], None)
        .await
        .expect("create e2ee double vault");

    let (secret_id, outer_aad, mut ver) =
        seed_double_layer_secret(store, &ctx, outer_dek_id, &outer_dek).await;

    let stored = store
        .get_secret_version(ctx.tenant_id, ctx.vault_id, secret_id, None)
        .await
        .expect("fetch double secret version");
    let (_outer_hdr, inner_bytes) = VgEnvelope::open(
        KeyMaterial::Symmetric(&outer_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::default(),
        &outer_aad,
        &stored.ciphertext,
    )
    .expect("unwrap outer server layer");
    ver.ciphertext = inner_bytes.expose().to_vec();
    match shared::open_secret_payload(&ctx, &ver) {
        Payload::Secret(SecretBody::Opaque(s)) => {
            assert_eq!(s.expose(), b"double-layer-plaintext-fixture");
        }
        other => panic!("unexpected payload: {other:?}"),
    }
}

#[tokio::test]
async fn single_db_coexists_with_auth_tables_and_has_no_auth_foreign_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("single-db.sqlite");
    let cfg = SqliteConfig::new(&db_path)
        .max_connections(4)
        .durability(SqliteDurability::Durable);
    let provider = SqlitePoolProvider::connect(cfg)
        .await
        .expect("connect pool");

    // Migrate auth_* first, then vault_* in the exact same SQLite database.
    migrate_auth(&provider).await.expect("migrate auth schema");
    let vault_store = open_with_pool(
        provider.clone(),
        OpenOptions {
            store_kind: StoreKind::Server,
            ..OpenOptions::default()
        },
        true,
    )
    .await
    .expect("open vault schema on shared pool");

    let auth_store = AuthSqliteStore::new(provider.clone());
    let now = shared::ts(1_780_002_000);
    let tenant_id = Id::now_v7();
    let user_id = Id::now_v7();
    auth_store
        .create_tenant(tenant_id, "single-db-tenant", now)
        .await
        .expect("create auth tenant");
    auth_store
        .create_user(
            &User {
                id: user_id,
                tenant_id,
                email: "single-db@example.test".to_owned(),
            },
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            None,
            now,
        )
        .await
        .expect("create auth user");

    shared::run_vault_store_conformance(&vault_store, tenant_id, user_id).await;
    drop(vault_store);
    drop(auth_store);
    drop(provider);

    // Inspect SQLite schema: confirm both auth_* and vault_* coexist and NO vault_* table
    // has any hard SQL foreign key targeting an auth_* table.
    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8 path"))
        .await
        .expect("sqlx connect");
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(&mut conn)
    .await
    .expect("query sqlite_master");
    assert!(tables.iter().any(|t| t == "auth_user"));
    assert!(tables.iter().any(|t| t == "vault_secrets"));
    assert!(tables.iter().any(|t| t == "vault_secret_versions"));
    assert!(tables.iter().any(|t| t == "vault_secret_links"));

    for table in tables.iter().filter(|t| t.starts_with("vault_")) {
        let pragma_sql = format!("PRAGMA foreign_key_list(\"{table}\")");
        let fks = sqlx::query(sqlx::AssertSqlSafe(pragma_sql))
            .fetch_all(&mut conn)
            .await
            .expect("query fk list");
        for fk in fks {
            let target_table: String = fk.get("table");
            assert!(
                !target_table.starts_with("auth_"),
                "forbidden SQL FK from {table} into {target_table}"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn seed_two_local_unlock_slots(
    store: &SqliteVaultStore,
    db_id: &[u8; 16],
    now: vaelguard_core::Timestamp,
    local_mk: &KeyBytes,
    pw: &SecretBytes,
    keyfile: &SecretBytes,
    fido_prf: &KeyBytes,
    recovery: &KeyBytes,
) -> (Id, Id) {
    let slot1_id = Id::now_v7();
    let params = LocalPasswordParams {
        mem_kib: 19_456,
        time: 1,
        parallelism: 1,
    };
    let (manifest1, wrapped_mk1) = combine_factors_and_seal_local_mk(
        db_id,
        slot1_id,
        1,
        local_mk,
        &[
            LocalFactorInput::Password(pw),
            LocalFactorInput::KeyFileBytes(keyfile),
            LocalFactorInput::Fido2HmacSecret(fido_prf),
        ],
        params,
        CipherId::XChaCha20Poly1305,
    )
    .expect("seal composite slot 1");

    let slot2_id = Id::now_v7();
    let (manifest2, wrapped_mk2) = combine_factors_and_seal_local_mk(
        db_id,
        slot2_id,
        1,
        local_mk,
        &[LocalFactorInput::Recovery(recovery)],
        params,
        CipherId::Aes256Gcm,
    )
    .expect("seal recovery slot 2");

    store
        .create_local_unlock_slot(&VaultLocalUnlockSlot {
            id: slot1_id,
            slot_label: "laptop-3fa".to_owned(),
            factor_manifest: manifest1,
            wrapped_local_mk: wrapped_mk1,
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        })
        .await
        .expect("persist slot 1");
    store
        .create_local_unlock_slot(&VaultLocalUnlockSlot {
            id: slot2_id,
            slot_label: "paper-recovery".to_owned(),
            factor_manifest: manifest2,
            wrapped_local_mk: wrapped_mk2,
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        })
        .await
        .expect("persist slot 2");
    (slot1_id, slot2_id)
}

async fn seed_two_local_vaults(
    store: &SqliteVaultStore,
    tenant_id: Id,
    owner_id: Id,
    slot1_id: Id,
    now: vaelguard_core::Timestamp,
    local_mk: &KeyBytes,
) -> (shared::TestCtx, Id) {
    let mut ctx_personal = shared::TestCtx::new(1_780_003_000);
    ctx_personal.tenant_id = tenant_id;
    ctx_personal.owner_id = owner_id;
    ctx_personal.kek = KeyBytes::new(*local_mk.expose());
    let v1_slot = shared::seal_vault_dek_slot(
        &ctx_personal,
        Id::now_v7(),
        PrincipalKind::LocalMk,
        slot1_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(
            &shared::make_vault(&ctx_personal, "personal", EncryptionMode::ClientE2eeDouble),
            &[v1_slot],
            None,
        )
        .await
        .expect("create personal vault");
    let (p_secret, p_vid) =
        shared::make_secret_header(&ctx_personal, None, VaultSecretKind::Note, "journal", None);
    let p_secret_id = p_secret.id;
    let p_ver = shared::make_secret_version(
        &ctx_personal,
        &p_secret,
        p_vid,
        1,
        &Payload::Note(vaelguard_core::NoteBody {
            body: SecretBytes::from_slice(b"personal-secret-note"),
            tags: vec![],
            custom_fields: vec![],
        }),
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_secret(CreateSecretRequest {
            secret: p_secret,
            version: p_ver,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create personal secret");

    let mut ctx_work = shared::TestCtx::new(1_780_003_010);
    ctx_work.tenant_id = tenant_id;
    ctx_work.owner_id = owner_id;
    ctx_work.kek = KeyBytes::new(*local_mk.expose());
    ctx_work.dek = KeyBytes::new([0x6Du8; 32]);
    let v2_slot = shared::seal_vault_dek_slot(
        &ctx_work,
        Id::now_v7(),
        PrincipalKind::LocalMk,
        slot1_id,
        CipherId::Aes256Gcm,
    );
    store
        .create_vault(
            &shared::make_vault(&ctx_work, "work", EncryptionMode::ClientE2eeDouble),
            &[v2_slot],
            None,
        )
        .await
        .expect("create work vault");

    store
        .upsert_sync_remote(&VaultSyncRemote {
            id: Id::now_v7(),
            vault_id: ctx_work.vault_id,
            remote_url: "https://vault.example.test/api".to_owned(),
            remote_tenant_id: tenant_id,
            remote_vault_id: ctx_work.vault_id,
            last_pushed_seq: 3,
            last_pulled_seq: 2,
            last_synced_at: Some(now),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert sync remote");
    assert_eq!(
        store
            .list_sync_remotes(ctx_work.vault_id)
            .await
            .expect("list remotes")
            .len(),
        1
    );
    (ctx_personal, p_secret_id)
}

#[tokio::test]
async fn local_single_user_multi_vault_composite_unlock_and_backup_restore() {
    let dir = tempfile::tempdir().expect("tempdir");
    let local_db = dir.path().join("local-vault.sqlite");
    let store = open_with_options(
        &local_db,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open local_single_user store");
    assert_eq!(store.store_kind(), StoreKind::LocalSingleUser);

    let local_mk = KeyBytes::new([0x5Cu8; 32]);
    let db_id = [0x44u8; 16];
    let pw = SecretBytes::from_slice(b"correct-horse-local-fixture");
    let keyfile = SecretBytes::from_slice(b"binary-keyfile-fixture-bytes-0123456789");
    let fido_prf = KeyBytes::new([0xE1u8; 32]);
    let recovery = KeyBytes::new([0x99u8; 32]);
    let now = shared::ts(1_780_003_000);

    let (slot1_id, slot2_id) = seed_two_local_unlock_slots(
        &store, &db_id, now, &local_mk, &pw, &keyfile, &fido_prf, &recovery,
    )
    .await;

    let tenant_id = Id::now_v7();
    let owner_id = Id::now_v7();
    let (ctx_personal, p_item_id) =
        seed_two_local_vaults(&store, tenant_id, owner_id, slot1_id, now, &local_mk).await;

    let recovered_mk = verify_local_backup_restore(
        &store,
        dir.path(),
        &db_id,
        tenant_id,
        slot1_id,
        slot2_id,
        now,
        &local_mk,
        &pw,
        &keyfile,
        &fido_prf,
    )
    .await;
    verify_restored_vault_decryption(
        &dir.path().join("backup/vaelguard-local-backup.sqlite"),
        tenant_id,
        &ctx_personal,
        p_item_id,
        &recovered_mk,
    )
    .await;
    let _ = LocalFactorKind::Recovery;
}

#[allow(clippy::too_many_arguments)]
async fn verify_local_backup_restore(
    store: &SqliteVaultStore,
    base_dir: &Path,
    db_id: &[u8; 16],
    tenant_id: Id,
    slot1_id: Id,
    slot2_id: Id,
    now: vaelguard_core::Timestamp,
    local_mk: &KeyBytes,
    pw: &SecretBytes,
    keyfile: &SecretBytes,
    fido_prf: &KeyBytes,
) -> KeyBytes {
    store
        .revoke_local_unlock_slot(slot2_id, 1, now + Duration::seconds(5))
        .await
        .expect("revoke slot 2");
    let revoked_slot2 = store
        .get_local_unlock_slot(slot2_id)
        .await
        .expect("fetch revoked slot 2");
    assert_eq!(revoked_slot2.status, KeyStatus::Revoked);
    assert!(
        revoked_slot2.wrapped_local_mk.is_empty(),
        "revoking local unlock slot must scrub wrapped_local_mk"
    );
    let lockout_err = store
        .revoke_local_unlock_slot(slot1_id, 1, now + Duration::seconds(6))
        .await
        .expect_err("sole remaining unlock slot cannot be revoked");
    assert_eq!(lockout_err, StoreError::Refused);

    // Revoked local unlock slots cannot be deleted (prevents slot ID reuse).
    let local_db = base_dir.join("local-vault.sqlite");
    let mut conn = sqlx::SqliteConnection::connect(local_db.to_str().expect("utf8"))
        .await
        .expect("sqlx connect local db");
    let delete_revoked_local_err = sqlx::query("DELETE FROM vault_local_unlock_slot WHERE id = ?")
        .bind(slot2_id.as_bytes().as_slice())
        .execute(&mut conn)
        .await;
    assert!(
        delete_revoked_local_err.is_err(),
        "deleting a revoked vault_local_unlock_slot must be aborted by trigger"
    );
    drop(conn);

    let backup_path = base_dir.join("backup/vaelguard-local-backup.sqlite");
    store.backup_to(&backup_path).await.expect("backup_to");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup_path)
            .expect("backup meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let restored = open_with_options(
        &backup_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open restored backup");

    assert_eq!(
        restored
            .list_vaults(tenant_id)
            .await
            .expect("list restored vaults")
            .len(),
        2
    );

    let loaded_slot1 = restored
        .get_local_unlock_slot(slot1_id)
        .await
        .expect("get slot 1");
    let wrong_pw = SecretBytes::from_slice(b"wrong-password");
    assert!(
        unlock_local_mk(
            db_id,
            loaded_slot1.id,
            1,
            &loaded_slot1.factor_manifest,
            &loaded_slot1.wrapped_local_mk,
            &[
                LocalFactorInput::Password(&wrong_pw),
                LocalFactorInput::KeyFileBytes(keyfile),
                LocalFactorInput::Fido2HmacSecret(fido_prf),
            ],
            &OpenLimits::default(),
        )
        .is_err()
    );
    let recovered_mk = unlock_local_mk(
        db_id,
        loaded_slot1.id,
        1,
        &loaded_slot1.factor_manifest,
        &loaded_slot1.wrapped_local_mk,
        &[
            LocalFactorInput::Password(pw),
            LocalFactorInput::KeyFileBytes(keyfile),
            LocalFactorInput::Fido2HmacSecret(fido_prf),
        ],
        &OpenLimits::default(),
    )
    .expect("composite 3FA unlock on restored backup");
    assert_eq!(recovered_mk.expose(), local_mk.expose());
    recovered_mk
}

async fn verify_restored_vault_decryption(
    backup_path: &Path,
    tenant_id: Id,
    ctx_personal: &shared::TestCtx,
    p_item_id: Id,
    recovered_mk: &KeyBytes,
) {
    let restored = open_with_options(
        backup_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("reopen backup");
    let slots = restored
        .list_key_slots(tenant_id, ctx_personal.vault_id)
        .await
        .expect("list slots");
    let dek_aad = ContextAad::key_slot(
        tenant_id,
        ctx_personal.vault_id,
        SlotLayer::VaultDek,
        slots[0].id,
        slots[0].dek_id,
        slots[0].dek_epoch,
        slots[0].principal_kind,
        slots[0].principal_id,
        None,
    )
    .expect("slot aad");
    let (_h, dek_pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(recovered_mk),
        KeyKind::SymmetricKey,
        &OpenLimits::default(),
        &dek_aad,
        &slots[0].wrapped_dek,
    )
    .expect("open wrapped dek");
    assert!(matches!(
        PayloadCodec::decode(dek_pt.expose()).expect("decode dek body"),
        Payload::WrappedDek(WrappedDekBody { dek }) if dek.expose() == ctx_personal.dek.expose()
    ));

    let fetched_secret = restored
        .get_secret_version(tenant_id, ctx_personal.vault_id, p_item_id, None)
        .await
        .expect("fetch backed up secret");
    assert!(matches!(
        shared::open_secret_payload(ctx_personal, &fetched_secret),
        Payload::Note(n) if n.body.expose() == b"personal-secret-note"
    ));
}

#[tokio::test]
async fn hard_purge_scrubs_ciphertext_from_sqlite_and_wal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("purge-test.sqlite");
    let store = open(&db_path).await.expect("open db");

    let ctx = shared::TestCtx::new(1_780_004_000);
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(
            &shared::make_vault(&ctx, "purge-vault", EncryptionMode::ServerSealed),
            &[slot],
            None,
        )
        .await
        .expect("create vault");

    let (secret, vid1) = shared::make_secret_header(
        &ctx,
        None,
        VaultSecretKind::Secret,
        "ephemeral/scrub-target",
        Some("Scrub Target"),
    );
    let secret_id = secret.id;
    let ver1 = shared::make_secret_version(
        &ctx,
        &secret,
        vid1,
        1,
        &Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
            b"PLAINTEXT_SENTINEL_PURGE_V1",
        ))),
        CipherId::XChaCha20Poly1305,
    );
    // Use unique middle slice of ver1 ciphertext (32 bytes) as forensic needle in DB/WAL.
    let needle_v1 =
        ver1.ciphertext[ver1.ciphertext.len() / 2..ver1.ciphertext.len() / 2 + 24].to_vec();
    store
        .create_secret(CreateSecretRequest {
            secret: secret.clone(),
            version: ver1,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create secret v1");

    let vid2 = Id::now_v7();
    let ver2 = shared::make_secret_version(
        &ctx,
        &secret,
        vid2,
        2,
        &Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
            b"PLAINTEXT_SENTINEL_PURGE_V2",
        ))),
        CipherId::Aes256Gcm,
    );
    let needle_v2 =
        ver2.ciphertext[ver2.ciphertext.len() / 2..ver2.ciphertext.len() / 2 + 24].to_vec();
    store
        .put_secret_version(PutSecretVersionRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            secret_id,
            new_version: ver2,
            new_folder_id: None,
            new_path: secret.path.clone(),
            new_title: Some("Scrub Target v2".to_owned()),
            new_metadata_cipher: secret.metadata_cipher.clone(),
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            expected_row_version: 1,
            now: ctx.now + Duration::seconds(5),
            audit: None,
        })
        .await
        .expect("put secret v2");

    // Before purge: ciphertext bytes exist in DB or WAL.
    store
        .checkpoint_truncate()
        .await
        .expect("checkpoint before purge");
    let pre_db = std::fs::read(&db_path).expect("read pre-purge db");
    assert!(bytes_contain_slice(&pre_db, &needle_v1));
    assert!(bytes_contain_slice(&pre_db, &needle_v2));

    // Hard purge must delete ciphertext rows, scrub DB + WAL, and leave tombstone in vault_change_log.
    assert_purge_and_scan_db(&store, &db_path, &ctx, secret_id, &needle_v1, &needle_v2).await;
}

async fn assert_purge_and_scan_db(
    store: &SqliteVaultStore,
    db_path: &Path,
    ctx: &shared::TestCtx,
    secret_id: Id,
    needle_v1: &[u8],
    needle_v2: &[u8],
) {
    store
        .purge_secret(
            ctx.tenant_id,
            ctx.vault_id,
            secret_id,
            2,
            ctx.now + Duration::seconds(10),
            None,
        )
        .await
        .expect("hard purge secret");

    assert_eq!(
        store
            .get_secret(ctx.tenant_id, ctx.vault_id, secret_id)
            .await
            .unwrap_err(),
        StoreError::NotFound
    );
    let changes = store
        .list_changes(ctx.tenant_id, ctx.vault_id, 0, 100)
        .await
        .expect("list changes");
    assert!(
        changes
            .iter()
            .any(|c| c.entity_id == secret_id && c.op == vaelguard_core::ChangeOp::Delete)
    );

    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8 path"))
        .await
        .expect("sqlx connect");
    let cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM vault_secret_versions WHERE item_id = ?")
            .bind(secret_id.as_bytes().as_slice())
            .fetch_one(&mut conn)
            .await
            .expect("count versions");
    assert_eq!(cnt, 0);
    drop(conn);

    let post_db = std::fs::read(db_path).expect("read post-purge db");
    assert!(
        !bytes_contain_slice(&post_db, needle_v1),
        "v1 ciphertext survived hard purge"
    );
    assert!(
        !bytes_contain_slice(&post_db, needle_v2),
        "v2 ciphertext survived hard purge"
    );
    assert!(!bytes_contain_slice(&post_db, b"PLAINTEXT_SENTINEL_PURGE"));
    let wal_path = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
    if wal_path.exists() {
        let post_wal = std::fs::read(&wal_path).expect("read post-purge wal");
        assert!(
            !bytes_contain_slice(&post_wal, needle_v1),
            "v1 ciphertext leaked in WAL"
        );
        assert!(
            !bytes_contain_slice(&post_wal, needle_v2),
            "v2 ciphertext leaked in WAL"
        );
    }
}

#[tokio::test]
async fn audit_triggers_abort_mutation_and_corrupt_acl_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("triggers.sqlite");
    let store = open(&db_path).await.expect("open db");

    let ctx = shared::TestCtx::new(1_780_005_000);
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(
            &shared::make_vault(&ctx, "acl-audit", EncryptionMode::ServerSealed),
            &[slot],
            None,
        )
        .await
        .expect("create vault");

    let row = store
        .append_audit(VaultAuditInput {
            id: Id::now_v7(),
            tenant_id: Some(ctx.tenant_id),
            vault_id: Some(ctx.vault_id),
            actor_kind: ActorKind::User,
            actor_id: Some(ctx.owner_id),
            token_id: None,
            action: "vault.open".to_owned(),
            subject_kind: None,
            subject_id: None,
            outcome: AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: None,
            created_at: ctx.now,
        })
        .await
        .expect("append audit");

    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8 path"))
        .await
        .expect("sqlx connect");
    assert!(
        sqlx::query("UPDATE vault_audit SET action = 'tampered' WHERE id = ?")
            .bind(row.id.as_bytes().as_slice())
            .execute(&mut conn)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM vault_audit WHERE id = ?")
            .bind(row.id.as_bytes().as_slice())
            .execute(&mut conn)
            .await
            .is_err()
    );

    // Inject malformed ACL JSON and verify evaluate_permissions fails closed with CorruptAcl.
    let grant_id = Id::now_v7();
    store
        .create_grant(
            &VaultGrant {
                id: grant_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                scope_kind: GrantScopeKind::Vault,
                folder_id: None,
                secret_id: None,
                principal_kind: GrantPrincipalKind::User,
                principal_id: ctx.user_id,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::ReadSecret],
                expires_at: None,
                granted_by_kind: ActorKind::User,
                granted_by_id: Some(ctx.owner_id),
                created_at: ctx.now,
                updated_at: ctx.now,
                revoked_at: None,
            },
            None,
        )
        .await
        .expect("create grant");
    let res = sqlx::query("UPDATE vault_grant SET permissions = '{not-valid-json' WHERE id = ?")
        .bind(grant_id.as_bytes().as_slice())
        .execute(&mut conn)
        .await
        .expect("corrupt grant json");
    assert_eq!(res.rows_affected(), 1);

    let eval_err = store
        .evaluate_permissions(&EvalGrantRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            folder_id: None,
            secret_id: None,
            principal_kind: ActorKind::User,
            principal_id: ctx.user_id,
            group_ids: vec![],
            now: ctx.now,
        })
        .await
        .expect_err("malformed ACL JSON must fail closed");
    assert_eq!(eval_err, StoreError::CorruptAcl);
}

#[tokio::test]
async fn unix_permissions_uri_symlink_rejection_and_litestream_flag() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sub = dir.path().join("vault-home");
    let db_path = sub.join("vaelguard-vault.sqlite");
    let store: SqliteVaultStore = open_with_options(
        &db_path,
        OpenOptions {
            store_kind: StoreKind::Server,
            litestream_managed: true,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open litestream-managed store");
    assert!(store.is_litestream_managed());
    assert_eq!(
        store
            .current_wal_autocheckpoint()
            .await
            .expect("query wal_autocheckpoint"),
        0
    );
    assert_eq!(
        store
            .checkpoint_truncate()
            .await
            .expect_err("litestream-managed store refuses manual WAL truncate"),
        StoreError::Refused
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&sub)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&db_path)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let link_path = sub.join("link.sqlite");
        std::os::unix::fs::symlink(&db_path, &link_path).expect("symlink");
        assert!(matches!(
            open(&link_path).await,
            Err(OpenError::InvalidPath)
        ));
    }

    assert!(matches!(
        open("file:bad.sqlite?mode=rwc").await,
        Err(OpenError::InvalidPath)
    ));

    // Mode mismatch must also be rejected once store has vaults.
    let ctx = shared::TestCtx::new(1_780_006_000);
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(
            &shared::make_vault(&ctx, "mode-check", EncryptionMode::ServerSealed),
            &[slot],
            None,
        )
        .await
        .expect("create vault");
    drop(store);

    let mode_err = open_with_options(
        &db_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..OpenOptions::default()
        },
    )
    .await
    .expect_err("reopening populated server DB as local_single_user must fail");
    assert!(matches!(mode_err, OpenError::StoreModeMismatch));
}

#[tokio::test]
async fn empty_store_mode_immutability_is_enforced() {
    let dir = tempfile::tempdir().expect("tempdir");

    let empty_server_db = dir.path().join("empty-server.sqlite");
    let empty_server = open(&empty_server_db)
        .await
        .expect("create empty server DB");
    drop(empty_server);
    let mode_err = open_with_options(
        &empty_server_db,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..OpenOptions::default()
        },
    )
    .await
    .expect_err("reopening empty server DB as local_single_user must fail");
    assert!(matches!(mode_err, OpenError::StoreModeMismatch));

    let empty_local_db = dir.path().join("empty-local.sqlite");
    let empty_local = open_with_options(
        &empty_local_db,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("create empty local_single_user DB");
    drop(empty_local);
    let reverse_err = open_with_options(
        &empty_local_db,
        OpenOptions {
            store_kind: StoreKind::Server,
            ..OpenOptions::default()
        },
    )
    .await
    .expect_err("reopening empty local_single_user DB as server must fail");
    assert!(matches!(reverse_err, OpenError::StoreModeMismatch));
}

#[tokio::test]
async fn offline_replica_conformance_and_sql_trigger_guards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let replica_db = dir.path().join("offline-replica.sqlite");
    let store = open_with_options(
        &replica_db,
        OpenOptions {
            store_kind: StoreKind::OfflineReplica,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open offline_replica store");
    assert_eq!(store.store_kind(), StoreKind::OfflineReplica);

    let tenant_id = Id::now_v7();
    let owner_id = Id::now_v7();
    shared::run_vault_store_conformance(&store, tenant_id, owner_id).await;

    // SQL trigger guards: audit chain guard and slot no-unrevoke.
    let mut conn = sqlx::SqliteConnection::connect(replica_db.to_str().expect("utf8"))
        .await
        .expect("sqlx connect");
    let bad_seq = sqlx::query(
        "INSERT INTO vault_audit \
         (id, chain_scope, chain_seq, tenant_id, vault_id, actor_kind, action, outcome, prev_hash, entry_hash, created_at) \
         VALUES (?, ?, 99, NULL, NULL, 'system', 'bad.seq', 'ok', ?, ?, '2026-01-01T00:00:00.000000000Z')",
    )
    .bind(Id::now_v7().as_bytes().as_slice())
    .bind([0u8; 16].as_slice())
    .bind([0u8; 32].as_slice())
    .bind([1u8; 32].as_slice())
    .execute(&mut conn)
    .await;
    assert!(bad_seq.is_err());

    let ctx = shared::TestCtx::new(1_780_007_000);
    let slot_id = Id::now_v7();
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        slot_id,
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(
            &shared::make_vault(&ctx, "slot-unrevoke-guard", EncryptionMode::ServerSealed),
            &[slot],
            None,
        )
        .await
        .expect("create vault");
    store
        .revoke_key_slot(
            ctx.tenant_id,
            ctx.vault_id,
            slot_id,
            1,
            ctx.now + Duration::seconds(1),
            None,
        )
        .await
        .expect("revoke key slot");
    let unrevoke_err = sqlx::query("UPDATE vault_key_slot SET status = 'active' WHERE id = ?")
        .bind(slot_id.as_bytes().as_slice())
        .execute(&mut conn)
        .await;
    assert!(unrevoke_err.is_err());

    let delete_revoked_err = sqlx::query("DELETE FROM vault_key_slot WHERE id = ?")
        .bind(slot_id.as_bytes().as_slice())
        .execute(&mut conn)
        .await;
    assert!(
        delete_revoked_err.is_err(),
        "deleting a revoked vault_key_slot must be aborted by trigger"
    );
}

fn minimal_1x1_png() -> Vec<u8> {
    // Valid 1x1 RGBA8 PNG bytes validated through `validate_and_normalize_icon`.
    let raw: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0xF8,
        0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00,
        0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    raw.to_vec()
}

async fn assert_eqp_uses_index(conn: &mut sqlx::SqliteConnection, eqp_sql: &'static str) {
    let rows = sqlx::query(eqp_sql)
        .fetch_all(conn)
        .await
        .expect("explain query plan");
    assert!(!rows.is_empty(), "empty EQP for: {eqp_sql}");
    let details: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
    for d in &details {
        assert!(
            !d.contains("SCAN "),
            "unexpected full table SCAN in EQP for `{eqp_sql}`: {details:?}"
        );
    }
}

async fn seed_populated_v1_db(db_path: &Path) -> (Id, Id, Id, Id, Vec<u8>) {
    let cfg = SqliteConfig::new(db_path)
        .max_connections(1)
        .durability(SqliteDurability::Durable);
    let pool = SqlitePoolProvider::connect(cfg)
        .await
        .expect("connect v1 pool");
    {
        let mut sess = pool.acquire_sqlite_async().await.expect("acquire");
        sess.execute_async(
            "PRAGMA foreign_keys = ON",
            neotales_dbapi::QueryOptions::new(),
        )
        .await
        .expect("fk on");
    }
    let v1 = Migration::new(1, "vault_schema", SCHEMA, None).expect("v1 migration");
    let v1_migrations = Migrations::new(vec![v1]).expect("v1 migrations");
    let backend = SqliteBackend::new("vault_schema_history", 5_000).expect("backend");
    backend
        .up_with_pool(
            &pool,
            "vault",
            &v1_migrations,
            "vaelguard-vault/sqlite/v1",
            &[
                "vault_meta",
                "vault_encryption_policy",
                "vault_org_ca",
                "vault_org_ca_crl",
                "vault_principal_key",
                "vault",
                "vault_folder",
                "vault_key_slot",
                "vault_secrets",
                "vault_secret_versions",
                "vault_key_meta",
                "vault_cert_meta",
                "vault_login_index",
                "vault_secret_links",
                "vault_grant",
                "vault_audit",
                "vault_change_log",
                "vault_sync_cursor",
                "vault_local_unlock_slot",
                "vault_sync_remote",
            ],
        )
        .await
        .expect("apply v1 schema");
    drop(pool);

    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8"))
        .await
        .expect("sqlx connect v1");
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut conn)
        .await
        .expect("fk");
    sqlx::query("UPDATE vault_meta SET store_kind = 'local_single_user' WHERE singleton = 1")
        .execute(&mut conn)
        .await
        .expect("set local_single_user");

    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let fid = Id::now_v7();
    let iid = Id::now_v7();
    let dummy_cipher = vec![0x56u8; 80];
    insert_legacy_v1_rows(&mut conn, tid, vid, fid, iid, &dummy_cipher).await;
    (tid, vid, fid, iid, dummy_cipher)
}

async fn insert_legacy_v1_rows(
    conn: &mut sqlx::SqliteConnection,
    tid: Id,
    vid: Id,
    fid: Id,
    iid: Id,
    dummy_cipher: &[u8],
) {
    let ver_id = Id::now_v7();
    let dek_id = Id::now_v7();
    let ts = "2026-01-01T00:00:00.000000000Z";

    sqlx::query(
        "INSERT INTO vault (id, tenant_id, vault_kind, owner_kind, owner_id, slug, name, encryption_mode, current_dek_id, current_dek_epoch, sync_seq, min_sync_seq, created_by_kind, created_at, updated_at, row_version) \
         VALUES (?, ?, 'personal', 'user', ?, 'legacy-v1', 'Legacy V1', 'client_e2ee_double', ?, 1, 2, 0, 'user', ?, ?, 1)",
    )
    .bind(vid.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(dek_id.as_bytes().as_slice())
    .bind(ts)
    .bind(ts)
    .execute(&mut *conn)
    .await
    .expect("insert v1 vault");
    sqlx::query(
        "INSERT INTO vault_folder (id, tenant_id, vault_id, parent_id, label_cipher, dek_epoch, created_at, updated_at, row_version) \
         VALUES (?, ?, ?, NULL, ?, 1, ?, ?, 1)",
    )
    .bind(fid.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(dummy_cipher)
    .bind(ts)
    .bind(ts)
    .execute(&mut *conn)
    .await
    .expect("insert v1 folder");
    sqlx::query(
        "INSERT INTO vault_secrets (id, tenant_id, vault_id, folder_id, item_kind, path, title, metadata_cipher, current_version_id, current_version_num, dek_epoch, disabled, created_by_kind, updated_by_kind, created_at, updated_at, row_version) \
         VALUES (?, ?, ?, ?, 'secret', 'legacy/key', NULL, ?, ?, 1, 1, 0, 'user', 'user', ?, ?, 1)",
    )
    .bind(iid.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(fid.as_bytes().as_slice())
    .bind(dummy_cipher)
    .bind(ver_id.as_bytes().as_slice())
    .bind(ts)
    .bind(ts)
    .execute(&mut *conn)
    .await
    .expect("insert v1 secret");
    sqlx::query(
        "INSERT INTO vault_secret_versions (id, tenant_id, vault_id, item_id, item_kind, version_num, dek_id, dek_epoch, ciphertext, created_by_kind, created_at) \
         VALUES (?, ?, ?, ?, 'secret', 1, ?, 1, ?, 'user', ?)",
    )
    .bind(ver_id.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(iid.as_bytes().as_slice())
    .bind(dek_id.as_bytes().as_slice())
    .bind(dummy_cipher)
    .bind(ts)
    .execute(&mut *conn)
    .await
    .expect("insert v1 version");
}

#[tokio::test]
async fn populated_v1_to_v2_migration_preserves_data_and_upgrades_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("populated-v1.sqlite");
    let (tid, vid, fid, iid, dummy_cipher) = seed_populated_v1_db(&db_path).await;

    // Step 2: Reopen with v2 binary (`open_with_options`), verifying automatic v1 -> v2 upgrade!
    let store = open_with_options(
        &db_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..Default::default()
        },
    )
    .await
    .expect("upgrade v1 -> v2 store");

    let vault = store.get_vault(tid, vid).await.expect("get upgraded vault");
    assert_eq!(vault.slug.as_str(), "legacy-v1");
    let folder = store
        .get_folder(tid, vid, fid)
        .await
        .expect("get upgraded folder");
    assert_eq!(folder.icon_id, None);
    let secret = store
        .get_secret(tid, vid, iid)
        .await
        .expect("get upgraded secret");
    assert_eq!(secret.path.as_str(), "legacy/key");
    assert_eq!(secret.icon_id, None);
    let ver = store
        .get_secret_version(tid, vid, iid, None)
        .await
        .expect("get upgraded version");
    assert_eq!(ver.ciphertext, dummy_cipher);

    let mut conn2 = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8"))
        .await
        .expect("reconnect sqlx");
    let meta_row = sqlx::query(
        "SELECT schema_version, min_reader_version FROM vault_meta WHERE singleton = 1",
    )
    .fetch_one(&mut conn2)
    .await
    .expect("vault_meta");
    assert_eq!(meta_row.get::<i64, _>("schema_version"), 3);
    assert_eq!(meta_row.get::<i64, _>("min_reader_version"), 3);
}

async fn create_rich_passkey_secret(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
    folder_id: Id,
) -> Id {
    let pk_id = Id::now_v7();
    let ver_id = Id::now_v7();
    let path = VaultPath::parse("apps/github-passkey").expect("path");
    let secret = VaultSecret {
        id: pk_id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        folder_id: Some(folder_id),
        secret_kind: VaultSecretKind::Passkey,
        path: path.clone(),
        title: None,
        icon_id: Some(BUILTIN_ICONS[6].to_owned()),
        metadata_cipher: shared::seal_secret_metadata(
            ctx,
            Some(folder_id),
            VaultSecretKind::Passkey,
            pk_id,
            path,
            "github",
            1,
        ),
        current_version_id: Some(ver_id),
        current_version_num: 1,
        dek_epoch: ctx.dek_epoch,
        outer_dek_epoch: None,
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_by_kind: ActorKind::User,
        created_by_id: Some(ctx.owner_id),
        updated_by_kind: ActorKind::User,
        updated_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    let ver_cipher = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt {
            dek_epoch: Some(ctx.dek_epoch),
            dek_id: Some(ctx.dek_id),
            ..HeaderExt::default()
        },
        &ContextAad::secret_version(
            ctx.tenant_id,
            ctx.vault_id,
            VaultSecretKind::Passkey,
            pk_id,
            ver_id,
            1,
            ctx.dek_id,
            ctx.dek_epoch,
        )
        .expect("aad"),
        b"dummy-passkey-payload",
    )
    .expect("seal");
    store
        .create_secret(CreateSecretRequest {
            secret,
            version: VaultSecretVersion {
                id: ver_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: pk_id,
                secret_kind: VaultSecretKind::Passkey,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: ver_cipher,
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(ctx.owner_id),
                created_at: ctx.now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: Vec::new(),
            audit: None,
        })
        .await
        .expect("create passkey secret");
    pk_id
}

async fn verify_256kib_attachment_and_hints(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
    pk_id: Id,
) {
    let att_id = Id::now_v7();
    let big_bytes = vec![0x4Bu8; 256 * 1024];
    let att_cipher = VgEnvelope::seal(
        &SealConfig::attachment_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt {
            dek_epoch: Some(ctx.dek_epoch),
            dek_id: Some(ctx.dek_id),
            ..HeaderExt::default()
        },
        &ContextAad::attachment(
            ctx.tenant_id,
            ctx.vault_id,
            pk_id,
            att_id,
            ctx.dek_id,
            ctx.dek_epoch,
        )
        .expect("att aad"),
        &big_bytes,
    )
    .expect("seal 256 KiB attachment");
    let meta_cipher = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt {
            dek_epoch: Some(ctx.dek_epoch),
            dek_id: Some(ctx.dek_id),
            ..HeaderExt::default()
        },
        &ContextAad::attachment_meta(
            ctx.tenant_id,
            ctx.vault_id,
            pk_id,
            att_id,
            ctx.dek_id,
            ctx.dek_epoch,
        )
        .expect("att meta aad"),
        b"meta",
    )
    .expect("seal att meta");
    store
        .put_secret_attachment(
            &VaultAttachment {
                meta: VaultAttachmentMeta {
                    id: att_id,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    secret_id: pk_id,
                    dek_id: ctx.dek_id,
                    dek_epoch: ctx.dek_epoch,
                    outer_dek_id: None,
                    outer_dek_epoch: None,
                    meta_cipher,
                    plaintext_size: big_bytes.len() as u64,
                    created_by_kind: ActorKind::User,
                    created_by_id: Some(ctx.owner_id),
                    created_at: ctx.now,
                },
                ciphertext: att_cipher,
            },
            None,
        )
        .await
        .expect("put attachment");
    let metas = store
        .list_secret_attachments(ctx.tenant_id, ctx.vault_id, pk_id)
        .await
        .expect("list attachment meta");
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].plaintext_size, 256 * 1024);
    let fetched = store
        .get_secret_attachment(ctx.tenant_id, ctx.vault_id, att_id)
        .await
        .expect("get attachment");
    let (_, opened) = VgEnvelope::open(
        KeyMaterial::Symmetric(&ctx.dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_attachment(),
        &ContextAad::attachment(
            ctx.tenant_id,
            ctx.vault_id,
            pk_id,
            att_id,
            ctx.dek_id,
            ctx.dek_epoch,
        )
        .expect("aad"),
        &fetched.ciphertext,
    )
    .expect("open 256 KiB attachment");
    assert_eq!(opened.expose(), big_bytes.as_slice());
}

async fn verify_local_factor_hints(store: &SqliteVaultStore, ctx: &shared::TestCtx) {
    let unlock_slot_id = Id::now_v7();
    store
        .create_local_unlock_slot(&VaultLocalUnlockSlot {
            id: unlock_slot_id,
            slot_label: "yk".to_owned(),
            factor_manifest: vec![1, 1],
            wrapped_local_mk: vec![0x77; 80],
            status: KeyStatus::Active,
            created_at: ctx.now,
            updated_at: ctx.now,
            revoked_at: None,
            row_version: 1,
        })
        .await
        .expect("create local slot");
    store
        .upsert_local_factor_hint(&VaultLocalFactorHint {
            slot_id: unlock_slot_id,
            factor_idx: 0,
            factor_kind: LocalFactorKind::YubiKeyChallenge,
            hint_json: r#"{"serial":12345,"slot":2}"#.to_owned(),
        })
        .await
        .expect("upsert hint");
    assert_eq!(
        store
            .list_local_factor_hints(unlock_slot_id)
            .await
            .expect("list hints")
            .len(),
        1
    );
}

async fn verify_v2_eqp_all_indexes(db_path: &Path) {
    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8"))
        .await
        .expect("connect eqp");
    for eqp_sql in [
        "EXPLAIN QUERY PLAN SELECT 1 FROM vault_secrets WHERE tenant_id = X'00' AND vault_id = X'00' AND icon_id = 'dragon' AND icon_id IS NOT NULL",
        "EXPLAIN QUERY PLAN SELECT 1 FROM vault_folder WHERE tenant_id = X'00' AND vault_id = X'00' AND icon_id = 'dragon' AND icon_id IS NOT NULL",
        "EXPLAIN QUERY PLAN SELECT item_id FROM vault_secret_tags WHERE tenant_id = X'00' AND vault_id = X'00' AND tag_key = 'team' AND has_value = 1 AND tag_value = 'infra'",
        "EXPLAIN QUERY PLAN SELECT id FROM vault_secret_files WHERE tenant_id = X'00' AND vault_id = X'00' AND item_id = X'00'",
        "EXPLAIN QUERY PLAN SELECT item_id FROM vault_passkey_index WHERE tenant_id = X'00' AND vault_id = X'00' AND rp_id_hmac = X'00'",
        "EXPLAIN QUERY PLAN SELECT id FROM vault_agent_policy WHERE tenant_id = X'00' AND vault_id = X'00' AND item_id = X'00' AND item_id IS NOT NULL",
        "EXPLAIN QUERY PLAN SELECT id FROM vault_agent_policy WHERE tenant_id = X'00' AND vault_id = X'00' AND folder_id = X'00' AND folder_id IS NOT NULL",
        "EXPLAIN QUERY PLAN SELECT id FROM vault_agent_policy WHERE tenant_id = X'00' AND vault_id = X'00' AND effect = 'allow' AND revoked_at IS NULL",
        "EXPLAIN QUERY PLAN SELECT id FROM vault_agent_token WHERE token_prefix = 'vgc_aaaaaaaaaaaa'",
        "EXPLAIN QUERY PLAN SELECT id FROM vault_agent_token WHERE tenant_id = X'00' AND vault_id = X'00'",
    ] {
        assert_eqp_uses_index(&mut conn, eqp_sql).await;
    }
}

async fn verify_icons_and_passkey_index(store: &SqliteVaultStore, ctx: &shared::TestCtx) -> Id {
    let norm = vaelguard_core::validate_and_normalize_icon(&minimal_1x1_png()).expect("normalize");
    let icon_uuid = Id::now_v7();
    let icon_id_str = icon_uuid.hyphenated().to_string();
    let custom_icon =
        VaultIcon::custom_png(icon_uuid, ctx.tenant_id, ctx.vault_id, None, norm, ctx.now);
    store.upsert_icon(&custom_icon).await.expect("upsert icon");
    assert_eq!(
        store
            .get_icon(ctx.tenant_id, ctx.vault_id, &icon_id_str)
            .await
            .expect("get icon"),
        custom_icon
    );
    assert_eq!(
        store
            .list_icons(ctx.tenant_id, ctx.vault_id)
            .await
            .expect("list icons")
            .len(),
        1
    );

    let folder_id = Id::now_v7();
    store
        .create_folder(
            &VaultFolder {
                id: folder_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                parent_id: None,
                icon_id: Some(icon_id_str.clone()),
                label_cipher: shared::seal_folder_label(ctx, folder_id, "apps", 1),
                dek_epoch: ctx.dek_epoch,
                outer_dek_epoch: None,
                created_at: ctx.now,
                updated_at: ctx.now,
                deleted_at: None,
                row_version: 1,
            },
            None,
        )
        .await
        .expect("create folder with custom icon");
    assert_eq!(
        store
            .delete_icon(ctx.tenant_id, ctx.vault_id, &icon_id_str)
            .await
            .unwrap_err(),
        StoreError::Conflict
    );

    let pk_id = create_rich_passkey_secret(store, ctx, folder_id).await;
    let rp_hmac = [0x9Au8; 32];
    store
        .upsert_passkey_index(&VaultPasskeyIndex {
            secret_id: pk_id,
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            dek_epoch: ctx.dek_epoch,
            rp_id_hmac: rp_hmac,
            cred_id_hmac: [0x11u8; 32],
        })
        .await
        .expect("upsert passkey index");
    let found_pks = store
        .list_passkeys_by_rp(ctx.tenant_id, ctx.vault_id, &rp_hmac, ctx.now)
        .await
        .expect("list passkeys");
    assert_eq!(found_pks.len(), 1);
    assert_eq!(found_pks[0].id, pk_id);
    pk_id
}

#[tokio::test]
async fn rich_v2_features_triggers_and_explain_query_plan_no_scan() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("rich-v2.sqlite");
    let store = open_with_options(
        &db_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..Default::default()
        },
    )
    .await
    .expect("open local v2");

    let ctx = shared::TestCtx::new(1_780_010_000);
    let mut vault = shared::make_vault(&ctx, "rich-vault", EncryptionMode::ClientE2eeDouble);
    vault.vault_kind = VaultKind::Personal;
    vault.owner_kind = VaultOwnerKind::User;
    vault.owner_id = ctx.owner_id;
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::LocalMk,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(&vault, &[slot], None)
        .await
        .expect("create vault");

    let pk_id = verify_icons_and_passkey_index(&store, &ctx).await;

    // Tags
    let tags = vec![
        VaultSecretTag {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            secret_id: pk_id,
            tag_key: "prod".to_owned(),
            tag_value: None,
            created_at: ctx.now,
        },
        VaultSecretTag {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            secret_id: pk_id,
            tag_key: "team".to_owned(),
            tag_value: Some("infra".to_owned()),
            created_at: ctx.now,
        },
    ];
    store
        .set_secret_tags(ctx.tenant_id, ctx.vault_id, pk_id, &tags, ctx.now)
        .await
        .expect("set tags");
    assert_eq!(
        store
            .list_secret_tags(ctx.tenant_id, ctx.vault_id, pk_id)
            .await
            .expect("list tags")
            .len(),
        2
    );
    assert_eq!(
        store
            .find_secret_ids_by_tag(ctx.tenant_id, ctx.vault_id, "team", Some("infra"))
            .await
            .expect("find tag"),
        vec![pk_id]
    );
    assert_eq!(
        store
            .find_secret_ids_by_tag(ctx.tenant_id, ctx.vault_id, "team", Some("other"))
            .await
            .expect("miss tag"),
        Vec::<Id>::new()
    );

    verify_256kib_attachment_and_hints(&store, &ctx, pk_id).await;
    verify_local_factor_hints(&store, &ctx).await;
    verify_v2_eqp_all_indexes(&db_path).await;

    store
        .purge_secret(ctx.tenant_id, ctx.vault_id, pk_id, 1, ctx.now, None)
        .await
        .expect("purge passkey secret");
    assert_eq!(
        store
            .list_secret_attachments(ctx.tenant_id, ctx.vault_id, pk_id)
            .await
            .expect("empty att"),
        Vec::new()
    );
    assert_eq!(
        store
            .list_secret_tags(ctx.tenant_id, ctx.vault_id, pk_id)
            .await
            .expect("empty tags"),
        Vec::new()
    );
}

async fn seed_secret_for_agent_test(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
    fid: Id,
    path_str: &str,
) -> Id {
    let iid = Id::now_v7();
    let ver_id = Id::now_v7();
    let path = VaultPath::parse(path_str).expect("path");
    let secret = VaultSecret {
        id: iid,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        folder_id: Some(fid),
        secret_kind: VaultSecretKind::Secret,
        path: path.clone(),
        title: None,
        icon_id: None,
        metadata_cipher: shared::seal_secret_metadata(
            ctx,
            Some(fid),
            VaultSecretKind::Secret,
            iid,
            path,
            "s",
            1,
        ),
        current_version_id: Some(ver_id),
        current_version_num: 1,
        dek_epoch: ctx.dek_epoch,
        outer_dek_epoch: None,
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_by_kind: ActorKind::User,
        created_by_id: Some(ctx.owner_id),
        updated_by_kind: ActorKind::User,
        updated_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    let payload = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
        SecretBytes::from_slice(b"secret-val"),
    )))
    .expect("encode");
    let cipher = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt {
            dek_epoch: Some(ctx.dek_epoch),
            dek_id: Some(ctx.dek_id),
            ..HeaderExt::default()
        },
        &ContextAad::secret_version(
            ctx.tenant_id,
            ctx.vault_id,
            VaultSecretKind::Secret,
            iid,
            ver_id,
            1,
            ctx.dek_id,
            ctx.dek_epoch,
        )
        .expect("aad"),
        payload.expose(),
    )
    .expect("seal");
    store
        .create_secret(CreateSecretRequest {
            secret,
            version: VaultSecretVersion {
                id: ver_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: iid,
                secret_kind: VaultSecretKind::Secret,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: cipher,
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(ctx.owner_id),
                created_at: ctx.now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: Vec::new(),
            audit: None,
        })
        .await
        .expect("create secret");
    iid
}

async fn seed_policies_and_token(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
    f_root: Id,
) -> (Id, Id, [u8; 32], &'static str) {
    let p_allow = Id::now_v7();
    let p_deny = Id::now_v7();
    let allow = VaultAgentPolicy {
        id: p_allow,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        name: "vault-use".to_owned(),
        description: None,
        effect: GrantEffect::Allow,
        folder_id: None,
        include_subfolders: true,
        secret_id: None,
        path_pattern: Some("**".to_owned()),
        tag_key: None,
        tag_value: None,
        allowed_fields: vec!["*".to_owned()],
        can_use: true,
        can_read_meta: true,
        can_reveal: false,
        can_write: false,
        allowed_commands: vec!["/usr/bin/psql".to_owned()],
        priority: 100,
        disabled: false,
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    let mut deny = allow.clone();
    deny.id = p_deny;
    "root-deny".clone_into(&mut deny.name);
    deny.effect = GrantEffect::Deny;
    deny.folder_id = Some(f_root);
    deny.path_pattern = None;
    deny.can_reveal = true;
    deny.can_write = true;
    deny.allowed_commands = Vec::new();
    deny.priority = 1;

    store
        .upsert_agent_policy(&allow, None)
        .await
        .expect("upsert allow");
    store
        .upsert_agent_policy(&deny, None)
        .await
        .expect("upsert deny");

    let token_hash = [0xD4u8; 32];
    let token_prefix = "vgc_TestPref1234";
    let tok_id = Id::now_v7();
    store
        .create_agent_token(
            &VaultAgentToken {
                id: tok_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                label: "ci-runner".to_owned(),
                token_prefix: token_prefix.to_owned(),
                token_hash: KeyBytes::new(token_hash),
                policy_ids: vec![p_allow],
                expires_at: Some(ctx.now + Duration::hours(1)),
                max_uses: Some(2),
                used_count: 0,
                last_used_at: None,
                created_at: ctx.now,
                revoked_at: None,
                row_version: 0,
            },
            None,
        )
        .await
        .expect("create token");
    (p_allow, tok_id, token_hash, token_prefix)
}

async fn setup_agent_policy_and_token(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
) -> (Id, Id, Id, Id, Id, [u8; 32], &'static str) {
    let mut vault = shared::make_vault(ctx, "agent-vault", EncryptionMode::ClientE2eeDouble);
    vault.vault_kind = VaultKind::Personal;
    vault.owner_kind = VaultOwnerKind::User;
    vault.owner_id = ctx.owner_id;
    let slot = shared::seal_vault_dek_slot(
        ctx,
        Id::now_v7(),
        PrincipalKind::LocalMk,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(&vault, &[slot], None)
        .await
        .expect("create vault");

    let f_root = Id::now_v7();
    let f_mid = Id::now_v7();
    let f_clean = Id::now_v7();
    for (fid, parent, name) in [
        (f_root, None, "root"),
        (f_mid, Some(f_root), "mid"),
        (f_clean, None, "clean"),
    ] {
        store
            .create_folder(
                &VaultFolder {
                    id: fid,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    parent_id: parent,
                    icon_id: None,
                    label_cipher: shared::seal_folder_label(ctx, fid, name, 1),
                    dek_epoch: ctx.dek_epoch,
                    outer_dek_epoch: None,
                    created_at: ctx.now,
                    updated_at: ctx.now,
                    deleted_at: None,
                    row_version: 1,
                },
                None,
            )
            .await
            .expect("create folder");
    }

    let denied_item_id = seed_secret_for_agent_test(store, ctx, f_mid, "root/mid/db").await;
    let clean_item_id = seed_secret_for_agent_test(store, ctx, f_clean, "clean/api").await;
    let (p_allow, tok_id, token_hash, token_prefix) =
        seed_policies_and_token(store, ctx, f_root).await;

    (
        denied_item_id,
        clean_item_id,
        f_mid,
        p_allow,
        tok_id,
        token_hash,
        token_prefix,
    )
}

fn make_consume_req(
    ctx: &shared::TestCtx,
    item_id: Id,
    token_prefix: &str,
    hash: [u8; 32],
    capability: AgentCapability,
    command: Option<&str>,
    offset_secs: i64,
) -> AgentTokenConsumeRequest {
    AgentTokenConsumeRequest {
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        secret_id: item_id,
        token_prefix: token_prefix.to_owned(),
        presented_token_hash: KeyBytes::new(hash),
        capability,
        field_name: Some("password".to_owned()),
        command: command.map(str::to_owned),
        now: ctx.now + Duration::seconds(offset_secs),
    }
}

async fn assert_agent_trigger_guards(conn: &mut sqlx::SqliteConnection, p_allow: Id, tok_id: Id) {
    assert!(
        sqlx::query("DELETE FROM vault_agent_policy WHERE id = ?")
            .bind(p_allow.as_bytes().as_slice())
            .execute(&mut *conn)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE vault_agent_token SET used_count = 0 WHERE id = ?")
            .bind(tok_id.as_bytes().as_slice())
            .execute(&mut *conn)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM vault_agent_token WHERE id = ?")
            .bind(tok_id.as_bytes().as_slice())
            .execute(&mut *conn)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn agent_policy_trashed_folder_deny_atomic_token_consume_and_server_e2ee_guards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("agent-policy.sqlite");
    let store = open_with_options(
        &db_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..Default::default()
        },
    )
    .await
    .expect("open store");

    let ctx = shared::TestCtx::new(1_780_020_000);
    let (denied_item_id, clean_item_id, f_mid, p_allow, tok_id, token_hash, token_prefix) =
        setup_agent_policy_and_token(&store, &ctx).await;

    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8"))
        .await
        .expect("connect");
    sqlx::query(
        "UPDATE vault_folder SET deleted_at = '2026-01-01T00:00:01.000000000Z' WHERE id = ?",
    )
    .bind(f_mid.as_bytes().as_slice())
    .execute(&mut conn)
    .await
    .expect("mark mid folder trashed");

    for (iid, cap, cmd, h) in [
        (
            denied_item_id,
            AgentCapability::UseSecret,
            Some("/usr/bin/psql"),
            token_hash,
        ),
        (clean_item_id, AgentCapability::ReadSecret, None, token_hash),
        (
            clean_item_id,
            AgentCapability::UseSecret,
            Some("/usr/bin/psql"),
            [0xFFu8; 32],
        ),
    ] {
        let req = make_consume_req(&ctx, iid, token_prefix, h, cap, cmd, 2);
        assert_eq!(
            store
                .verify_and_consume_agent_token(&req)
                .await
                .unwrap_err(),
            StoreError::Denied
        );
    }

    let c1 = store
        .verify_and_consume_agent_token(&make_consume_req(
            &ctx,
            clean_item_id,
            token_prefix,
            token_hash,
            AgentCapability::UseSecret,
            Some("/usr/bin/psql"),
            3,
        ))
        .await
        .expect("consume 1");
    assert_eq!(c1.token.used_count, 1);
    let c2 = store
        .verify_and_consume_agent_token(&make_consume_req(
            &ctx,
            clean_item_id,
            token_prefix,
            token_hash,
            AgentCapability::UseSecret,
            Some("/usr/bin/psql"),
            4,
        ))
        .await
        .expect("consume 2");
    assert_eq!(c2.token.used_count, 2);
    let exhausted = make_consume_req(
        &ctx,
        clean_item_id,
        token_prefix,
        token_hash,
        AgentCapability::UseSecret,
        Some("/usr/bin/psql"),
        5,
    );
    assert_eq!(
        store
            .verify_and_consume_agent_token(&exhausted)
            .await
            .unwrap_err(),
        StoreError::Denied
    );

    let audits = store
        .list_audit(ctx.tenant_id, Some(ctx.vault_id), 0, 100)
        .await
        .expect("audit");
    assert_eq!(
        audits.iter().filter(|a| a.token_id == Some(tok_id)).count(),
        2
    );
    assert_agent_trigger_guards(&mut conn, p_allow, tok_id).await;
}

#[tokio::test]
async fn server_e2ee_blocks_tags_and_custom_icons() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open(&dir.path().join("server-e2ee-guards.sqlite"))
        .await
        .expect("open server store");
    let ctx = shared::TestCtx::new(1_780_030_000);
    let outer_dek_id = Id::now_v7();
    let outer_dek = KeyBytes::new([0x91u8; 32]);
    let vault_slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::Recovery,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    let mut vault = shared::make_vault(&ctx, "server-e2ee", EncryptionMode::ClientE2eeDouble);
    vault.outer_dek_id = Some(outer_dek_id);
    vault.outer_dek_epoch = Some(1);
    store
        .create_vault(&vault, &[vault_slot], None)
        .await
        .expect("create server e2ee vault");
    let (secret_id, _, _) = seed_double_layer_secret(&store, &ctx, outer_dek_id, &outer_dek).await;

    let norm = vaelguard_core::validate_and_normalize_icon(&minimal_1x1_png()).expect("normalize");
    let icon = VaultIcon::custom_png(
        Id::now_v7(),
        ctx.tenant_id,
        ctx.vault_id,
        None,
        norm,
        ctx.now,
    );
    assert!(store.upsert_icon(&icon).await.is_err());

    let tag = VaultSecretTag {
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        secret_id,
        tag_key: "env".to_owned(),
        tag_value: Some("prod".to_owned()),
        created_at: ctx.now,
    };
    assert!(
        store
            .set_secret_tags(ctx.tenant_id, ctx.vault_id, secret_id, &[tag], ctx.now)
            .await
            .is_err()
    );
}

async fn verify_icon_regressions(
    store: &SqliteVaultStore,
    conn: &mut sqlx::SqliteConnection,
    ctx: &shared::TestCtx,
) {
    assert!(
        sqlx::query(
            "INSERT INTO vault_icons (id, tenant_id, vault_id, kind, slug, created_at) \
             VALUES ('evil', ?, ?, 'built_in', 'evil', '2026-01-01T00:00:00.000000000Z')"
        )
        .bind(ctx.tenant_id.as_bytes().as_slice())
        .bind(ctx.vault_id.as_bytes().as_slice())
        .execute(&mut *conn)
        .await
        .is_err()
    );

    let norm1 = vaelguard_core::validate_and_normalize_icon(&minimal_1x1_png()).expect("norm1");
    let icon_id = Id::now_v7();
    let icon1 = VaultIcon::custom_png(icon_id, ctx.tenant_id, ctx.vault_id, None, norm1, ctx.now);
    store.upsert_icon(&icon1).await.expect("upsert icon1");

    let jpeg_hex = "ffd8ffe000104a46494600010100000100010000ffdb004300080606070605080707070909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837292c30313434341f27393d38323c2e333432ffdb0043010909090c0b0c180d0d1832211c213232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232ffc00011080002000203012200021101031101ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f008e8a28af903f373fffd9";
    let mut jpeg = Vec::with_capacity(jpeg_hex.len() / 2);
    for i in (0..jpeg_hex.len()).step_by(2) {
        jpeg.push(u8::from_str_radix(&jpeg_hex[i..i + 2], 16).expect("hex"));
    }
    let norm2 = vaelguard_core::validate_and_normalize_icon(&jpeg).expect("norm2");
    let icon2 = VaultIcon::custom_png(icon_id, ctx.tenant_id, ctx.vault_id, None, norm2, ctx.now);
    assert_eq!(
        store.upsert_icon(&icon2).await.unwrap_err(),
        StoreError::Conflict
    );
}

async fn verify_passkey_index_regressions(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
) -> (Id, Id) {
    let folder_id = Id::now_v7();
    store
        .create_folder(
            &VaultFolder {
                id: folder_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                parent_id: None,
                icon_id: None,
                label_cipher: shared::seal_folder_label(ctx, folder_id, "pk", 1),
                dek_epoch: ctx.dek_epoch,
                outer_dek_epoch: None,
                created_at: ctx.now,
                updated_at: ctx.now,
                deleted_at: None,
                row_version: 1,
            },
            None,
        )
        .await
        .expect("create folder");
    let pk_id = create_rich_passkey_secret(store, ctx, folder_id).await;

    let other_ctx = shared::TestCtx::new(1_780_040_010);
    assert_eq!(
        store
            .upsert_passkey_index(&VaultPasskeyIndex {
                secret_id: pk_id,
                tenant_id: other_ctx.tenant_id,
                vault_id: other_ctx.vault_id,
                dek_epoch: 1,
                rp_id_hmac: [0x11; 32],
                cred_id_hmac: [0x22; 32],
            })
            .await
            .unwrap_err(),
        StoreError::Conflict
    );

    for (epoch, rp, cred) in [(1, [0x31; 32], [0x32; 32]), (2, [0x41; 32], [0x42; 32])] {
        store
            .upsert_passkey_index(&VaultPasskeyIndex {
                secret_id: pk_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                dek_epoch: epoch,
                rp_id_hmac: rp,
                cred_id_hmac: cred,
            })
            .await
            .expect("upsert passkey index");
    }
    assert_eq!(
        store
            .list_passkeys_by_rp(ctx.tenant_id, ctx.vault_id, &[0x31; 32], ctx.now)
            .await
            .expect("old rp"),
        Vec::new()
    );
    assert_eq!(
        store
            .list_passkeys_by_rp(ctx.tenant_id, ctx.vault_id, &[0x41; 32], ctx.now)
            .await
            .expect("new rp")
            .len(),
        1
    );
    (folder_id, pk_id)
}

async fn verify_agent_immutability_regressions(
    store: &SqliteVaultStore,
    conn: &mut sqlx::SqliteConnection,
    ctx: &shared::TestCtx,
) {
    let pol_id = Id::now_v7();
    let mut pol = VaultAgentPolicy {
        id: pol_id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        name: "allow-pol".to_owned(),
        description: None,
        effect: GrantEffect::Allow,
        folder_id: None,
        include_subfolders: true,
        secret_id: None,
        path_pattern: Some("**".to_owned()),
        tag_key: None,
        tag_value: None,
        allowed_fields: vec!["*".to_owned()],
        can_use: true,
        can_read_meta: true,
        can_reveal: false,
        can_write: false,
        allowed_commands: vec!["/usr/bin/psql".to_owned()],
        priority: 1,
        disabled: false,
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    store
        .upsert_agent_policy(&pol, None)
        .await
        .expect("upsert allow pol");
    pol.effect = GrantEffect::Deny;
    assert_eq!(
        store.upsert_agent_policy(&pol, None).await.unwrap_err(),
        StoreError::Conflict
    );

    let tok_id = Id::now_v7();
    store
        .create_agent_token(
            &VaultAgentToken {
                id: tok_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                label: "tok".to_owned(),
                token_prefix: "vgc_RegTestTok01".to_owned(),
                token_hash: KeyBytes::new([0xAAu8; 32]),
                policy_ids: vec![pol_id],
                expires_at: Some(ctx.now + Duration::hours(1)),
                max_uses: Some(5),
                used_count: 0,
                last_used_at: None,
                created_at: ctx.now,
                revoked_at: None,
                row_version: 0,
            },
            None,
        )
        .await
        .expect("create token");
    for q in [
        "UPDATE vault_agent_token SET max_uses = 999 WHERE id = ?",
        "UPDATE vault_agent_token SET expires_at = NULL WHERE id = ?",
    ] {
        assert!(
            sqlx::query(q)
                .bind(tok_id.as_bytes().as_slice())
                .execute(&mut *conn)
                .await
                .is_err()
        );
    }
    store
        .revoke_agent_token(ctx.tenant_id, ctx.vault_id, tok_id, 0, ctx.now, None)
        .await
        .expect("revoke token");
    assert!(
        sqlx::query("UPDATE vault_agent_token SET label = 'tampered' WHERE id = ?")
            .bind(tok_id.as_bytes().as_slice())
            .execute(&mut *conn)
            .await
            .is_err()
    );
    store
        .revoke_agent_policy(ctx.tenant_id, ctx.vault_id, pol_id, 0, ctx.now, None)
        .await
        .expect("revoke policy");
    assert!(
        sqlx::query("UPDATE vault_agent_policy SET name = 'tampered' WHERE id = ?")
            .bind(pol_id.as_bytes().as_slice())
            .execute(&mut *conn)
            .await
            .is_err()
    );
}

fn make_test_folder(
    ctx: &shared::TestCtx,
    id: Id,
    parent_id: Option<Id>,
    name: &str,
) -> VaultFolder {
    VaultFolder {
        id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        parent_id,
        icon_id: None,
        label_cipher: shared::seal_folder_label(ctx, id, name, 1),
        dek_epoch: ctx.dek_epoch,
        outer_dek_epoch: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        deleted_at: None,
        row_version: 1,
    }
}

async fn verify_folder_depth_regression(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
    folder_id: Id,
) {
    assert_eq!(vaelguard_core::MAX_FOLDER_DEPTH, 8);
    let mut chain = vec![folder_id];
    let mut parent = Some(folder_id);
    for depth in 2..=vaelguard_core::MAX_FOLDER_DEPTH {
        let fid = Id::now_v7();
        store
            .create_folder(
                &make_test_folder(ctx, fid, parent, &format!("d{depth}")),
                None,
            )
            .await
            .expect("create folder up to depth 8");
        chain.push(fid);
        parent = Some(fid);
    }
    let too_deep_id = Id::now_v7();
    assert_eq!(
        store
            .create_folder(&make_test_folder(ctx, too_deep_id, parent, "d9"), None)
            .await
            .unwrap_err(),
        StoreError::Conflict
    );

    // Moving a 2-node subtree onto depth 7 (total depth 9) must be rejected, while depth 6 (total 8) succeeds.
    let sub_root = Id::now_v7();
    let sub_child = Id::now_v7();
    for (fid, pid, name) in [
        (sub_root, None, "sub-root"),
        (sub_child, Some(sub_root), "sub-child"),
    ] {
        store
            .create_folder(&make_test_folder(ctx, fid, pid, name), None)
            .await
            .expect("create subtree");
    }
    let sub_root_label = shared::seal_folder_label(ctx, sub_root, "sub-root", 1);
    assert_eq!(
        store
            .move_folder(
                ctx.tenant_id,
                ctx.vault_id,
                sub_root,
                Some(chain[6]),
                &sub_root_label,
                1,
                ctx.now,
                None,
            )
            .await
            .unwrap_err(),
        StoreError::Conflict
    );
    store
        .move_folder(
            ctx.tenant_id,
            ctx.vault_id,
            sub_root,
            Some(chain[5]),
            &sub_root_label,
            1,
            ctx.now,
            None,
        )
        .await
        .expect("move 2-node subtree to depth 6 (max depth 8) succeeds");
}

async fn verify_attachment_delete_change_log_regression(
    store: &SqliteVaultStore,
    conn: &mut sqlx::SqliteConnection,
    ctx: &shared::TestCtx,
    folder_id: Id,
    pk_id: Id,
) {
    let att_id = Id::now_v7();
    let att_meta = PayloadCodec::encode(&Payload::AttachmentMeta(
        vaelguard_core::AttachmentMetaBody {
            filename: vaelguard_core::SecretText::new("a.bin"),
            content_type: "application/octet-stream".to_owned(),
            byte_len: 4,
            sha256: [0x11; 32],
        },
    ))
    .expect("meta");
    let att_meta_cipher = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt {
            dek_epoch: Some(ctx.dek_epoch),
            dek_id: Some(ctx.dek_id),
            ..HeaderExt::default()
        },
        &ContextAad::attachment_meta(
            ctx.tenant_id,
            ctx.vault_id,
            pk_id,
            att_id,
            ctx.dek_id,
            ctx.dek_epoch,
        )
        .expect("aad"),
        att_meta.expose(),
    )
    .expect("seal meta");
    let att_cipher = VgEnvelope::seal(
        &SealConfig::attachment_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt {
            dek_epoch: Some(ctx.dek_epoch),
            dek_id: Some(ctx.dek_id),
            ..HeaderExt::default()
        },
        &ContextAad::attachment(
            ctx.tenant_id,
            ctx.vault_id,
            pk_id,
            att_id,
            ctx.dek_id,
            ctx.dek_epoch,
        )
        .expect("aad"),
        b"data",
    )
    .expect("seal att");
    store
        .put_secret_attachment(
            &VaultAttachment {
                meta: VaultAttachmentMeta {
                    id: att_id,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    secret_id: pk_id,
                    dek_id: ctx.dek_id,
                    dek_epoch: ctx.dek_epoch,
                    outer_dek_id: None,
                    outer_dek_epoch: None,
                    meta_cipher: att_meta_cipher,
                    plaintext_size: 4,
                    created_by_kind: ActorKind::User,
                    created_by_id: Some(ctx.owner_id),
                    created_at: ctx.now,
                },
                ciphertext: att_cipher,
            },
            None,
        )
        .await
        .expect("put attachment");
    let del_seq = store
        .delete_secret_attachment(ctx.tenant_id, ctx.vault_id, att_id, ctx.now, None)
        .await
        .expect("delete attachment");
    let logged_folder: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT folder_id FROM vault_change_log WHERE vault_id = ? AND sync_seq = ?",
    )
    .bind(ctx.vault_id.as_bytes().as_slice())
    .bind(i64::try_from(del_seq).expect("seq"))
    .fetch_one(&mut *conn)
    .await
    .expect("change log folder");
    assert_eq!(
        logged_folder.as_deref(),
        Some(folder_id.as_bytes().as_slice())
    );
}

#[tokio::test]
async fn milestone_l1_5_store_hardening_regressions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("l1-5-regressions.sqlite");
    let store = open_with_options(
        &db_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..Default::default()
        },
    )
    .await
    .expect("open local v2");

    let ctx = shared::TestCtx::new(1_780_040_000);
    let mut vault = shared::make_vault(&ctx, "reg-vault", EncryptionMode::ClientE2eeDouble);
    vault.vault_kind = VaultKind::Personal;
    vault.owner_kind = VaultOwnerKind::User;
    vault.owner_id = ctx.owner_id;
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::LocalMk,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(&vault, &[slot], None)
        .await
        .expect("create vault");

    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8"))
        .await
        .expect("connect");
    verify_icon_regressions(&store, &mut conn, &ctx).await;
    let (folder_id, pk_id) = verify_passkey_index_regressions(&store, &ctx).await;
    verify_agent_immutability_regressions(&store, &mut conn, &ctx).await;
    verify_folder_depth_regression(&store, &ctx, folder_id).await;
    verify_attachment_delete_change_log_regression(&store, &mut conn, &ctx, folder_id, pk_id).await;
    verify_find_item_ids_by_tag_eqp_regression(&mut conn).await;
}

async fn verify_find_item_ids_by_tag_eqp_regression(conn: &mut sqlx::SqliteConnection) {
    for eqp_sql in [
        "EXPLAIN QUERY PLAN \
         SELECT t.item_id FROM vault_secret_tags t INDEXED BY vault_secret_tags_lookup \
         JOIN vault_secrets i ON i.tenant_id = t.tenant_id AND i.vault_id = t.vault_id AND i.id = t.item_id \
         WHERE t.tenant_id = X'00000000000000000000000000000000' AND t.vault_id = X'00000000000000000000000000000000' \
           AND t.tag_key = 'team' AND t.has_value = 1 AND t.tag_value = 'infra' AND i.deleted_at IS NULL",
        "EXPLAIN QUERY PLAN \
         SELECT t.item_id FROM vault_secret_tags t INDEXED BY vault_secret_tags_lookup \
         JOIN vault_secrets i ON i.tenant_id = t.tenant_id AND i.vault_id = t.vault_id AND i.id = t.item_id \
         WHERE t.tenant_id = X'00000000000000000000000000000000' AND t.vault_id = X'00000000000000000000000000000000' \
           AND t.tag_key = 'team' AND i.deleted_at IS NULL",
    ] {
        let rows = sqlx::query(eqp_sql)
            .fetch_all(&mut *conn)
            .await
            .expect("explain query plan");
        let details: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
        assert!(
            details
                .iter()
                .any(|d| d.contains("vault_secret_tags_lookup")),
            "expected vault_secret_tags_lookup in EQP for `{eqp_sql}`, got {details:?}"
        );
        assert!(
            !details
                .iter()
                .any(|d| d.contains("sqlite_autoindex_vault_secret_tags_1")),
            "unexpected sqlite_autoindex_vault_secret_tags_1 in EQP for `{eqp_sql}`, got {details:?}"
        );
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn migration_v2_to_v3_and_m2b_store_contracts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("populated-v2.sqlite");

    // Step 1: Seed a v2 database using SCHEMA + SCHEMA_V2.
    let v2_cfg = SqliteConfig::new(&db_path)
        .max_connections(1)
        .durability(SqliteDurability::Durable);
    let pool = SqlitePoolProvider::connect(v2_cfg)
        .await
        .expect("connect v2");
    let backend = SqliteBackend::new("vault_schema_history", 5_000).expect("backend");
    let v1_mig = Migration::new(1, "vault_schema", SCHEMA, None).expect("v1 mig");
    let v2_mig = Migration::new(2, "local_rich_features", SCHEMA_V2, None).expect("v2 mig");
    let m2_only = Migrations::new(vec![v1_mig, v2_mig]).expect("migrations v1..=v2");
    backend
        .up_with_pool(
            &pool,
            "vault",
            &m2_only,
            "vaelguard-vault/sqlite/v1",
            &[
                "vault_meta",
                "vault_encryption_policy",
                "vault_org_ca",
                "vault_org_ca_crl",
                "vault_principal_key",
                "vault",
                "vault_folder",
                "vault_key_slot",
                "vault_secrets",
                "vault_secret_versions",
                "vault_key_meta",
                "vault_cert_meta",
                "vault_login_index",
                "vault_secret_links",
                "vault_grant",
                "vault_audit",
                "vault_change_log",
                "vault_sync_cursor",
                "vault_local_unlock_slot",
                "vault_sync_remote",
                "vault_icons",
                "vault_secret_tags",
                "vault_secret_files",
                "vault_passkey_index",
                "vault_agent_policy",
                "vault_agent_token",
                "vault_local_factor_hint",
            ],
        )
        .await
        .expect("apply v1+v2");
    drop(pool);

    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8"))
        .await
        .expect("sqlx connect v2");
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut conn)
        .await
        .expect("fk");
    sqlx::query("UPDATE vault_meta SET store_kind = 'local_single_user' WHERE singleton = 1")
        .execute(&mut conn)
        .await
        .expect("set local_single_user");

    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let fid = Id::now_v7();
    let iid = Id::now_v7();
    let dummy_cipher = vec![0x56u8; 80];
    insert_legacy_v1_rows(&mut conn, tid, vid, fid, iid, &dummy_cipher).await;

    // Also insert a v2 key + cert + cert_key link to verify preservation across v2 -> v3 copy-swap.
    let ts_str = "2026-01-01T00:00:00.000000000Z";
    let key_id = Id::now_v7();
    let key_ver_id = Id::now_v7();
    let cert_id = Id::now_v7();
    let cert_ver_id = Id::now_v7();
    let dek_id = Id::now_v7();
    sqlx::query(
        "INSERT INTO vault_secrets (id, tenant_id, vault_id, folder_id, item_kind, path, title, metadata_cipher, current_version_id, current_version_num, dek_epoch, disabled, created_by_kind, updated_by_kind, created_at, updated_at, row_version) \
         VALUES (?, ?, ?, ?, 'key', 'legacy/ssh-key', NULL, ?, ?, 1, 1, 0, 'user', 'user', ?, ?, 1)",
    )
    .bind(key_id.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(fid.as_bytes().as_slice())
    .bind(&dummy_cipher)
    .bind(key_ver_id.as_bytes().as_slice())
    .bind(ts_str)
    .bind(ts_str)
    .execute(&mut conn)
    .await
    .expect("insert v2 key");
    sqlx::query(
        "INSERT INTO vault_secret_versions (id, tenant_id, vault_id, item_id, item_kind, version_num, dek_id, dek_epoch, ciphertext, created_by_kind, created_at) \
         VALUES (?, ?, ?, ?, 'key', 1, ?, 1, ?, 'user', ?)",
    )
    .bind(key_ver_id.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(key_id.as_bytes().as_slice())
    .bind(dek_id.as_bytes().as_slice())
    .bind(&dummy_cipher)
    .bind(ts_str)
    .execute(&mut conn)
    .await
    .expect("insert v2 key ver");
    sqlx::query(
        "INSERT INTO vault_key_meta (item_id, tenant_id, vault_id, item_kind, key_usage, visibility, algorithm, fingerprint, public_blob, updated_at, row_version) \
         VALUES (?, ?, ?, 'key', 'tls', 'private', 'rsa-2048', ?, ?, ?, 1)",
    )
    .bind(key_id.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind("a".repeat(64))
    .bind(vec![0x11u8; 64])
    .bind(ts_str)
    .execute(&mut conn)
    .await
    .expect("insert v2 key meta");

    sqlx::query(
        "INSERT INTO vault_secrets (id, tenant_id, vault_id, folder_id, item_kind, path, title, metadata_cipher, current_version_id, current_version_num, dek_epoch, disabled, created_by_kind, updated_by_kind, created_at, updated_at, row_version) \
         VALUES (?, ?, ?, ?, 'certificate', 'legacy/tls-cert', NULL, ?, ?, 1, 1, 0, 'user', 'user', ?, ?, 1)",
    )
    .bind(cert_id.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(fid.as_bytes().as_slice())
    .bind(&dummy_cipher)
    .bind(cert_ver_id.as_bytes().as_slice())
    .bind(ts_str)
    .bind(ts_str)
    .execute(&mut conn)
    .await
    .expect("insert v2 cert");
    sqlx::query(
        "INSERT INTO vault_secret_versions (id, tenant_id, vault_id, item_id, item_kind, version_num, dek_id, dek_epoch, ciphertext, created_by_kind, created_at) \
         VALUES (?, ?, ?, ?, 'certificate', 1, ?, 1, ?, 'user', ?)",
    )
    .bind(cert_ver_id.as_bytes().as_slice())
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(cert_id.as_bytes().as_slice())
    .bind(dek_id.as_bytes().as_slice())
    .bind(&dummy_cipher)
    .bind(ts_str)
    .execute(&mut conn)
    .await
    .expect("insert v2 cert ver");
    sqlx::query(
        "INSERT INTO vault_secret_links (tenant_id, vault_id, link_kind, source_id, source_kind, target_id, target_kind, created_at) \
         VALUES (?, ?, 'cert_key', ?, 'certificate', ?, 'key', ?)",
    )
    .bind(tid.as_bytes().as_slice())
    .bind(vid.as_bytes().as_slice())
    .bind(cert_id.as_bytes().as_slice())
    .bind(key_id.as_bytes().as_slice())
    .bind(ts_str)
    .execute(&mut conn)
    .await
    .expect("insert v2 cert_key link");
    conn.close().await.expect("close sqlx");

    // Step 2: Reopen with v3 binary -> automatic v2 -> v3 upgrade!
    let store = open_with_options(
        &db_path,
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            ..Default::default()
        },
    )
    .await
    .expect("upgrade v2 -> v3");

    let km_v2 = store
        .read_key_meta(tid, vid, key_id)
        .await
        .expect("read preserved v2 key meta");
    assert_eq!(km_v2.key_kind, None);
    let links_v2 = store
        .list_secret_links(tid, vid, cert_id)
        .await
        .expect("read preserved v2 link");
    assert_eq!(links_v2.len(), 1);
    assert_eq!(
        links_v2[0].link_kind,
        vaelguard_core::SecretLinkKind::CertKey
    );

    let mut conn3 = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8"))
        .await
        .expect("reconnect sqlx v3");
    let meta_row = sqlx::query(
        "SELECT schema_version, min_reader_version FROM vault_meta WHERE singleton = 1",
    )
    .fetch_one(&mut conn3)
    .await
    .expect("vault_meta v3");
    assert_eq!(meta_row.get::<i64, _>("schema_version"), 3);
    assert_eq!(meta_row.get::<i64, _>("min_reader_version"), 3);
    conn3.close().await.expect("close conn3");

    // Step 3: Exercise key_kind persistence, Passphrase/LoginPasskey constraints, cascade depth,
    // update_secret_metadata, and commit_import_bundle atomic rollback on a fresh v3 vault.
    let mut ctx = shared::TestCtx::new(1_780_050_000);
    ctx.tenant_id = tid;
    ctx.owner_id = tid;
    let mut v3 = shared::make_vault(&ctx, "v3-contracts", EncryptionMode::ClientE2eeDouble);
    v3.vault_kind = VaultKind::Personal;
    v3.owner_kind = VaultOwnerKind::User;
    v3.owner_id = tid;
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::LocalMk,
        tid,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_vault(&v3, &[slot], None)
        .await
        .expect("create v3 vault");

    // 3a: key_kind persistence + widened public_blob (<= 8192 bytes).
    let (mut priv_key_sec, priv_ver_id) =
        shared::make_secret_header(&ctx, None, VaultSecretKind::Key, "keys/priv-pgp", None);
    priv_key_sec.row_version = 1;
    let priv_key_id = priv_key_sec.id;
    let priv_key_payload = Payload::Key(vaelguard_core::KeyBody {
        key_usage: vaelguard_core::KeyUsage::Pgp,
        visibility: vaelguard_core::KeyVisibility::Private,
        algorithm: "rsa-4096".to_owned(),
        format: vaelguard_core::KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"pgp-priv")),
    });
    let priv_key_ver = VaultSecretVersion {
        id: priv_ver_id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        secret_id: priv_key_id,
        secret_kind: VaultSecretKind::Key,
        version_num: 1,
        dek_id: ctx.dek_id,
        dek_epoch: ctx.dek_epoch,
        outer_dek_id: None,
        outer_dek_epoch: None,
        ciphertext: shared::seal_secret_payload(
            &ctx,
            VaultSecretKind::Key,
            priv_key_id,
            priv_ver_id,
            1,
            &priv_key_payload,
            CipherId::XChaCha20Poly1305,
        ),
        field_manifest: None,
        created_by_kind: ActorKind::User,
        created_by_id: Some(tid),
        created_at: ctx.now,
    };
    store
        .create_secret(CreateSecretRequest {
            secret: priv_key_sec,
            version: priv_key_ver,
            key_meta: Some(vaelguard_core::VaultKeyMeta {
                secret_id: priv_key_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                key_usage: vaelguard_core::KeyUsage::Pgp,
                key_kind: Some(vaelguard_core::KeyKind::Rsa4096),
                visibility: vaelguard_core::KeyVisibility::Private,
                algorithm: "rsa-4096".to_owned(),
                fingerprint: "b".repeat(64),
                public_blob: Some(vec![0x55u8; 5000]), // > 4096, <= 8192!
                comment: Some("pgp-5k-pub".to_owned()),
                revoked_at: None,
                updated_at: ctx.now,
                row_version: 1,
            }),
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create key with key_kind + 5000B public_blob");

    let read_km = store
        .read_key_meta(ctx.tenant_id, ctx.vault_id, priv_key_id)
        .await
        .expect("read key meta");
    assert_eq!(read_km.key_kind, Some(vaelguard_core::KeyKind::Rsa4096));
    assert_eq!(read_km.public_blob.as_ref().map(Vec::len), Some(5000));
    let key_metas = store
        .list_secret_key_meta(ctx.tenant_id, ctx.vault_id)
        .await
        .expect("list_secret_key_meta");
    assert_eq!(
        key_metas,
        vec![(
            priv_key_id,
            vaelguard_core::KeyUsage::Pgp,
            Some(vaelguard_core::KeyKind::Rsa4096)
        )]
    );

    // 3b: Public-only key + Passphrase secrets + Login + Passkey for link constraint tests.
    let (pub_key_sec, pub_ver_id) =
        shared::make_secret_header(&ctx, None, VaultSecretKind::Key, "keys/pub-only", None);
    let pub_key_id = pub_key_sec.id;
    store
        .create_secret(CreateSecretRequest {
            secret: pub_key_sec,
            version: VaultSecretVersion {
                id: pub_ver_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: pub_key_id,
                secret_kind: VaultSecretKind::Key,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: dummy_cipher.clone(),
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(tid),
                created_at: ctx.now,
            },
            key_meta: Some(vaelguard_core::VaultKeyMeta {
                secret_id: pub_key_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                key_usage: vaelguard_core::KeyUsage::Ssh,
                key_kind: Some(vaelguard_core::KeyKind::Ed25519),
                visibility: vaelguard_core::KeyVisibility::Public,
                algorithm: "ed25519".to_owned(),
                fingerprint: "c".repeat(64),
                public_blob: Some(vec![0x22u8; 32]),
                comment: None,
                revoked_at: None,
                updated_at: ctx.now,
                row_version: 1,
            }),
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create public-only key");

    let (pp1_sec, pp1_ver) =
        shared::make_secret_header(&ctx, None, VaultSecretKind::Secret, "secrets/pp1", None);
    let pp1_id = pp1_sec.id;
    store
        .create_secret(CreateSecretRequest {
            secret: pp1_sec,
            version: VaultSecretVersion {
                id: pp1_ver,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: pp1_id,
                secret_kind: VaultSecretKind::Secret,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: dummy_cipher.clone(),
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(tid),
                created_at: ctx.now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create pp1");

    let (pp2_sec, pp2_ver) =
        shared::make_secret_header(&ctx, None, VaultSecretKind::Secret, "secrets/pp2", None);
    let pp2_id = pp2_sec.id;
    store
        .create_secret(CreateSecretRequest {
            secret: pp2_sec,
            version: VaultSecretVersion {
                id: pp2_ver,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: pp2_id,
                secret_kind: VaultSecretKind::Secret,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: dummy_cipher.clone(),
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(tid),
                created_at: ctx.now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create pp2");

    // Reject public-only key for Passphrase link!
    let pub_pp_err = store
        .create_secret_link(
            &vaelguard_core::VaultSecretLink {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                link_kind: vaelguard_core::SecretLinkKind::Passphrase,
                source_id: pub_key_id,
                source_kind: VaultSecretKind::Key,
                target_id: pp1_id,
                target_kind: VaultSecretKind::Secret,
                created_at: ctx.now,
            },
            None,
        )
        .await
        .expect_err("public-only key must be refused for Passphrase link");
    assert_eq!(pub_pp_err, StoreError::Refused);

    // Private key -> pp1 succeeds; second Passphrase link from same key to pp2 fails with Conflict!
    store
        .create_secret_link(
            &vaelguard_core::VaultSecretLink {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                link_kind: vaelguard_core::SecretLinkKind::Passphrase,
                source_id: priv_key_id,
                source_kind: VaultSecretKind::Key,
                target_id: pp1_id,
                target_kind: VaultSecretKind::Secret,
                created_at: ctx.now,
            },
            None,
        )
        .await
        .expect("private key -> pp1 link");
    let dup_pp_err = store
        .create_secret_link(
            &vaelguard_core::VaultSecretLink {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                link_kind: vaelguard_core::SecretLinkKind::Passphrase,
                source_id: priv_key_id,
                source_kind: VaultSecretKind::Key,
                target_id: pp2_id,
                target_kind: VaultSecretKind::Secret,
                created_at: ctx.now,
            },
            None,
        )
        .await
        .expect_err("second Passphrase link on same source must fail unique index");
    assert_eq!(dup_pp_err, StoreError::Conflict);

    // LoginPasskey link constraints: Login -> Passkey OK, Login -> Secret rejected.
    let (login_sec, login_ver) =
        shared::make_secret_header(&ctx, None, VaultSecretKind::Login, "logins/github", None);
    let login_id = login_sec.id;
    store
        .create_secret(CreateSecretRequest {
            secret: login_sec,
            version: VaultSecretVersion {
                id: login_ver,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: login_id,
                secret_kind: VaultSecretKind::Login,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: dummy_cipher.clone(),
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(tid),
                created_at: ctx.now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create login");
    let (pk_sec, pk_ver) = shared::make_secret_header(
        &ctx,
        None,
        VaultSecretKind::Passkey,
        "passkeys/github",
        None,
    );
    let pk_id = pk_sec.id;
    store
        .create_secret(CreateSecretRequest {
            secret: pk_sec,
            version: VaultSecretVersion {
                id: pk_ver,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: pk_id,
                secret_kind: VaultSecretKind::Passkey,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: dummy_cipher.clone(),
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(tid),
                created_at: ctx.now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create passkey");

    let bad_lp_err = store
        .create_secret_link(
            &vaelguard_core::VaultSecretLink {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                link_kind: vaelguard_core::SecretLinkKind::LoginPasskey,
                source_id: login_id,
                source_kind: VaultSecretKind::Login,
                target_id: pp1_id,
                target_kind: VaultSecretKind::Secret,
                created_at: ctx.now,
            },
            None,
        )
        .await
        .expect_err("LoginPasskey target must be Passkey");
    assert_eq!(bad_lp_err, StoreError::Invalid);

    store
        .create_secret_link(
            &vaelguard_core::VaultSecretLink {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                link_kind: vaelguard_core::SecretLinkKind::LoginPasskey,
                source_id: login_id,
                source_kind: VaultSecretKind::Login,
                target_id: pk_id,
                target_kind: VaultSecretKind::Passkey,
                created_at: ctx.now,
            },
            None,
        )
        .await
        .expect("LoginPasskey link");

    // 3c: update_secret_metadata (no version bump) & update_folder_and_cascade_paths (depth 8 OK, depth 9 rejected).
    let mut chain_ids = Vec::new();
    let mut parent = None;
    for _i in 0..8 {
        let chain_folder_id = Id::now_v7();
        let f = VaultFolder {
            id: chain_folder_id,
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            parent_id: parent,
            icon_id: None,
            label_cipher: dummy_cipher.clone(),
            dek_epoch: ctx.dek_epoch,
            outer_dek_epoch: None,
            created_at: ctx.now,
            updated_at: ctx.now,
            deleted_at: None,
            row_version: 1,
        };
        store.create_folder(&f, None).await.expect("chain folder");
        chain_ids.push(chain_folder_id);
        parent = Some(chain_folder_id);
    }
    let leaf_folder_id = Id::now_v7();
    store
        .create_folder(
            &VaultFolder {
                id: leaf_folder_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                parent_id: None,
                icon_id: None,
                label_cipher: dummy_cipher.clone(),
                dek_epoch: ctx.dek_epoch,
                outer_dek_epoch: None,
                created_at: ctx.now,
                updated_at: ctx.now,
                deleted_at: None,
                row_version: 1,
            },
            None,
        )
        .await
        .expect("create leaf folder");

    // Put a secret in leaf_folder_id, move via update_secret_metadata -> zero new versions!
    store
        .update_secret_metadata(vaelguard_core::UpdateSecretMetadataRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            secret_id: pp2_id,
            new_folder_id: Some(leaf_folder_id),
            new_path: VaultPath::parse("leaf/pp2").expect("path"),
            new_title: None,
            new_metadata_cipher: dummy_cipher.clone(),
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(tid),
            expected_row_version: 1,
            now: ctx.now,
            audit: None,
        })
        .await
        .expect("update_secret_metadata");
    assert_eq!(
        store
            .list_secret_versions(ctx.tenant_id, ctx.vault_id, pp2_id)
            .await
            .expect("versions")
            .len(),
        1,
        "update_secret_metadata must NOT create a new version row"
    );

    // Moving leaf_folder_id under chain_ids[7] (depth 8) would make depth 9 -> Conflict!
    let depth9_err = store
        .update_folder_and_cascade_paths(vaelguard_core::UpdateFolderCascadeRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            folder_id: leaf_folder_id,
            new_parent_id: Some(chain_ids[7]),
            new_icon_id: None,
            new_label_cipher: dummy_cipher.clone(),
            expected_folder_row_version: 1,
            descendant_items: vec![vaelguard_core::CascadeItemPathUpdate {
                secret_id: pp2_id,
                new_path: VaultPath::parse("d9/pp2").expect("path"),
                new_metadata_cipher: dummy_cipher.clone(),
                expected_row_version: 2,
            }],
            now: ctx.now,
            audit: None,
        })
        .await
        .expect_err("depth 9 cascade must fail");
    assert_eq!(depth9_err, StoreError::Conflict);

    // Moving leaf_folder_id under chain_ids[6] (depth 7) -> depth 8 OK!
    store
        .update_folder_and_cascade_paths(vaelguard_core::UpdateFolderCascadeRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            folder_id: leaf_folder_id,
            new_parent_id: Some(chain_ids[6]),
            new_icon_id: Some("folder".to_owned()),
            new_label_cipher: dummy_cipher.clone(),
            expected_folder_row_version: 1,
            descendant_items: vec![vaelguard_core::CascadeItemPathUpdate {
                secret_id: pp2_id,
                new_path: VaultPath::parse("d8/pp2").expect("path"),
                new_metadata_cipher: dummy_cipher.clone(),
                expected_row_version: 2,
            }],
            now: ctx.now,
            audit: None,
        })
        .await
        .expect("depth 8 cascade succeeds");
    let moved_pp2 = store
        .get_secret(ctx.tenant_id, ctx.vault_id, pp2_id)
        .await
        .expect("get cascaded item");
    assert_eq!(moved_pp2.path.as_str(), "d8/pp2");
    assert_eq!(moved_pp2.row_version, 3);
    assert_eq!(moved_pp2.current_version_num, 1);

    // 3d: commit_import_bundle atomic rollback when key creation fails (e.g. path conflict with existing key).
    let (orphan_sec, orphan_ver) = shared::make_secret_header(
        &ctx,
        None,
        VaultSecretKind::Secret,
        "secrets/should-rollback",
        None,
    );
    let orphan_id = orphan_sec.id;
    let (dup_key_sec, dup_key_ver) = shared::make_secret_header(
        &ctx,
        None,
        VaultSecretKind::Key,
        "keys/priv-pgp", // collides with existing live key!
        None,
    );
    let dup_key_id = dup_key_sec.id;
    let bundle_err = store
        .commit_import_bundle(vaelguard_core::ImportBundleRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            passphrase_action: Some(vaelguard_core::ImportBundlePassphraseAction::CreateSecret(
                CreateSecretRequest {
                    secret: orphan_sec,
                    version: VaultSecretVersion {
                        id: orphan_ver,
                        tenant_id: ctx.tenant_id,
                        vault_id: ctx.vault_id,
                        secret_id: orphan_id,
                        secret_kind: VaultSecretKind::Secret,
                        version_num: 1,
                        dek_id: ctx.dek_id,
                        dek_epoch: ctx.dek_epoch,
                        outer_dek_id: None,
                        outer_dek_epoch: None,
                        ciphertext: dummy_cipher.clone(),
                        field_manifest: None,
                        created_by_kind: ActorKind::User,
                        created_by_id: Some(tid),
                        created_at: ctx.now,
                    },
                    key_meta: None,
                    cert_meta: None,
                    login_index: vec![],
                    audit: None,
                },
            )),
            key: Some(CreateSecretRequest {
                secret: dup_key_sec,
                version: VaultSecretVersion {
                    id: dup_key_ver,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    secret_id: dup_key_id,
                    secret_kind: VaultSecretKind::Key,
                    version_num: 1,
                    dek_id: ctx.dek_id,
                    dek_epoch: ctx.dek_epoch,
                    outer_dek_id: None,
                    outer_dek_epoch: None,
                    ciphertext: dummy_cipher,
                    field_manifest: None,
                    created_by_kind: ActorKind::User,
                    created_by_id: Some(tid),
                    created_at: ctx.now,
                },
                key_meta: Some(vaelguard_core::VaultKeyMeta {
                    secret_id: dup_key_id,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    key_usage: vaelguard_core::KeyUsage::Tls,
                    key_kind: Some(vaelguard_core::KeyKind::EcP256),
                    visibility: vaelguard_core::KeyVisibility::Private,
                    algorithm: "ec-p256".to_owned(),
                    fingerprint: "d".repeat(64),
                    public_blob: Some(vec![0x33u8; 32]),
                    comment: None,
                    revoked_at: None,
                    updated_at: ctx.now,
                    row_version: 1,
                }),
                cert_meta: None,
                login_index: vec![],
                audit: None,
            }),
            certificate: None,
            links: vec![],
            audit: None,
        })
        .await
        .expect_err("bundle with conflicting key path must roll back");
    assert_eq!(bundle_err, StoreError::Conflict);
    assert_eq!(
        store
            .get_secret(ctx.tenant_id, ctx.vault_id, orphan_id)
            .await,
        Err(StoreError::NotFound),
        "rolled-back bundle must leave zero orphan passphrase secret"
    );

    // LOW-05: Downgrading a linked key's visibility or changing SSH usage while active links exist
    // must be rejected by upsert_key_meta_tx with StoreError::Conflict.
    let (ssh_key_sec, ssh_ver_id) =
        shared::make_secret_header(&ctx, None, VaultSecretKind::Key, "keys/linked-ssh", None);
    let ssh_key_id = ssh_key_sec.id;
    let ssh_payload = Payload::Key(vaelguard_core::KeyBody {
        key_usage: vaelguard_core::KeyUsage::Tls,
        visibility: vaelguard_core::KeyVisibility::Private,
        algorithm: "ec-p256".to_owned(),
        format: vaelguard_core::KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"ssh-priv")),
    });
    let ssh_cipher = shared::seal_secret_payload(
        &ctx,
        VaultSecretKind::Key,
        ssh_key_id,
        ssh_ver_id,
        1,
        &ssh_payload,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_secret(CreateSecretRequest {
            secret: ssh_key_sec,
            version: VaultSecretVersion {
                id: ssh_ver_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: ssh_key_id,
                secret_kind: VaultSecretKind::Key,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: ssh_cipher.clone(),
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(tid),
                created_at: ctx.now,
            },
            key_meta: Some(vaelguard_core::VaultKeyMeta {
                secret_id: ssh_key_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                key_usage: vaelguard_core::KeyUsage::Ssh,
                key_kind: Some(vaelguard_core::KeyKind::EcP256),
                visibility: vaelguard_core::KeyVisibility::Private,
                algorithm: "ec-p256".to_owned(),
                fingerprint: "e".repeat(64),
                public_blob: Some(vec![0x11u8; 32]),
                comment: None,
                revoked_at: None,
                updated_at: ctx.now,
                row_version: 1,
            }),
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create ssh key");
    let (login_sec, login_ver_id) = shared::make_secret_header(
        &ctx,
        None,
        VaultSecretKind::Login,
        "logins/uses-ssh-key",
        None,
    );
    let login_id = login_sec.id;
    let login_cipher = shared::seal_secret_payload(
        &ctx,
        VaultSecretKind::Login,
        login_id,
        login_ver_id,
        1,
        &Payload::Login(vaelguard_core::LoginBody {
            username: SecretBytes::from_slice(b"ssh-user"),
            password: SecretBytes::from_slice(b"pw"),
            totp: None,
            urls: vec![],
            recovery_codes: vec![],
            custom_fields: vec![],
            notes: SecretBytes::from_slice(b""),
        }),
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_secret(CreateSecretRequest {
            secret: login_sec,
            version: VaultSecretVersion {
                id: login_ver_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: login_id,
                secret_kind: VaultSecretKind::Login,
                version_num: 1,
                dek_id: ctx.dek_id,
                dek_epoch: ctx.dek_epoch,
                outer_dek_id: None,
                outer_dek_epoch: None,
                ciphertext: login_cipher,
                field_manifest: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(tid),
                created_at: ctx.now,
            },
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create login");
    store
        .create_secret_link(
            &vaelguard_core::VaultSecretLink {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                link_kind: vaelguard_core::SecretLinkKind::LoginSshKey,
                source_id: login_id,
                source_kind: VaultSecretKind::Login,
                target_id: ssh_key_id,
                target_kind: VaultSecretKind::Key,
                created_at: ctx.now,
            },
            None,
        )
        .await
        .expect("link login -> ssh key");

    let ssh_header = store
        .get_secret(ctx.tenant_id, ctx.vault_id, ssh_key_id)
        .await
        .expect("ssh header");
    let v2_id = Id::now_v7();
    // Downgrade Private -> Public while linked: Conflict.
    assert_eq!(
        store
            .put_secret_version(vaelguard_core::PutSecretVersionRequest {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: ssh_key_id,
                new_version: VaultSecretVersion {
                    id: v2_id,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    secret_id: ssh_key_id,
                    secret_kind: VaultSecretKind::Key,
                    version_num: 2,
                    dek_id: ctx.dek_id,
                    dek_epoch: ctx.dek_epoch,
                    outer_dek_id: None,
                    outer_dek_epoch: None,
                    ciphertext: ssh_cipher.clone(),
                    field_manifest: None,
                    created_by_kind: ActorKind::User,
                    created_by_id: Some(tid),
                    created_at: ctx.now,
                },
                new_folder_id: None,
                new_path: ssh_header.path.clone(),
                new_title: None,
                new_metadata_cipher: ssh_header.metadata_cipher.clone(),
                key_meta: Some(vaelguard_core::VaultKeyMeta {
                    secret_id: ssh_key_id,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    key_usage: vaelguard_core::KeyUsage::Ssh,
                    key_kind: Some(vaelguard_core::KeyKind::EcP256),
                    visibility: vaelguard_core::KeyVisibility::Public,
                    algorithm: "ec-p256".to_owned(),
                    fingerprint: "e".repeat(64),
                    public_blob: Some(vec![0x11u8; 32]),
                    comment: None,
                    revoked_at: None,
                    updated_at: ctx.now,
                    row_version: 2,
                }),
                cert_meta: None,
                login_index: vec![],
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(tid),
                expected_row_version: ssh_header.row_version,
                now: ctx.now,
                audit: None,
            })
            .await
            .unwrap_err(),
        StoreError::Conflict
    );
    // Change usage Ssh -> Tls while login_ssh_key link exists: Conflict.
    assert_eq!(
        store
            .put_secret_version(vaelguard_core::PutSecretVersionRequest {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: ssh_key_id,
                new_version: VaultSecretVersion {
                    id: Id::now_v7(),
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    secret_id: ssh_key_id,
                    secret_kind: VaultSecretKind::Key,
                    version_num: 2,
                    dek_id: ctx.dek_id,
                    dek_epoch: ctx.dek_epoch,
                    outer_dek_id: None,
                    outer_dek_epoch: None,
                    ciphertext: ssh_cipher,
                    field_manifest: None,
                    created_by_kind: ActorKind::User,
                    created_by_id: Some(tid),
                    created_at: ctx.now,
                },
                new_folder_id: None,
                new_path: ssh_header.path.clone(),
                new_title: None,
                new_metadata_cipher: ssh_header.metadata_cipher.clone(),
                key_meta: Some(vaelguard_core::VaultKeyMeta {
                    secret_id: ssh_key_id,
                    tenant_id: ctx.tenant_id,
                    vault_id: ctx.vault_id,
                    key_usage: vaelguard_core::KeyUsage::Tls,
                    key_kind: Some(vaelguard_core::KeyKind::EcP256),
                    visibility: vaelguard_core::KeyVisibility::Private,
                    algorithm: "ec-p256".to_owned(),
                    fingerprint: "e".repeat(64),
                    public_blob: Some(vec![0x11u8; 32]),
                    comment: None,
                    revoked_at: None,
                    updated_at: ctx.now,
                    row_version: 2,
                }),
                cert_meta: None,
                login_index: vec![],
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(tid),
                expected_row_version: ssh_header.row_version,
                now: ctx.now,
                audit: None,
            })
            .await
            .unwrap_err(),
        StoreError::Conflict
    );
}
