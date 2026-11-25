//! Integration and conformance suite for `vaelsguard-store-sqlite`.
#![cfg(feature = "sqlx-compat")]

#[path = "../../conformance.rs"]
mod shared;

use std::path::Path;

use neotales_dbapi_sqlite::{SqliteConfig, SqliteDurability, SqlitePoolProvider};
use neotales_x_auth_core::{AuthStore, User};
use neotales_x_auth_store_sqlite::{
    SqliteStore as AuthSqliteStore, migrate_with_pool as migrate_auth,
};
use sqlx::{Connection, Row};
use time::Duration;
use vaelsguard_core::{
    ActorKind, AuditOutcome, CreateItemRequest, EncryptionMode, EvalGrantRequest, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, Id, KeyBytes, KeyStatus, LocalFactorKind, Payload,
    PayloadCodec, PrincipalKind, PutItemVersionRequest, SecretBody, SecretBytes, SlotLayer,
    StoreError, StoreKind, VaultAuditInput, VaultCapability, VaultGrant, VaultItemKind,
    VaultItemVersion, VaultLocalUnlockSlot, VaultStore, VaultSyncRemote, WrappedDekBody,
};
use vaelsguard_seal::{
    CipherId, ContextAad, HeaderExt, KeyKind, KeyMaterial, LocalFactorInput, LocalPasswordParams,
    OpenLimits, SealConfig, VgEnvelope, combine_factors_and_seal_local_mk, unlock_local_mk,
};
use vaelsguard_store_sqlite::{
    OpenError, OpenOptions, SqliteVaultStore, open, open_with_options, open_with_pool,
};

fn bytes_contain_slice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn separate_db_conformance_and_double_layer_envelope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_db = dir.path().join("vaelsguard-vault.sqlite");
    let store = open(&vault_db).await.expect("open separate vault db");
    assert_eq!(store.store_kind(), StoreKind::Server);

    let tenant_id = Id::now_v7();
    let owner_id = Id::now_v7();
    shared::run_vault_store_conformance(&store, tenant_id, owner_id).await;
    verify_double_layer_e2ee_roundtrip(&store, tenant_id, owner_id).await;
}

async fn seed_double_layer_item(
    store: &SqliteVaultStore,
    ctx: &shared::TestCtx,
    outer_dek_id: Id,
    outer_dek: &KeyBytes,
) -> (Id, ContextAad, VaultItemVersion) {
    let (mut item, vid) =
        shared::make_item_header(ctx, None, VaultItemKind::Secret, "double/master-api", None);
    item.outer_dek_epoch = Some(1);
    let inner = shared::seal_item_payload(
        ctx,
        VaultItemKind::Secret,
        item.id,
        vid,
        1,
        &Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
            b"double-layer-plaintext-fixture",
        ))),
        CipherId::XChaCha20Poly1305,
    );
    let outer_aad = ContextAad::outer_item_version(
        ctx.tenant_id,
        ctx.vault_id,
        VaultItemKind::Secret,
        item.id,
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

    let ver = VaultItemVersion {
        id: vid,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        item_id: item.id,
        item_kind: VaultItemKind::Secret,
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
    let item_id = item.id;
    store
        .create_item(CreateItemRequest {
            item,
            version: ver.clone(),
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create e2ee double item");
    (item_id, outer_aad, ver)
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

    let (item_id, outer_aad, mut ver) =
        seed_double_layer_item(store, &ctx, outer_dek_id, &outer_dek).await;

    let stored = store
        .get_item_version(ctx.tenant_id, ctx.vault_id, item_id, None)
        .await
        .expect("fetch double item version");
    let (_outer_hdr, inner_bytes) = VgEnvelope::open(
        KeyMaterial::Symmetric(&outer_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::default(),
        &outer_aad,
        &stored.ciphertext,
    )
    .expect("unwrap outer server layer");
    ver.ciphertext = inner_bytes.expose().to_vec();
    match shared::open_item_payload(&ctx, &ver) {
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
    now: vaelsguard_core::Timestamp,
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
    now: vaelsguard_core::Timestamp,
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
    let (p_item, p_vid) =
        shared::make_item_header(&ctx_personal, None, VaultItemKind::Note, "journal", None);
    let p_item_id = p_item.id;
    let p_ver = shared::make_item_version(
        &ctx_personal,
        &p_item,
        p_vid,
        1,
        &Payload::Note(vaelsguard_core::NoteBody {
            body: SecretBytes::from_slice(b"personal-secret-note"),
            tags: vec![],
            custom_fields: vec![],
        }),
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_item(CreateItemRequest {
            item: p_item,
            version: p_ver,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create personal item");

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
    (ctx_personal, p_item_id)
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
        &dir.path().join("backup/vaelsguard-local-backup.sqlite"),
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
    now: vaelsguard_core::Timestamp,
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

    let backup_path = base_dir.join("backup/vaelsguard-local-backup.sqlite");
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

    let fetched_item = restored
        .get_item_version(tenant_id, ctx_personal.vault_id, p_item_id, None)
        .await
        .expect("fetch backed up item");
    assert!(matches!(
        shared::open_item_payload(ctx_personal, &fetched_item),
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

    let (item, vid1) = shared::make_item_header(
        &ctx,
        None,
        VaultItemKind::Secret,
        "ephemeral/scrub-target",
        Some("Scrub Target"),
    );
    let item_id = item.id;
    let ver1 = shared::make_item_version(
        &ctx,
        &item,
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
        .create_item(CreateItemRequest {
            item: item.clone(),
            version: ver1,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create item v1");

    let vid2 = Id::now_v7();
    let ver2 = shared::make_item_version(
        &ctx,
        &item,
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
        .put_item_version(PutItemVersionRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            item_id,
            new_version: ver2,
            new_folder_id: None,
            new_path: item.path.clone(),
            new_title: Some("Scrub Target v2".to_owned()),
            new_metadata_cipher: item.metadata_cipher.clone(),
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
        .expect("put item v2");

    // Before purge: ciphertext bytes exist in DB or WAL.
    store
        .checkpoint_truncate()
        .await
        .expect("checkpoint before purge");
    let pre_db = std::fs::read(&db_path).expect("read pre-purge db");
    assert!(bytes_contain_slice(&pre_db, &needle_v1));
    assert!(bytes_contain_slice(&pre_db, &needle_v2));

    // Hard purge must delete ciphertext rows, scrub DB + WAL, and leave tombstone in vault_change_log.
    assert_purge_and_scan_db(&store, &db_path, &ctx, item_id, &needle_v1, &needle_v2).await;
}

async fn assert_purge_and_scan_db(
    store: &SqliteVaultStore,
    db_path: &Path,
    ctx: &shared::TestCtx,
    item_id: Id,
    needle_v1: &[u8],
    needle_v2: &[u8],
) {
    store
        .purge_item(
            ctx.tenant_id,
            ctx.vault_id,
            item_id,
            2,
            ctx.now + Duration::seconds(10),
            None,
        )
        .await
        .expect("hard purge item");

    assert_eq!(
        store
            .get_item(ctx.tenant_id, ctx.vault_id, item_id)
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
            .any(|c| c.entity_id == item_id && c.op == vaelsguard_core::ChangeOp::Delete)
    );

    let mut conn = sqlx::SqliteConnection::connect(db_path.to_str().expect("utf8 path"))
        .await
        .expect("sqlx connect");
    let cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM vault_secret_versions WHERE item_id = ?")
            .bind(item_id.as_bytes().as_slice())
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
                item_id: None,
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
            item_id: None,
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
    let db_path = sub.join("vaelsguard-vault.sqlite");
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
