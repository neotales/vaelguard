//! Integration and conformance suite for `vaelguard-store` with SQLite (Mark 2).

#[path = "../../conformance.rs"]
mod shared;

use std::path::Path;
use std::sync::Arc;

use neotales_dbapi::{Dialect, Pool as _, QueryOptions, Value};
use neotales_dbapi_sqlite::{SqliteConfig, SqliteDurability, SqlitePoolProvider};
use rusqlite::Connection as RusqliteConn;
use vaelguard_core::{
    EncryptionMode, Id, InstanceFlavor, PrincipalKind, StoreError, StoreFormat, VaultStore,
};
use vaelguard_store::sqlite::{
    LocalSqliteBootstrap, OpenError, OpenOptions, SqliteVaultStore, bootstrap_local_singleton,
    open, open_with_options, open_with_pool,
};

#[async_trait::async_trait]
impl<P: neotales_dbapi::SqlitePool + 'static> shared::ResealKekStore for SqliteVaultStore<P> {
    async fn reseal_batch(
        &self,
        scope_id: Id,
        vault_id: Id,
        old_key_id: Id,
        replacements: &[vaelguard_store::DekEpochReseal],
        now: vaelguard_core::Timestamp,
        audit: Option<vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.apply_dek_epoch_reseal_batch(scope_id, vault_id, old_key_id, replacements, now, audit)
            .await
    }

    async fn kek_rewrap_all(
        &self,
        scope_id: Id,
        kek_id: &str,
        plan: &vaelguard_store::ext::kek::KekRewrap,
        wrapped: &[vaelguard_store::ext::kek::WrappedResponseRewrap],
        now: vaelguard_core::Timestamp,
        audit: vaelguard_core::VaultAuditInput,
    ) -> Result<u64, vaelguard_store::ext::kek::KekRewrapError> {
        self.rewrap_all_server_kek_with_wrapped(scope_id, kek_id, plan, wrapped, now, audit)
            .await
    }

    async fn kek_barrier(&self) -> Result<(), StoreError> {
        self.kek_recovery_barrier().await
    }
}
use vaelx_auth_core::{AuthStore, User};
use vaelx_auth_store_sqlite::{SqliteStore as AuthSqliteStore, migrate_with_pool as migrate_auth};

#[tokio::test]
async fn durable_open_both_formats_on_real_files() {
    for format in [StoreFormat::LocalSqlite, StoreFormat::RemoteServer] {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.sqlite");
        let store = open_with_options(
            &path,
            OpenOptions {
                store_format: format,
                ..OpenOptions::default()
            },
        )
        .await
        .expect("durable open on real file");
        assert_eq!(store.store_format(), format);
        // Durable invariants stay in force on the opened pool.
        let mut session = store
            .provider()
            .acquire_async()
            .await
            .expect("acquire session");
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new())
                .await
                .expect("fk pragma"),
            Value::I64(1)
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA journal_mode", QueryOptions::new())
                .await
                .expect("journal pragma"),
            Value::Text("wal".to_owned())
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA synchronous", QueryOptions::new())
                .await
                .expect("synchronous pragma"),
            Value::I64(2),
            "FULL synchronous must report 2"
        );
        drop(session);
        drop(store);
        // Reopen is idempotent, and the opposite format is refused.
        let reopened = open_with_options(
            &path,
            OpenOptions {
                store_format: format,
                ..OpenOptions::default()
            },
        )
        .await
        .expect("durable reopen");
        assert_eq!(reopened.store_format(), format);
        let other = match format {
            StoreFormat::LocalSqlite => StoreFormat::RemoteServer,
            StoreFormat::RemoteServer => StoreFormat::LocalSqlite,
        };
        let err = open_with_options(
            &path,
            OpenOptions {
                store_format: other,
                ..OpenOptions::default()
            },
        )
        .await
        .expect_err("cross-format open must fail");
        assert!(
            matches!(err, OpenError::StoreModeMismatch),
            "expected StoreModeMismatch, got {err:?}"
        );
    }
}

#[tokio::test]
async fn pre_mark2_family_marker_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy.sqlite");
    // Craft a pre-Mark-2 database header (`vaelguard-vault/v1` family), as an
    // old binary would have left it (no Mark 2 CHECK constraint present).
    let conn = RusqliteConn::open(&path).expect("rusqlite open");
    conn.execute_batch(
        "CREATE TABLE vault_meta (\
           singleton INTEGER PRIMARY KEY, \
           schema_family TEXT NOT NULL, \
           schema_version INTEGER NOT NULL, \
           min_reader_version INTEGER NOT NULL, \
           store_format TEXT NOT NULL);\
         INSERT INTO vault_meta VALUES (1, 'vaelguard-vault/v1', 8, 8, 'remote_server');",
    )
    .expect("craft legacy header");
    drop(conn);
    let err = open_with_options(
        &path,
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
    )
    .await
    .expect_err("pre-mark2 family must fail closed");
    assert!(
        matches!(err, OpenError::CorruptSchema),
        "expected CorruptSchema, got {err:?}"
    );
}

#[tokio::test]
async fn pre_mark2_store_kind_schema_fails_corrupt_schema() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy-store-kind.sqlite");
    // A real pre-Mark-2 `vault_meta` carries `store_kind` instead of the
    // Mark 2 `schema_family`/`store_format` columns.
    let conn = RusqliteConn::open(&path).expect("rusqlite open");
    conn.execute_batch(
        "CREATE TABLE vault_meta (\
           singleton INTEGER PRIMARY KEY, \
           schema_version INTEGER NOT NULL, \
           min_reader_version INTEGER NOT NULL, \
           store_kind TEXT NOT NULL, \
           created_at INTEGER NOT NULL, \
           updated_at INTEGER NOT NULL);\
         INSERT INTO vault_meta VALUES (1, 8, 8, 'vaelguard-vault/v1', 0, 0);",
    )
    .expect("craft pre-mark2 store_kind header");
    drop(conn);
    let err = open_with_options(
        &path,
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
    )
    .await
    .expect_err("pre-mark2 store_kind schema must fail closed");
    assert!(
        matches!(err, OpenError::CorruptSchema),
        "expected CorruptSchema, got {err:?}"
    );
}

#[tokio::test]
async fn local_singleton_bootstrap_and_restrictions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("local.sqlite");
    let store = open(&path).await.expect("open local file");
    assert_eq!(store.store_format(), StoreFormat::LocalSqlite);
    let ctx = shared::TestCtx::new(1_780_100_000);
    let bootstrap = LocalSqliteBootstrap {
        scope: shared::make_scope(&ctx, InstanceFlavor::User),
        vault: shared::make_vault(&ctx, "local-vault", EncryptionMode::ServerSealed),
        epochs: vec![shared::make_epoch(&ctx, 1)],
        slots: vec![shared::make_slot(
            &ctx,
            Id::now_v7(),
            PrincipalKind::LocalMk,
            ctx.owner_id,
        )],
    };
    bootstrap_local_singleton(store.provider(), true, false, &bootstrap)
        .await
        .expect("bootstrap local singleton");
    // A second bootstrap hits the schema singleton constraint.
    let again = bootstrap_local_singleton(store.provider(), true, false, &bootstrap).await;
    assert!(
        again.is_err(),
        "second singleton bootstrap must fail: {again:?}"
    );
    // The scope facade agrees: create_scope also conflicts.
    assert_eq!(
        store
            .create_scope(
                &vaelguard_core::VaultScope {
                    id: Id::now_v7(),
                    ..shared::make_scope(&ctx, InstanceFlavor::User)
                },
                None
            )
            .await,
        Err(StoreError::Conflict)
    );
    shared::run_local_restrictions(&store, &ctx).await;
}

#[tokio::test]
async fn remote_file_runs_full_conformance() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("remote.sqlite");
    let store = open_with_options(
        &path,
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open remote file");
    let pool: Arc<dyn neotales_dbapi::Pool> = Arc::new(store.provider().clone());
    shared::run_remote_conformance(Arc::new(store), pool, Dialect::Sqlite).await;
}

#[tokio::test]
async fn single_db_coexists_with_auth_and_has_no_auth_foreign_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("single-db.sqlite");
    let cfg = SqliteConfig::new(&db_path)
        .max_connections(4)
        .durability(SqliteDurability::Durable);
    let provider = SqlitePoolProvider::connect(cfg)
        .await
        .expect("connect pool");
    migrate_auth(&provider).await.expect("migrate auth schema");
    let vault_store = open_with_pool(
        provider.clone(),
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
        true,
    )
    .await
    .expect("open vault schema on shared durable pool");

    // Zero hard FKs from vault_* into auth_*: inspect every vault table.
    let conn = RusqliteConn::open(&db_path).expect("rusqlite open");
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'vault\\_%' ESCAPE '\\'",
        )
        .expect("list vault tables");
    let tables: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .expect("query vault tables")
        .collect::<Result<_, _>>()
        .expect("collect vault tables");
    assert_ne!(tables.len(), 0);
    for table in &tables {
        let mut fk_stmt = conn
            .prepare(&format!(
                "SELECT \"table\" FROM pragma_foreign_key_list('{table}')"
            ))
            .expect("fk list");
        let targets: Vec<String> = fk_stmt
            .query_map([], |row| row.get(0))
            .expect("query fk list")
            .collect::<Result<_, _>>()
            .expect("collect fk targets");
        for target in &targets {
            assert!(
                !target.starts_with("auth_"),
                "{table} must not FK into {target} (zero-FK coexistence)"
            );
        }
    }
    drop(stmt);
    drop(conn);

    // Auth and vault both operate in the same SQLite database.
    let auth_store = AuthSqliteStore::new(provider);
    let t_id = Id::now_v7();
    let u_id = Id::now_v7();
    let now = vaelx_auth_core::Timestamp::now_utc();
    auth_store
        .create_tenant(t_id, "single-db", now)
        .await
        .expect("create auth tenant");
    auth_store
        .create_user(
            &User {
                id: u_id,
                tenant_id: t_id,
                email: "alice@example.com".to_owned(),
            },
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            None,
            now,
        )
        .await
        .expect("create auth user");

    let ctx = shared::TestCtx::new(1_780_200_000);
    shared::setup_remote_vault(&vault_store, &ctx).await;
    let secret = shared::create_secret_by_group(
        &vault_store,
        &ctx,
        None,
        "coexist-leaf",
        "api_key",
        b"coexist-value",
        vec![],
        vec![],
    )
    .await;
    assert_eq!(
        shared::open_value(&ctx, secret.id, secret.value_seal_id, &secret.value_cipher),
        b"coexist-value"
    );
}

#[tokio::test]
async fn corrupt_acl_fails_closed_on_raw_tamper() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("acl.sqlite");
    let store = open_with_options(
        &path,
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open remote");
    let ctx = shared::TestCtx::new(1_780_300_000);
    shared::setup_remote_vault(&store, &ctx).await;
    let member_id = Id::now_v7();
    store
        .upsert_member(
            &vaelguard_core::VaultMember {
                scope_id: ctx.scope_id,
                principal_id: member_id,
                role: vaelguard_core::MemberRole::Member,
                state: vaelguard_core::MemberState::Active,
                created_at: ctx.now,
                updated_at: ctx.now,
                row_version: 1,
            },
            None,
        )
        .await
        .expect("upsert member");
    let secret = shared::create_secret_by_group(
        &store,
        &ctx,
        None,
        "acl-leaf",
        "api_key",
        b"acl-value",
        vec![],
        vec![],
    )
    .await;
    let grant_row = vaelguard_core::VaultGrant {
        scope_id: ctx.scope_id,
        vault_id: ctx.vault_id,
        id: Id::now_v7(),
        grant_scope: vaelguard_core::GrantScopeKind::Secret,
        group_id: None,
        secret_id: Some(secret.id),
        principal_kind: vaelguard_core::GrantPrincipalKind::User,
        principal_id: member_id,
        effect: vaelguard_core::GrantEffect::Allow,
        permissions: vec![vaelguard_core::VaultCapability::ReadMetadata],
        expires_at: None,
        granted_by_kind: vaelguard_core::ActorKind::User,
        granted_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 1,
    };
    store
        .create_grant(ctx.scope_id, &grant_row, None)
        .await
        .expect("create grant");
    // Tamper the stored permissions JSON directly (simulated corruption).
    let conn = RusqliteConn::open(&path).expect("rusqlite open");
    conn.execute(
        "UPDATE vault_grant SET permissions = 'not-json' WHERE id = ?1",
        rusqlite::params![grant_row.id.as_bytes()],
    )
    .expect("tamper permissions");
    drop(conn);
    let err = store
        .evaluate_permissions(&vaelguard_core::EvalGrantRequest {
            scope_id: ctx.scope_id,
            vault_id: ctx.vault_id,
            group_id: None,
            secret_id: Some(secret.id),
            principal_kind: vaelguard_core::GrantPrincipalKind::User,
            principal_id: member_id,
            group_ids: vec![],
            now: ctx.now,
        })
        .await
        .expect_err("corrupt ACL must fail closed");
    assert_eq!(err, StoreError::CorruptAcl);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_permissions_symlink_rejection_and_backup() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("perm.sqlite");
    let store = open_with_options(
        &db_path,
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open remote");
    let meta = std::fs::metadata(&db_path).expect("db metadata");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let dir_meta = std::fs::metadata(dir.path()).expect("dir metadata");
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);

    // Symlinked database path is rejected.
    let link_path = dir.path().join("link.sqlite");
    std::os::unix::fs::symlink(&db_path, &link_path).expect("create symlink");
    let err = open(&link_path)
        .await
        .expect_err("symlink must be rejected");
    assert!(
        matches!(err, OpenError::InvalidPath),
        "expected InvalidPath, got {err:?}"
    );

    // Crash-safe backup reopens cleanly and serves the same vault.
    let ctx = shared::TestCtx::new(1_780_400_000);
    shared::setup_remote_vault(&store, &ctx).await;
    let backup_path = dir.path().join("backup.sqlite");
    store.backup_to(&backup_path).await.expect("backup to file");
    let backup_store = open_with_options(
        &backup_path,
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open backup file");
    let vault = backup_store
        .get_vault_by_slug(
            ctx.scope_id,
            &vaelguard_core::VaultSlug::parse("team-prod").expect("slug"),
        )
        .await
        .expect("vault in backup");
    assert_eq!(vault.id, ctx.vault_id);
    let _ = Path::new("unused");
}

#[tokio::test]
async fn hard_purge_scrubs_plaintext_from_db_and_wal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("purge.sqlite");
    let store = open_with_options(
        &db_path,
        OpenOptions {
            store_format: StoreFormat::RemoteServer,
            ..OpenOptions::default()
        },
    )
    .await
    .expect("open remote");
    let sentinel: &[u8] = b"SYNTHETIC_PURGE_SENTINEL_7C21";
    let ctx = shared::TestCtx::new(1_780_500_000);
    shared::setup_remote_vault(&store, &ctx).await;
    let secret = shared::create_secret_by_group(
        &store,
        &ctx,
        None,
        "purge-leaf",
        "api_key",
        sentinel,
        vec![],
        vec![],
    )
    .await;
    store
        .checkpoint_truncate()
        .await
        .expect("checkpoint after create");
    store
        .purge_secret(ctx.scope_id, ctx.vault_id, secret.id, 1, ctx.plus(1), None)
        .await
        .expect("purge secret");
    // Purge hook checkpoints WAL; plaintext sentinel must not survive on disk.
    for suffix in ["", "-wal"] {
        let bytes = std::fs::read(format!("{}{suffix}", db_path.display())).unwrap_or_default();
        assert!(
            !bytes.windows(sentinel.len()).any(|w| w == sentinel),
            "sentinel plaintext survived purge in {suffix} file"
        );
    }
}
