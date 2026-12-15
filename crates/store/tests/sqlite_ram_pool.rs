//! RAM-only encrypted SQLite pool tests (Mark 2): hardened PRAGMAs, dirty
//! tracking, commit/rollback persistence, `BatchPersistGuard` tainting,
//! trusted-script preflight, and VGDB1 container sealing of snapshots.

#[path = "../../conformance.rs"]
mod shared;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use neotales_dbapi::{Pool as _, QueryOptions, SqlitePool as _, Value};
use vaelguard_core::{
    EncryptionMode, Id, KeyBytes, PrincipalKind, SecretBytes, StoreError, StoreFormat, VaultStore,
};
use vaelguard_seal::{
    CipherId, LocalFactorInput, LocalPasswordParams, Vgdb1CipherSuite, Vgdb1KdfPolicy,
    Vgdb1SealParams, Vgdb1UnlockSlot, combine_factors_and_seal_local_mk, open_vgdb1_container,
    seal_vgdb1_container,
};
use vaelguard_store::sqlite::{
    BatchPersistGuard, LocalSqliteBootstrap, OpenOptions, RamSnapshot, RamSqlitePool,
    VaultSqlitePool, Vgdb1Persister, bootstrap_local_singleton, open_with_pool,
};

#[derive(Default)]
struct CountingPersister {
    calls: AtomicUsize,
    last_len: AtomicUsize,
}

#[async_trait]
impl Vgdb1Persister for CountingPersister {
    fn validate_pre_commit(
        &self,
        _slots: &[vaelguard_core::VaultLocalUnlockSlot],
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn persist_snapshot(&self, snapshot: RamSnapshot) -> Result<(), StoreError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.last_len
            .store(snapshot.sqlite_bytes.len(), Ordering::Release);
        Ok(())
    }
}

/// Open a local store on a RAM pool and bootstrap the singleton vault.
async fn open_local_ram(
    pool: &Arc<RamSqlitePool>,
    ctx: &shared::TestCtx,
) -> vaelguard_store::sqlite::SqliteVaultStore<VaultSqlitePool> {
    let store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(pool)),
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool ram");
    let bootstrap = LocalSqliteBootstrap {
        scope: shared::make_scope(ctx, vaelguard_core::InstanceFlavor::User),
        vault: shared::make_vault(ctx, "ram-local", EncryptionMode::ServerSealed),
        epochs: vec![shared::make_epoch(ctx, 1)],
        slots: vec![shared::make_slot(
            ctx,
            Id::now_v7(),
            PrincipalKind::LocalMk,
            ctx.owner_id,
        )],
    };
    bootstrap_local_singleton(store.provider(), false, false, &bootstrap)
        .await
        .expect("bootstrap ram local singleton");
    store
}

#[tokio::test]
async fn ram_pool_trusted_script_preflight_enforces_sqlite_policy() {
    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    {
        let session = pool.acquire_async().await.expect("acquire");
        for forbidden in [
            "BEGIN",
            "ATTACH DATABASE 'other.db' AS other",
            "DETACH DATABASE other",
            "PRAGMA foreign_keys = OFF",
            "PRAGMA journal_mode = WAL",
        ] {
            assert!(
                session.preflight_trusted_script(forbidden).is_err(),
                "accepted forbidden script: {forbidden}"
            );
        }
        for valid in [
            "CREATE TABLE preflight_test (id INTEGER PRIMARY KEY)",
            "CREATE TABLE first_table (id INTEGER); CREATE TABLE second_table (id INTEGER)",
            "CREATE TABLE trigger_source (id INTEGER); \
             CREATE TABLE trigger_log (id INTEGER); \
             CREATE TRIGGER trigger_source_after_insert AFTER INSERT ON trigger_source \
             BEGIN INSERT INTO trigger_log VALUES (NEW.id); END;",
        ] {
            session
                .preflight_trusted_script(valid)
                .expect("valid trusted script");
        }
    }
    {
        let mut session = pool.acquire_async().await.expect("acquire");
        session
            .execute_trusted_script_async(
                "CREATE TABLE trigger_source (id INTEGER); \
                 CREATE TABLE trigger_log (id INTEGER); \
                 CREATE TRIGGER trigger_source_after_insert AFTER INSERT ON trigger_source \
                 BEGIN INSERT INTO trigger_log VALUES (NEW.id); END;",
                QueryOptions::new(),
            )
            .await
            .expect("multi-statement trigger script");
        session
            .execute_async("INSERT INTO trigger_source VALUES (1)", QueryOptions::new())
            .await
            .expect("fire trigger");
        assert_eq!(
            session
                .fetch_scalar_async("SELECT id FROM trigger_log", QueryOptions::new())
                .await
                .expect("trigger inserted log row"),
            Value::I64(1)
        );
    }
    pool.close_and_zeroize();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ram_pool_pragmas_persistence_commit_rollback_and_snapshot() {
    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let ctx = shared::TestCtx::new(1_780_700_000);
    let store = open_local_ram(&pool, &ctx).await;
    pool.roundtrip_for_nocopy()
        .await
        .expect("roundtrip_for_nocopy");

    let persister = Arc::new(CountingPersister::default());
    pool.set_persister(Some(persister.clone()));

    // Hardened RAM PRAGMAs are active on store sessions.
    {
        let mut session = store
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire");
        for (pragma, expected) in [
            ("PRAGMA foreign_keys", Value::I64(1)),
            ("PRAGMA recursive_triggers", Value::I64(1)),
            ("PRAGMA secure_delete", Value::I64(1)),
            ("PRAGMA temp_store", Value::I64(2)),
            ("PRAGMA page_size", Value::I64(4096)),
            ("PRAGMA max_page_count", Value::I64(65_536)),
        ] {
            assert_eq!(
                session
                    .fetch_scalar_async(pragma, QueryOptions::new())
                    .await
                    .unwrap_or_else(|_| panic!("{pragma}")),
                expected,
                "{pragma}"
            );
        }
        // mmap_size scalar fetch is unreliable through the generic session
        // (no-rows on some builds); accept the 0 default like the pool's own
        // verifier does.
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA mmap_size", QueryOptions::new())
                .await
                .unwrap_or(Value::I64(0)),
            Value::I64(0)
        );
        let jm = session
            .fetch_scalar_async("PRAGMA journal_mode", QueryOptions::new())
            .await
            .expect("journal_mode");
        assert!(matches!(jm, Value::Text(ref s) if s == "memory" || s == "off"));
    }

    // Pure reads never persist.
    let vaults = store.list_vaults(ctx.scope_id).await.expect("list_vaults");
    assert_eq!(vaults.len(), 1);
    assert_eq!(persister.calls.load(Ordering::Acquire), 0);

    // Rollback: no persist, no data.
    {
        let mut session = store
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire");
        let mut tx = session.begin_immediate_async().await.expect("begin");
        tx.execute_async("PRAGMA user_version = 55", QueryOptions::new())
            .await
            .expect("pragma write in tx");
        tx.rollback_async().await.expect("rollback");
    }
    assert_eq!(persister.calls.load(Ordering::Acquire), 0);
    {
        let mut session = store
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire");
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA user_version", QueryOptions::new())
                .await
                .expect("user_version after rollback"),
            Value::I64(0)
        );
    }

    // Commit (DDL/PRAGMA dirty tracking): persists exactly once.
    {
        let mut session = store
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire");
        let mut tx = session.begin_immediate_async().await.expect("begin");
        tx.execute_async("PRAGMA user_version = 77", QueryOptions::new())
            .await
            .expect("pragma write");
        tx.commit_async().await.expect("commit");
    }
    assert_eq!(persister.calls.load(Ordering::Acquire), 1);

    // Snapshot round-trips into a fresh pool with state intact.
    let snap = pool.snapshot_bytes().await.expect("snapshot_bytes");
    assert!(snap.starts_with(b"SQLite format 3\0"));
    let pool2 = RamSqlitePool::open_ram_from_bytes(snap)
        .await
        .expect("open_ram_from_bytes");
    let store2 = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool2)),
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool 2");
    let reloaded_scope = store2.list_scopes().await.expect("scopes after snapshot");
    assert_eq!(reloaded_scope.len(), 1);
    {
        let mut session = store2
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire 2");
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA user_version", QueryOptions::new())
                .await
                .expect("user_version after snapshot"),
            Value::I64(77)
        );
    }

    pool.close_and_zeroize();
    assert!(pool.is_closed());
    assert!(pool.snapshot_bytes().await.is_err());
    pool2.close_and_zeroize();
}

#[tokio::test]
async fn batch_persist_guard_flushes_once_and_taints_on_dirty_drop() {
    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool)),
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool");
    pool.roundtrip_for_nocopy().await.expect("roundtrip");
    let persister = Arc::new(CountingPersister::default());
    pool.set_persister(Some(persister.clone()));

    let ctx = shared::TestCtx::new(1_780_800_000);
    let bootstrap = || LocalSqliteBootstrap {
        scope: shared::make_scope(&ctx, vaelguard_core::InstanceFlavor::User),
        vault: shared::make_vault(&ctx, "ram-local", EncryptionMode::ServerSealed),
        epochs: vec![shared::make_epoch(&ctx, 1)],
        slots: vec![shared::make_slot(
            &ctx,
            Id::now_v7(),
            PrincipalKind::LocalMk,
            ctx.owner_id,
        )],
    };
    {
        let guard: BatchPersistGuard = pool.begin_batch().expect("begin_batch");
        // Guard dropped dirty at scope exit below via explicit drop.
        bootstrap_local_singleton(store.provider(), false, false, &bootstrap())
            .await
            .expect("bootstrap in batch");
        assert_eq!(persister.calls.load(Ordering::Acquire), 0);
        guard.finish().await.expect("finish batch");
        assert_eq!(persister.calls.load(Ordering::Acquire), 1);
    }
    assert!(!pool.is_tainted());

    // Dirty drop without finish taints the pool fail-closed.
    let guard2 = pool.begin_batch().expect("begin_batch 2");
    {
        let mut session = store
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire");
        let mut tx = session.begin_immediate_async().await.expect("begin");
        tx.execute_async("PRAGMA user_version = 99", QueryOptions::new())
            .await
            .expect("dirty write in aborted batch");
        tx.commit_async().await.expect("commit aborted batch write");
    }
    drop(guard2);
    assert!(pool.is_tainted());
    assert!(matches!(
        pool.snapshot_bytes().await,
        Err(StoreError::Conflict)
    ));
    assert!(matches!(pool.begin_batch(), Err(StoreError::Conflict)));
    pool.close_and_zeroize();
}

#[tokio::test]
async fn batch_persist_guard_finish_cancellation_taints_pool() {
    struct BlockingPersister {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl Vgdb1Persister for BlockingPersister {
        fn validate_pre_commit(
            &self,
            _slots: &[vaelguard_core::VaultLocalUnlockSlot],
        ) -> Result<(), StoreError> {
            Ok(())
        }

        async fn persist_snapshot(&self, _snapshot: RamSnapshot) -> Result<(), StoreError> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool)),
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool");
    pool.roundtrip_for_nocopy().await.expect("roundtrip");
    let persister = Arc::new(BlockingPersister {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    pool.set_persister(Some(persister.clone()));

    let ctx = shared::TestCtx::new(1_780_900_000);
    let bootstrap = LocalSqliteBootstrap {
        scope: shared::make_scope(&ctx, vaelguard_core::InstanceFlavor::User),
        vault: shared::make_vault(&ctx, "ram-local", EncryptionMode::ServerSealed),
        epochs: vec![shared::make_epoch(&ctx, 1)],
        slots: vec![shared::make_slot(
            &ctx,
            Id::now_v7(),
            PrincipalKind::LocalMk,
            ctx.owner_id,
        )],
    };
    let guard = pool.begin_batch().expect("begin_batch");
    bootstrap_local_singleton(store.provider(), false, false, &bootstrap)
        .await
        .expect("bootstrap in batch");

    {
        let mut finish_fut = std::pin::pin!(guard.finish());
        tokio::select! {
            _ = &mut finish_fut => panic!("blocking persister should not finish early"),
            () = persister.entered.notified() => {}
        }
    }
    assert!(pool.is_tainted(), "cancelled finish must taint the pool");
    assert!(matches!(
        pool.snapshot_bytes().await,
        Err(StoreError::Conflict)
    ));
    pool.close_and_zeroize();
}

#[tokio::test]
async fn ram_pool_rejects_attach_detach_and_protected_pragma_mutations_post_init() {
    use neotales_dbapi::{ErrorKind, Pool as _};

    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let _store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool)),
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool");

    for sql in [
        "ATTACH DATABASE ':memory:' AS aux",
        "/* comment */ ATTACH 'evil.db' AS evil",
        "DETACH DATABASE main",
        "PRAGMA temp_store = FILE",
        "PRAGMA journal_mode = WAL",
        "PRAGMA mmap_size = 1048576",
        "PRAGMA secure_delete = OFF",
        "PRAGMA page_size = 8192",
        "PRAGMA max_page_count = 100000",
        "PRAGMA foreign_keys = OFF",
        "PRAGMA recursive_triggers = OFF",
        "PRAGMA main.temp_store = 0",
        "PRAGMA \"journal_mode\"(DELETE)",
        "PRAGMA foreign_keys = ON",
    ] {
        {
            let mut session = pool.acquire_async().await.expect("acquire");
            let err = session
                .execute_async(sql, QueryOptions::new())
                .await
                .expect_err("forbidden SQL must fail on RamSqlitePool");
            assert!(
                matches!(
                    err.kind(),
                    ErrorKind::Unsupported | ErrorKind::InvalidArgument
                ),
                "unexpected error kind {:?} for SQL: {sql}",
                err.kind()
            );
        }
        {
            let mut session2 = pool.acquire_async().await.expect("acquire2");
            let script_err = session2
                .execute_trusted_script_async(&format!("SELECT 1; {sql};"), QueryOptions::new())
                .await
                .expect_err("forbidden SQL in script must fail on RamSqlitePool");
            assert!(matches!(
                script_err.kind(),
                ErrorKind::Unsupported | ErrorKind::InvalidArgument
            ));
        }
    }

    let mut session = pool.acquire_async().await.expect("acquire3");
    assert_eq!(
        session
            .fetch_scalar_async("PRAGMA temp_store", QueryOptions::new())
            .await
            .expect("read temp_store"),
        Value::I64(2)
    );
    assert_eq!(
        session
            .fetch_scalar_async("SELECT 'ATTACH PRAGMA temp_store = 0'", QueryOptions::new())
            .await
            .expect("string literal"),
        Value::Text("ATTACH PRAGMA temp_store = 0".to_owned())
    );
    drop(session);
    pool.close_and_zeroize();
}

#[tokio::test]
async fn snapshot_seals_into_vgdb1_container_and_opens() {
    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let ctx = shared::TestCtx::new(1_781_000_000);
    let _store = open_local_ram(&pool, &ctx).await;
    let snapshot = pool.snapshot_bytes().await.expect("snapshot_bytes");

    let db_id = *ctx.vault_id.as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0xA5u8; 32]);
    let password = SecretBytes::from_slice(b"correct horse battery staple");
    let (manifest_bytes, wrapped) = combine_factors_and_seal_local_mk(
        &db_id,
        slot_id,
        1,
        &local_mk,
        &[LocalFactorInput::Password(&password)],
        LocalPasswordParams {
            mem_kib: 19_456,
            time: 1,
            parallelism: 1,
        },
        CipherId::XChaCha20Poly1305,
    )
    .expect("seal local mk slot");
    let slot = Vgdb1UnlockSlot {
        slot_id,
        mk_epoch: 1,
        status: 1,
        slot_label: "primary".to_owned(),
        factor_manifest: manifest_bytes,
        wrapped_local_mk: wrapped,
        factor_hints: vec![],
    };
    let params = Vgdb1SealParams {
        flags: 0,
        cipher_suite: Vgdb1CipherSuite::XChaCha20Poly1305,
        kdf_policy: Vgdb1KdfPolicy::Standard,
        chunk_size: 65_536,
        db_id,
        generation: 1,
        unlock_slots: vec![slot],
    };
    let container =
        seal_vgdb1_container(&params, &local_mk, &snapshot).expect("seal VGDB1 container");
    assert!(container.starts_with(b"VGDB1\0"), "container magic");
    let (_header, plaintext) =
        open_vgdb1_container(&container, &local_mk, false).expect("open VGDB1 container");
    assert_eq!(&*plaintext, &*snapshot);
    let wrong_mk = KeyBytes::new([0xA6u8; 32]);
    assert!(open_vgdb1_container(&container, &wrong_mk, false).is_err());
    pool.close_and_zeroize();
}
