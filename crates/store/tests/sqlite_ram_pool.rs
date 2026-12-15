//! Milestone M2 tests for `RamSqlitePool`, PRAGMA verification, DDL/PRAGMA dirty tracking,
//! `BatchPersistGuard` abnormal-drop tainting, and `close_and_zeroize`.

#[path = "../../conformance.rs"]
mod shared;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use neotales_dbapi::{Pool as _, QueryOptions, SqlitePool as _, Value};
use vaelguard_core::{EncryptionMode, Id, PrincipalKind, StoreError, StoreKind, VaultStore};
use vaelguard_seal::CipherId;
use vaelguard_store::sqlite::{
    OpenOptions, RamSnapshot, RamSqlitePool, VaultSqlitePool, Vgdb1Persister, open_with_pool,
};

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
        _hints: &[vaelguard_core::VaultLocalFactorHint],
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ram_pool_pragmas_roundtrip_and_no_rewrite_on_pure_reads() {
    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool)),
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            litestream_managed: false,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool");
    pool.roundtrip_for_nocopy()
        .await
        .expect("roundtrip_for_nocopy");

    let persister = Arc::new(CountingPersister::default());
    pool.set_persister(Some(persister.clone()));

    // Verify all hardened RAM SQLite PRAGMAs on an acquired session.
    {
        let mut session = store
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire");
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new())
                .await
                .unwrap(),
            Value::I64(1)
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA recursive_triggers", QueryOptions::new())
                .await
                .unwrap(),
            Value::I64(1)
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA secure_delete", QueryOptions::new())
                .await
                .unwrap(),
            Value::I64(1)
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA temp_store", QueryOptions::new())
                .await
                .unwrap(),
            Value::I64(2)
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA mmap_size", QueryOptions::new())
                .await
                .unwrap_or(Value::I64(0)),
            Value::I64(0)
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA page_size", QueryOptions::new())
                .await
                .unwrap(),
            Value::I64(4096)
        );
        assert_eq!(
            session
                .fetch_scalar_async("PRAGMA max_page_count", QueryOptions::new())
                .await
                .unwrap(),
            Value::I64(65536)
        );
        let jm = session
            .fetch_scalar_async("PRAGMA journal_mode", QueryOptions::new())
            .await
            .unwrap();
        assert!(matches!(jm, Value::Text(ref s) if s == "memory" || s == "off"));
    }

    let ctx = shared::TestCtx::new(1_780_000_000);

    // Pure reads MUST NOT invoke the persister.
    let vaults = store.list_vaults(ctx.tenant_id).await.expect("list_vaults");
    assert_eq!(vaults.len(), 0);
    assert_eq!(persister.calls.load(Ordering::Acquire), 0);

    // A write commits and invokes the persister once.
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    let vault = shared::make_vault(&ctx, "ram-test", EncryptionMode::ServerSealed);
    store
        .create_vault(&vault, &[slot], None)
        .await
        .expect("create_vault");
    assert_eq!(persister.calls.load(Ordering::Acquire), 1);

    // DDL / header PRAGMA dirty tracking (does not bump total_changes() on its own, must still persist).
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
    assert_eq!(persister.calls.load(Ordering::Acquire), 2);

    // Schema-prefixed DDL / header PRAGMA dirty tracking (`PRAGMA main.user_version = ...`).
    {
        let mut session = store
            .provider()
            .acquire_sqlite_async()
            .await
            .expect("acquire");
        let mut tx = session.begin_immediate_async().await.expect("begin");
        tx.execute_async("PRAGMA main.user_version = 88", QueryOptions::new())
            .await
            .expect("schema-prefixed pragma write");
        tx.commit_async().await.expect("commit");
    }
    assert_eq!(persister.calls.load(Ordering::Acquire), 3);

    // Snapshot & deserialize into a brand new RamSqlitePool preserves state cleanly.
    let snap = pool.snapshot_bytes().await.expect("snapshot_bytes");
    assert!(snap.starts_with(b"SQLite format 3\0"));

    let pool2 = RamSqlitePool::open_ram_from_bytes(snap)
        .await
        .expect("open_ram_from_bytes");
    let store2 = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool2)),
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            litestream_managed: false,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool 2");
    let reloaded = store2
        .list_vaults(ctx.tenant_id)
        .await
        .expect("list_vaults 2");
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded[0].id, vault.id);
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
                .unwrap(),
            Value::I64(88)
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
            store_kind: StoreKind::LocalSingleUser,
            litestream_managed: false,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool");
    pool.roundtrip_for_nocopy().await.expect("roundtrip");

    let persister = Arc::new(CountingPersister::default());
    pool.set_persister(Some(persister.clone()));

    let tenant_id = Id::now_v7();
    let make = |slug: &str| {
        let mut ctx = shared::TestCtx::new(1_780_000_000);
        ctx.tenant_id = tenant_id;
        let slot = shared::seal_vault_dek_slot(
            &ctx,
            Id::now_v7(),
            PrincipalKind::ServerKek,
            ctx.owner_id,
            CipherId::XChaCha20Poly1305,
        );
        let vault = shared::make_vault(&ctx, slug, EncryptionMode::ServerSealed);
        (vault, slot)
    };

    // Clean batch coalesces two writes into one persist on finish().
    {
        let guard = pool.begin_batch().expect("begin_batch");
        for slug in ["b1", "b2"] {
            let (vault, slot) = make(slug);
            store
                .create_vault(&vault, &[slot], None)
                .await
                .expect("create_vault in batch");
        }
        assert_eq!(persister.calls.load(Ordering::Acquire), 0);
        guard.finish().await.expect("finish batch");
        assert_eq!(persister.calls.load(Ordering::Acquire), 1);
    }

    // Dirty batch dropped without finish() MUST taint the pool and reject further writes/snapshots.
    {
        let _guard = pool.begin_batch().expect("begin_batch 2");
        let (vault, slot) = make("b3-dirty-drop");
        store
            .create_vault(&vault, &[slot], None)
            .await
            .expect("write inside aborted batch");
    }

    assert!(pool.is_tainted());
    assert!(matches!(
        pool.snapshot_bytes().await,
        Err(StoreError::Conflict)
    ));
    assert!(matches!(pool.begin_batch(), Err(StoreError::Conflict)));

    let (vault, slot) = make("after-taint");
    let err = store
        .create_vault(&vault, &[slot], None)
        .await
        .expect_err("write after taint must fail with Conflict");
    assert!(matches!(err, StoreError::Conflict));

    pool.close_and_zeroize();
}

#[tokio::test]
async fn batch_persist_guard_finish_cancellation_and_error_taint_pool() {
    struct BlockingPersister {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl Vgdb1Persister for BlockingPersister {
        fn validate_pre_commit(
            &self,
            _slots: &[vaelguard_core::VaultLocalUnlockSlot],
            _hints: &[vaelguard_core::VaultLocalFactorHint],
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
            store_kind: StoreKind::LocalSingleUser,
            litestream_managed: false,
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

    let mut ctx = shared::TestCtx::new(1_780_000_000);
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    let vault = shared::make_vault(&ctx, "cancel-finish", EncryptionMode::ServerSealed);
    let guard = pool.begin_batch().expect("begin_batch");
    store
        .create_vault(&vault, &[slot], None)
        .await
        .expect("create_vault in batch");

    // Cancel `guard.finish()` mid-await while `persist_snapshot` is blocked -> must taint pool!
    {
        let mut finish_fut = std::pin::pin!(guard.finish());
        tokio::select! {
            _ = &mut finish_fut => panic!("blocking persister should not finish early"),
            () = persister.entered.notified() => {}
        }
    }
    assert!(pool.is_tainted());
    assert!(matches!(
        pool.snapshot_bytes().await,
        Err(StoreError::Conflict)
    ));
    ctx.vault_id = Id::now_v7();
    let slot2 = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    let vault2 = shared::make_vault(&ctx, "after-cancel", EncryptionMode::ServerSealed);
    let err = store
        .create_vault(&vault2, &[slot2], None)
        .await
        .expect_err("write after cancelled finish() must fail with Conflict");
    assert!(matches!(err, StoreError::Conflict));

    pool.close_and_zeroize();
}

#[tokio::test]
async fn ram_pool_rejects_attach_detach_and_protected_pragma_mutations_post_init() {
    use neotales_dbapi::{ErrorKind, Pool as _};

    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let _store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool)),
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            litestream_managed: false,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool");

    let forbidden_sqls = [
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
    ];

    for sql in forbidden_sqls {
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

    // Read-only PRAGMA queries and string literals mentioning ATTACH/PRAGMA remain allowed.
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
async fn batch_persist_guard_finish_cancelled_while_awaiting_tx_gate_taints_dirty_pool() {
    let pool = RamSqlitePool::open_ram_new().await.expect("open_ram_new");
    let store = open_with_pool(
        VaultSqlitePool::RamEncrypted(Arc::clone(&pool)),
        OpenOptions {
            store_kind: StoreKind::LocalSingleUser,
            litestream_managed: false,
            ..OpenOptions::default()
        },
        false,
    )
    .await
    .expect("open_with_pool");
    pool.roundtrip_for_nocopy().await.expect("roundtrip");

    let persister = Arc::new(CountingPersister::default());
    pool.set_persister(Some(persister.clone()));

    let ctx = shared::TestCtx::new(1_780_000_100);
    let slot = shared::seal_vault_dek_slot(
        &ctx,
        Id::now_v7(),
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    let vault = shared::make_vault(&ctx, "cancel-tx-gate", EncryptionMode::ServerSealed);
    let guard = pool.begin_batch().expect("begin_batch");
    store
        .create_vault(&vault, &[slot], None)
        .await
        .expect("create_vault in batch");
    assert!(pool.is_dirty());

    // Hold `tx_gate` via an active SQLite session, start `guard.finish()`, and cancel it before `tx_gate` is released.
    let gate_holder = pool
        .acquire_sqlite_async()
        .await
        .expect("hold tx_gate via acquire_sqlite_async");
    {
        let mut finish_fut = std::pin::pin!(guard.finish());
        let timed_out =
            tokio::time::timeout(std::time::Duration::from_millis(25), &mut finish_fut).await;
        assert!(
            timed_out.is_err(),
            "finish() must block waiting for tx_gate"
        );
    }
    drop(gate_holder);

    assert!(
        pool.is_tainted(),
        "cancelling finish() while awaiting tx_gate must taint dirty pool"
    );
    assert_eq!(persister.calls.load(Ordering::Acquire), 0);
    pool.close_and_zeroize();
}
