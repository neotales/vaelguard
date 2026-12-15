//! RAM-only encrypted SQLite runtime (`RamSqlitePool`) and unified [`VaultSqlitePool`] enum.
//!
//! Owns a dedicated single OS worker thread holding one `rusqlite::Connection::open_in_memory()`,
//! enforces hardened RAM-only PRAGMAs (`temp_store=MEMORY`, `journal_mode=MEMORY`, `mmap_size=0`,
//! `page_size=4096`, `max_page_count=65536`, `foreign_keys=ON`, `recursive_triggers=ON`,
//! `secure_delete=ON`), tracks dirty state via `total_changes()` + schema DDL/PRAGMA detection,
//! provides [`BatchPersistGuard`] with fail-closed tainting on abnormal drop, and destroys the
//! in-memory connection on `close_and_zeroize()` / `Drop`.

use std::fmt;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use async_trait::async_trait;
use neotales_dbapi::query::prelude::{Expr, Query, Select};
use neotales_dbapi::{
    BufferedReader as AsyncBufferedReader, Capabilities, DbError, DbFuture, DbType, Dialect,
    ErrorKind, ExecuteOptions, ImmediateTransaction, Pool, PoolDefaults, QueryOptions, Reader, Row,
    RowLimit, Session, SqlitePool, Transaction, TxOptions, Value,
};
use neotales_dbapi_sqlite::SqlitePoolProvider;
use rusqlite::fallible_iterator::FallibleIterator as _;
use rusqlite::types::ValueRef;
use rusqlite::{Batch, Connection, MAIN_DB, Statement};
use vaelguard_core::{StoreError, VaultLocalFactorHint, VaultLocalUnlockSlot};
use zeroize::Zeroizing;

use crate::rows::{row_to_local_factor_hint, row_to_local_unlock_slot};
use crate::sqlite::open::{OpenError, verify_ram_pragmas_on_conn};

/// Default busy timeout applied to RAM-only SQLite connections (`5000 ms`).
const RAM_BUSY_TIMEOUT_MS: u64 = 5_000;
/// Maximum permitted SQLite image size (`256 MiB`, matching `MAX_VGDB1_PLAINTEXT_BYTES`).
const MAX_RAM_SQLITE_BYTES: usize = 268_435_456;

/// Serialized in-memory SQLite snapshot paired with current unlock slots and factor hints.
pub struct RamSnapshot {
    /// Complete serialized SQLite database image inside a zeroizing buffer.
    pub sqlite_bytes: Zeroizing<Vec<u8>>,
    /// All rows from `vault_local_unlock_slot` ordered by `(created_at, id)`.
    pub slots: Vec<VaultLocalUnlockSlot>,
    /// All rows from `vault_local_factor_hint` ordered by `(slot_id, factor_idx)`.
    pub hints: Vec<VaultLocalFactorHint>,
}

impl fmt::Debug for RamSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamSnapshot")
            .field("sqlite_bytes_len", &self.sqlite_bytes.len())
            .field("slots_len", &self.slots.len())
            .field("hints_len", &self.hints.len())
            .finish()
    }
}

/// Persistence hook invoked by [`RamSqlitePool`] after dirty commits or [`BatchPersistGuard::finish`].
#[async_trait]
pub trait Vgdb1Persister: Send + Sync {
    /// Validate slot count (`<= 64`) and encoded `VGDB1` header bounds (`<= 256 KiB`) before
    /// SQLite commits a slot or factor-hint mutation.
    ///
    /// # Errors
    /// Returns [`StoreError`] if slot/header bounds or policy checks fail.
    fn validate_pre_commit(
        &self,
        slots: &[VaultLocalUnlockSlot],
        hints: &[VaultLocalFactorHint],
    ) -> Result<(), StoreError>;

    /// Persist `snapshot` atomically to the encrypted `VGDB1` container on disk.
    ///
    /// # Errors
    /// Returns [`StoreError::Conflict`] on concurrent writer generation mismatch, or
    /// [`StoreError`] on sealing/filesystem failure.
    async fn persist_snapshot(&self, snapshot: RamSnapshot) -> Result<(), StoreError>;
}

/// Unified SQLite pool abstraction supporting both file-backed `SqlitePoolProvider`
/// (`vaelguard-server` / `--plain-sqlite`) and RAM-only encrypted `VGDB1` containers.
#[derive(Clone, Debug)]
pub enum VaultSqlitePool {
    /// Disk-backed or `:memory:` pool (`vaelguard-server` / `--plain-sqlite` / `--litestream`).
    File(SqlitePoolProvider),
    /// RAM-only `rusqlite::Connection::open_in_memory()` pool backed by an encrypted `VGDB1` file.
    RamEncrypted(Arc<RamSqlitePool>),
}

impl VaultSqlitePool {
    /// Borrow the inner [`RamSqlitePool`] when this pool is [`Self::RamEncrypted`].
    #[must_use]
    pub const fn as_ram(&self) -> Option<&Arc<RamSqlitePool>> {
        match self {
            Self::File(_) => None,
            Self::RamEncrypted(ram) => Some(ram),
        }
    }

    /// Returns `true` when this pool is backed by [`Self::RamEncrypted`].
    #[must_use]
    pub const fn is_ram_encrypted(&self) -> bool {
        matches!(self, Self::RamEncrypted(_))
    }
}

impl From<SqlitePoolProvider> for VaultSqlitePool {
    fn from(provider: SqlitePoolProvider) -> Self {
        Self::File(provider)
    }
}

impl From<Arc<RamSqlitePool>> for VaultSqlitePool {
    fn from(ram: Arc<RamSqlitePool>) -> Self {
        Self::RamEncrypted(ram)
    }
}

impl Pool for VaultSqlitePool {
    fn capabilities(&self) -> Capabilities {
        match self {
            Self::File(p) => p.capabilities(),
            Self::RamEncrypted(p) => p.capabilities(),
        }
    }

    fn dialect(&self) -> Option<Dialect> {
        Some(Dialect::Sqlite)
    }

    fn close(&self) {
        match self {
            Self::File(p) => p.close(),
            Self::RamEncrypted(p) => p.close(),
        }
    }

    fn wait_for_cleanup_async(&self) -> DbFuture<'_, ()> {
        match self {
            Self::File(p) => p.wait_for_cleanup_async(),
            Self::RamEncrypted(p) => p.wait_for_cleanup_async(),
        }
    }

    fn defaults(&self) -> PoolDefaults {
        match self {
            Self::File(p) => p.defaults(),
            Self::RamEncrypted(p) => p.defaults(),
        }
    }

    fn acquire_async(&self) -> DbFuture<'_, Box<dyn Session>> {
        match self {
            Self::File(p) => p.acquire_async(),
            Self::RamEncrypted(p) => p.acquire_async(),
        }
    }
}

impl SqlitePool for VaultSqlitePool {
    fn busy_timeout(&self) -> Duration {
        match self {
            Self::File(p) => p.busy_timeout(),
            Self::RamEncrypted(p) => p.busy_timeout(),
        }
    }

    fn acquire_sqlite_async(&self) -> DbFuture<'_, Box<dyn ImmediateTransaction>> {
        match self {
            Self::File(p) => p.acquire_sqlite_async(),
            Self::RamEncrypted(p) => p.acquire_sqlite_async(),
        }
    }
}

type PersisterSlot = Mutex<Option<Arc<dyn Vgdb1Persister>>>;

struct RamPoolShared {
    tx_gate: Arc<tokio::sync::Mutex<()>>,
    sender: mpsc::Sender<RamCommand>,
    persister: PersisterSlot,
    batch_depth: AtomicUsize,
    dirty: AtomicBool,
    tainted: AtomicBool,
    closed: AtomicBool,
    worker_join: Mutex<Option<JoinHandle<()>>>,
}

/// RAM-only in-memory SQLite connection pool owned by one dedicated OS worker thread.
pub struct RamSqlitePool {
    shared: Arc<RamPoolShared>,
}

impl fmt::Debug for RamSqlitePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamSqlitePool")
            .field(
                "batch_depth",
                &self.shared.batch_depth.load(Ordering::Acquire),
            )
            .field("dirty", &self.shared.dirty.load(Ordering::Acquire))
            .field("tainted", &self.shared.tainted.load(Ordering::Acquire))
            .field("closed", &self.shared.closed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Drop for RamSqlitePool {
    fn drop(&mut self) {
        self.close_and_zeroize();
    }
}

/// Scoped batch persistence guard for multi-step mutations (`init`, `merge`, `import`).
///
/// While active (`batch_depth > 0`), dirty commits stay in RAM only. Calling [`Self::finish`]
/// flushes a single atomic `VGDB1` persistence snapshot. Dropping this guard without calling
/// [`Self::finish`] while dirty taints the pool (`tainted = true`), causing all subsequent writes
/// and persists to fail closed with [`StoreError::Conflict`] until locked/reloaded.
pub struct BatchPersistGuard {
    pool: Arc<RamSqlitePool>,
    finished: bool,
}

impl fmt::Debug for BatchPersistGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchPersistGuard")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl BatchPersistGuard {
    /// Finish the batch, decrement `batch_depth`, and persist a single atomic `VGDB1` snapshot if
    /// the outermost batch finished with dirty state.
    ///
    /// # Errors
    /// Returns [`StoreError::Conflict`] if the pool is tainted or a generation CAS conflict occurs,
    /// or [`StoreError`] on closed pool / serialization / persistence failure.
    pub async fn finish(mut self) -> Result<(), StoreError> {
        struct CancelTaintGuard<'a>(&'a RamSqlitePool, bool);
        impl Drop for CancelTaintGuard<'_> {
            fn drop(&mut self) {
                if !self.1 {
                    self.0.set_tainted(true);
                }
            }
        }

        self.finished = true;
        let prev = self.pool.shared.batch_depth.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev >= 1);
        if self.pool.is_tainted() {
            return Err(StoreError::Conflict);
        }
        if self.pool.is_closed() {
            return Err(StoreError::Store);
        }
        if prev == 1 {
            let mut cancel_guard = CancelTaintGuard(&self.pool, false);
            let _gate = Arc::clone(&self.pool.shared.tx_gate).lock_owned().await;
            if self.pool.is_tainted() {
                return Err(StoreError::Conflict);
            }
            if self.pool.is_closed() {
                return Err(StoreError::Store);
            }
            if let Some(persister) = self.pool.persister()
                && self.pool.shared.dirty.load(Ordering::Acquire)
            {
                let snapshot = self.pool.snapshot_full_locked().await?;
                persister.validate_pre_commit(&snapshot.slots, &snapshot.hints)?;
                persister.persist_snapshot(snapshot).await?;
                self.pool.shared.dirty.store(false, Ordering::Release);
            }
            cancel_guard.1 = true;
        }
        Ok(())
    }
}

impl Drop for BatchPersistGuard {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.pool.shared.batch_depth.fetch_sub(1, Ordering::AcqRel);
            if self.pool.shared.dirty.load(Ordering::Acquire) {
                self.pool.set_tainted(true);
            }
        }
    }
}

type ExecuteReplySender =
    tokio::sync::oneshot::Sender<Result<(u64, bool, Option<RamSnapshot>), DbError>>;

enum RamCommand {
    Execute {
        sql: String,
        parameters: Vec<Value>,
        mutating_ddl_or_pragma: bool,
        in_tx: bool,
        defer_persist: bool,
        persister: Option<Arc<dyn Vgdb1Persister>>,
        reply: ExecuteReplySender,
    },
    Fetch {
        sql: String,
        parameters: Vec<Value>,
        limit: RowLimit,
        reply: tokio::sync::oneshot::Sender<Result<Vec<Row>, DbError>>,
    },
    Script {
        sql: String,
        mutating_ddl_or_pragma: bool,
        in_tx: bool,
        defer_persist: bool,
        persister: Option<Arc<dyn Vgdb1Persister>>,
        reply: tokio::sync::oneshot::Sender<Result<(bool, Option<RamSnapshot>), DbError>>,
    },
    Begin {
        immediate: bool,
        reply: tokio::sync::oneshot::Sender<Result<(), DbError>>,
    },
    Commit {
        defer_persist: bool,
        persister: Option<Arc<dyn Vgdb1Persister>>,
        reply: tokio::sync::oneshot::Sender<Result<(bool, Option<RamSnapshot>), DbError>>,
    },
    Rollback {
        reply: tokio::sync::oneshot::Sender<Result<(), DbError>>,
    },
    RollbackFireAndForget,
    Snapshot {
        reply: tokio::sync::oneshot::Sender<Result<Zeroizing<Vec<u8>>, StoreError>>,
    },
    SnapshotFull {
        reply: tokio::sync::oneshot::Sender<Result<RamSnapshot, StoreError>>,
    },
    RoundtripNoCopy {
        reply: tokio::sync::oneshot::Sender<Result<(), StoreError>>,
    },
    CloseAndDestroy {
        ack: Option<mpsc::SyncSender<()>>,
    },
}

impl RamSqlitePool {
    /// Open a brand-new empty in-memory SQLite pool with hardened RAM-only PRAGMAs verified.
    ///
    /// # Errors
    /// Returns [`OpenError`] if SQLite initialization or PRAGMA verification fails.
    pub async fn open_ram_new() -> Result<Arc<Self>, OpenError> {
        let (init_tx, init_rx) = tokio::sync::oneshot::channel();
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let join = spawn_ram_worker(None, cmd_rx, init_tx)?;
        match init_rx.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
        }
        Ok(Arc::new(Self {
            shared: Arc::new(RamPoolShared {
                tx_gate: Arc::new(tokio::sync::Mutex::new(())),
                sender: cmd_tx,
                persister: Mutex::new(None),
                batch_depth: AtomicUsize::new(0),
                dirty: AtomicBool::new(false),
                tainted: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                worker_join: Mutex::new(Some(join)),
            }),
        }))
    }

    /// Open an in-memory SQLite pool by deserializing a decrypted `SQLite format 3\0` image
    /// (`>= 100` bytes, `<= 256 MiB`) directly into RAM without touching disk.
    ///
    /// # Errors
    /// Returns [`OpenError`] if the image is invalid, deserialization fails, or PRAGMA verification
    /// fails.
    pub async fn open_ram_from_bytes(
        sqlite_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Arc<Self>, OpenError> {
        if sqlite_bytes.len() < 100
            || sqlite_bytes.len() > MAX_RAM_SQLITE_BYTES
            || !sqlite_bytes.starts_with(vaelguard_seal::SQLITE3_MAGIC.as_slice())
        {
            return Err(OpenError::CorruptSchema);
        }
        let (init_tx, init_rx) = tokio::sync::oneshot::channel();
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let join = spawn_ram_worker(Some(sqlite_bytes), cmd_rx, init_tx)?;
        match init_rx.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
        }
        Ok(Arc::new(Self {
            shared: Arc::new(RamPoolShared {
                tx_gate: Arc::new(tokio::sync::Mutex::new(())),
                sender: cmd_tx,
                persister: Mutex::new(None),
                batch_depth: AtomicUsize::new(0),
                dirty: AtomicBool::new(false),
                tainted: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                worker_join: Mutex::new(Some(join)),
            }),
        }))
    }

    /// Attach or clear the [`Vgdb1Persister`] callback invoked on dirty commits and batch finishes.
    pub fn set_persister(&self, persister: Option<Arc<dyn Vgdb1Persister>>) {
        let mut guard = self
            .shared
            .persister
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = persister;
    }

    fn persister(&self) -> Option<Arc<dyn Vgdb1Persister>> {
        self.shared
            .persister
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Round-trip the in-memory database once via `serialize(MAIN_DB)` -> `deserialize_read_exact`
    /// into a fresh `Connection::open_in_memory()` so subsequent `serialize()` calls use
    /// `SQLITE_SERIALIZE_NOCOPY` (`Data::Shared`) without unzeroized `OwnedData` copies.
    ///
    /// # Errors
    /// Returns [`StoreError`] if the pool is closed/tainted or serialization/deserialization fails.
    pub async fn roundtrip_for_nocopy(&self) -> Result<(), StoreError> {
        if self.is_tainted() {
            return Err(StoreError::Conflict);
        }
        if self.is_closed() {
            return Err(StoreError::Store);
        }
        let _gate = self.shared.tx_gate.lock().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::RoundtripNoCopy { reply: tx })
            .map_err(|_| StoreError::Store)?;
        rx.await.map_err(|_| StoreError::Store)?
    }

    /// Serialize the current in-memory SQLite database into a [`Zeroizing<Vec<u8>>`] buffer.
    ///
    /// # Errors
    /// Returns [`StoreError`] if the pool is closed, tainted, or serialization fails.
    pub async fn snapshot_bytes(&self) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        if self.is_tainted() {
            return Err(StoreError::Conflict);
        }
        if self.is_closed() {
            return Err(StoreError::Store);
        }
        let _gate = self.shared.tx_gate.lock().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::Snapshot { reply: tx })
            .map_err(|_| StoreError::Store)?;
        rx.await.map_err(|_| StoreError::Store)?
    }

    /// Serialize the current in-memory SQLite database along with `vault_local_unlock_slot` and
    /// `vault_local_factor_hint` rows.
    ///
    /// # Errors
    /// Returns [`StoreError`] if the pool is closed, tainted, or serialization fails.
    pub async fn snapshot_full(&self) -> Result<RamSnapshot, StoreError> {
        if self.is_tainted() {
            return Err(StoreError::Conflict);
        }
        if self.is_closed() {
            return Err(StoreError::Store);
        }
        let _gate = self.shared.tx_gate.lock().await;
        self.snapshot_full_locked().await
    }

    async fn snapshot_full_locked(&self) -> Result<RamSnapshot, StoreError> {
        if self.is_tainted() {
            return Err(StoreError::Conflict);
        }
        if self.is_closed() {
            return Err(StoreError::Store);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::SnapshotFull { reply: tx })
            .map_err(|_| StoreError::Store)?;
        rx.await.map_err(|_| StoreError::Store)?
    }

    /// Begin a scoped batch persistence guard (`batch_depth += 1`).
    ///
    /// # Errors
    /// Returns [`StoreError::Conflict`] if the pool is already tainted, or [`StoreError::Store`]
    /// if the pool is closed.
    pub fn begin_batch(self: &Arc<Self>) -> Result<BatchPersistGuard, StoreError> {
        if self.is_tainted() {
            return Err(StoreError::Conflict);
        }
        if self.is_closed() {
            return Err(StoreError::Store);
        }
        self.shared.batch_depth.fetch_add(1, Ordering::AcqRel);
        Ok(BatchPersistGuard {
            pool: Arc::clone(self),
            finished: false,
        })
    }

    /// Returns `true` if an abnormal batch drop or failed persistence tainted this pool.
    #[must_use]
    pub fn is_tainted(&self) -> bool {
        self.shared.tainted.load(Ordering::Acquire)
    }

    /// Returns `true` if [`Self::close_and_zeroize`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns `true` if uncommitted-to-disk batch writes are pending.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.shared.dirty.load(Ordering::Acquire)
    }

    /// Mark the pool tainted (`tainted = true`), rejecting subsequent writes/persists with
    /// [`StoreError::Conflict`].
    pub fn set_tainted(&self, tainted: bool) {
        self.shared.tainted.store(tainted, Ordering::Release);
    }

    /// Explicitly destroy the in-memory SQLite connection, clear any attached persister, and shut
    /// down the worker thread. Idempotent.
    pub fn close_and_zeroize(&self) {
        let was_closed = self.shared.closed.swap(true, Ordering::AcqRel);
        self.shared.tainted.store(true, Ordering::Release);
        {
            let mut p = self
                .shared
                .persister
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *p = None;
        }
        if !was_closed {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if self
                .shared
                .sender
                .send(RamCommand::CloseAndDestroy { ack: Some(ack_tx) })
                .is_ok()
            {
                let _ = ack_rx.recv_timeout(Duration::from_secs(2));
            }
        }
        if let Ok(mut join_guard) = self.shared.worker_join.try_lock()
            && let Some(handle) = join_guard.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

impl Pool for RamSqlitePool {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new()
            .with_transactions(true)
            .with_isolation_level(false)
            .with_read_only_transactions(false)
            .with_trusted_scripts(true)
    }

    fn dialect(&self) -> Option<Dialect> {
        Some(Dialect::Sqlite)
    }

    fn close(&self) {
        self.close_and_zeroize();
    }

    fn acquire_async(&self) -> DbFuture<'_, Box<dyn Session>> {
        Box::pin(async move {
            let session = acquire_ram_session(&self.shared).await?;
            Ok(Box::new(session) as Box<dyn Session>)
        })
    }
}

impl SqlitePool for RamSqlitePool {
    fn busy_timeout(&self) -> Duration {
        Duration::from_millis(RAM_BUSY_TIMEOUT_MS)
    }

    fn acquire_sqlite_async(&self) -> DbFuture<'_, Box<dyn ImmediateTransaction>> {
        Box::pin(async move {
            let session = acquire_ram_session(&self.shared).await?;
            Ok(Box::new(session) as Box<dyn ImmediateTransaction>)
        })
    }
}

async fn acquire_ram_session(shared: &Arc<RamPoolShared>) -> Result<RamSession, DbError> {
    if shared.closed.load(Ordering::Acquire) {
        return Err(DbError::new(ErrorKind::Connection));
    }
    let gate = Arc::clone(&shared.tx_gate).lock_owned().await;
    if shared.closed.load(Ordering::Acquire) {
        return Err(DbError::new(ErrorKind::Connection));
    }
    Ok(RamSession {
        shared: Arc::clone(shared),
        _gate: gate,
        in_transaction: false,
        invalidated: false,
    })
}

struct RamSession {
    shared: Arc<RamPoolShared>,
    _gate: tokio::sync::OwnedMutexGuard<()>,
    in_transaction: bool,
    invalidated: bool,
}

impl Drop for RamSession {
    fn drop(&mut self) {
        if self.in_transaction {
            let _ = self.shared.sender.send(RamCommand::RollbackFireAndForget);
        }
    }
}

impl RamSession {
    fn ensure_live(&self) -> Result<(), DbError> {
        if self.invalidated || self.shared.closed.load(Ordering::Acquire) {
            Err(DbError::new(ErrorKind::Connection))
        } else {
            Ok(())
        }
    }

    fn current_persister(&self) -> Option<Arc<dyn Vgdb1Persister>> {
        self.shared
            .persister
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn defer_persist(&self) -> bool {
        self.shared.batch_depth.load(Ordering::Acquire) > 0
    }

    async fn maybe_persist(&self, snapshot: Option<RamSnapshot>) -> Result<(), DbError> {
        let Some(snapshot) = snapshot else {
            return Ok(());
        };
        let Some(persister) = self.current_persister() else {
            return Ok(());
        };
        if self.shared.tainted.load(Ordering::Acquire) {
            return Err(DbError::new(ErrorKind::Constraint));
        }
        if let Err(err) = persister.persist_snapshot(snapshot).await {
            self.shared.tainted.store(true, Ordering::Release);
            return Err(map_store_error_to_db(err));
        }
        Ok(())
    }

    async fn dispatch_execute(
        &mut self,
        sql: String,
        parameters: Vec<Value>,
        mutating_ddl_or_pragma: bool,
        in_tx: bool,
    ) -> Result<u64, DbError> {
        self.ensure_live()?;
        let is_potential_write = mutating_ddl_or_pragma || is_dml_write_statement(&sql);
        if is_potential_write && self.shared.tainted.load(Ordering::Acquire) {
            return Err(DbError::new(ErrorKind::Constraint));
        }
        let defer = self.defer_persist();
        let persister = if !in_tx && !defer {
            self.current_persister()
        } else {
            None
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::Execute {
                sql,
                parameters,
                mutating_ddl_or_pragma,
                in_tx,
                defer_persist: defer,
                persister,
                reply: tx,
            })
            .map_err(|_| DbError::new(ErrorKind::Connection))?;
        let (changed, dirty_now, snapshot) = rx
            .await
            .map_err(|_| DbError::new(ErrorKind::WriteOutcomeUnknown))??;
        if !in_tx {
            if defer && dirty_now {
                self.shared.dirty.store(true, Ordering::Release);
            } else {
                self.maybe_persist(snapshot).await?;
            }
        }
        Ok(changed)
    }

    async fn dispatch_fetch(
        &mut self,
        sql: String,
        parameters: Vec<Value>,
        limit: RowLimit,
    ) -> Result<Vec<Row>, DbError> {
        self.ensure_live()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::Fetch {
                sql,
                parameters,
                limit,
                reply: tx,
            })
            .map_err(|_| DbError::new(ErrorKind::Connection))?;
        rx.await
            .map_err(|_| DbError::new(ErrorKind::WriteOutcomeUnknown))?
    }

    async fn dispatch_script(&mut self, sql: String, in_tx: bool) -> Result<(), DbError> {
        self.ensure_live()?;
        let mutating = script_has_mutating_ddl_or_dml(&sql);
        if mutating && self.shared.tainted.load(Ordering::Acquire) {
            return Err(DbError::new(ErrorKind::Constraint));
        }
        let defer = self.defer_persist();
        let persister = if !in_tx && !defer {
            self.current_persister()
        } else {
            None
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::Script {
                sql,
                mutating_ddl_or_pragma: mutating,
                in_tx,
                defer_persist: defer,
                persister,
                reply: tx,
            })
            .map_err(|_| DbError::new(ErrorKind::Connection))?;
        let (dirty_now, snapshot) = rx
            .await
            .map_err(|_| DbError::new(ErrorKind::WriteOutcomeUnknown))??;
        if !in_tx {
            if defer && dirty_now {
                self.shared.dirty.store(true, Ordering::Release);
            } else {
                self.maybe_persist(snapshot).await?;
            }
        }
        Ok(())
    }

    async fn begin_inner(&mut self, immediate: bool) -> Result<(), DbError> {
        self.ensure_live()?;
        if immediate && self.shared.tainted.load(Ordering::Acquire) {
            return Err(DbError::new(ErrorKind::Constraint));
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::Begin {
                immediate,
                reply: tx,
            })
            .map_err(|_| DbError::new(ErrorKind::Connection))?;
        rx.await
            .map_err(|_| DbError::new(ErrorKind::Connection))??;
        self.in_transaction = true;
        Ok(())
    }

    async fn commit_inner(&mut self) -> Result<(), DbError> {
        self.ensure_live()?;
        let defer = self.defer_persist();
        let persister = if defer {
            None
        } else {
            self.current_persister()
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::Commit {
                defer_persist: defer,
                persister,
                reply: tx,
            })
            .map_err(|_| DbError::new(ErrorKind::CommitOutcomeUnknown))?;
        let res = rx
            .await
            .map_err(|_| DbError::new(ErrorKind::CommitOutcomeUnknown))?;
        self.in_transaction = false;
        let (tx_dirty, snapshot) = match res {
            Ok(pair) => pair,
            Err(e) => {
                self.invalidated = true;
                return Err(e);
            }
        };
        if defer && tx_dirty {
            self.shared.dirty.store(true, Ordering::Release);
            return Ok(());
        }
        if let Err(e) = self.maybe_persist(snapshot).await {
            self.invalidated = true;
            return Err(e);
        }
        Ok(())
    }

    async fn rollback_inner(&mut self) -> Result<(), DbError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.shared
            .sender
            .send(RamCommand::Rollback { reply: tx })
            .map_err(|_| DbError::new(ErrorKind::Connection))?;
        let res = rx.await.map_err(|_| DbError::new(ErrorKind::Connection))?;
        self.in_transaction = false;
        if res.is_err() {
            self.invalidated = true;
        }
        res
    }
}

impl Session for RamSession {
    fn supports_schema_session_invalidation(&self) -> bool {
        true
    }

    fn invalidate_schema_session(&mut self) {
        self.invalidated = true;
    }

    fn preflight_trusted_script(&self, sql: &str) -> Result<(), DbError> {
        preflight_ram_script(sql)
    }

    fn dialect(&self) -> Option<Dialect> {
        Some(Dialect::Sqlite)
    }

    fn execute_async<'a>(
        &'a mut self,
        sql: &'a str,
        mut options: QueryOptions,
    ) -> DbFuture<'a, u64> {
        Box::pin(async move {
            prepare_execute(&mut options)?;
            let (sql_owned, params) = prepare_statement(&options, sql, false)?;
            let mutating = is_mutating_ddl_or_pragma(&sql_owned);
            let res = self
                .dispatch_execute(sql_owned, params, mutating, false)
                .await;
            if res.is_err() {
                self.invalidated = true;
            }
            res
        })
    }

    fn fetch_async<'a>(
        &'a mut self,
        sql: &'a str,
        mut options: QueryOptions,
    ) -> DbFuture<'a, Box<dyn Reader + 'a>> {
        Box::pin(async move {
            let limit = prepare_fetch(&mut options)?;
            let (sql_owned, params) = prepare_statement(&options, sql, false)?;
            match self.dispatch_fetch(sql_owned, params, limit).await {
                Ok(rows) => Ok(Box::new(AsyncBufferedReader::new(rows)) as Box<dyn Reader + 'a>),
                Err(e) => {
                    self.invalidated = true;
                    Err(e)
                }
            }
        })
    }

    fn execute_trusted_script_async<'a>(
        &'a mut self,
        sql: &'a str,
        mut options: QueryOptions,
    ) -> DbFuture<'a, ()> {
        Box::pin(async move {
            prepare_script(&mut options)?;
            preflight_ram_script(sql)?;
            let res = self.dispatch_script(sql.to_owned(), false).await;
            if res.is_err() {
                self.invalidated = true;
            }
            res
        })
    }

    fn begin_async<'a>(
        &'a mut self,
        options: TxOptions,
    ) -> DbFuture<'a, Box<dyn Transaction<'a> + 'a>> {
        Box::pin(async move {
            if options.isolation.is_some() || options.read_only == Some(true) {
                return Err(DbError::new(ErrorKind::Unsupported));
            }
            self.begin_inner(false).await?;
            Ok(Box::new(RamTransaction {
                session: self,
                done: false,
            }) as Box<dyn Transaction<'a> + 'a>)
        })
    }
}

impl ImmediateTransaction for RamSession {
    fn begin_immediate_async<'a>(&'a mut self) -> DbFuture<'a, Box<dyn Transaction<'a> + 'a>> {
        Box::pin(async move {
            self.begin_inner(true).await?;
            Ok(Box::new(RamTransaction {
                session: self,
                done: false,
            }) as Box<dyn Transaction<'a> + 'a>)
        })
    }
}

struct RamTransaction<'session> {
    session: &'session mut RamSession,
    done: bool,
}

impl Drop for RamTransaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.session.in_transaction = false;
            self.session.invalidated = true;
            let _ = self
                .session
                .shared
                .sender
                .send(RamCommand::RollbackFireAndForget);
        }
    }
}

impl<'session> Transaction<'session> for RamTransaction<'session> {
    fn preflight_trusted_script(&self, sql: &str) -> Result<(), DbError> {
        preflight_ram_script(sql)
    }

    fn dialect(&self) -> Option<Dialect> {
        Some(Dialect::Sqlite)
    }

    fn poison(&mut self) {
        self.session.invalidated = true;
    }

    fn execute_async<'a>(
        &'a mut self,
        sql: &'a str,
        mut options: QueryOptions,
    ) -> DbFuture<'a, u64> {
        Box::pin(async move {
            prepare_execute(&mut options)?;
            let (sql_owned, params) = prepare_statement(&options, sql, true)?;
            let mutating = is_mutating_ddl_or_pragma(&sql_owned);
            let res = self
                .session
                .dispatch_execute(sql_owned, params, mutating, true)
                .await;
            if res.is_err() {
                self.session.invalidated = true;
            }
            res
        })
    }

    fn fetch_async<'a>(
        &'a mut self,
        sql: &'a str,
        mut options: QueryOptions,
    ) -> DbFuture<'a, Box<dyn Reader + 'a>> {
        Box::pin(async move {
            let limit = prepare_fetch(&mut options)?;
            let (sql_owned, params) = prepare_statement(&options, sql, true)?;
            match self.session.dispatch_fetch(sql_owned, params, limit).await {
                Ok(rows) => Ok(Box::new(AsyncBufferedReader::new(rows)) as Box<dyn Reader + 'a>),
                Err(e) => {
                    self.session.invalidated = true;
                    Err(e)
                }
            }
        })
    }

    fn execute_trusted_script_async<'a>(
        &'a mut self,
        sql: &'a str,
        mut options: QueryOptions,
    ) -> DbFuture<'a, ()> {
        Box::pin(async move {
            prepare_script(&mut options)?;
            preflight_ram_script(sql)?;
            let res = self.session.dispatch_script(sql.to_owned(), true).await;
            if res.is_err() {
                self.session.invalidated = true;
            }
            res
        })
    }

    fn commit_async(self: Box<Self>) -> DbFuture<'session, ()> {
        Box::pin(async move {
            let mut this = *self;
            let res = this.session.commit_inner().await;
            this.done = true;
            res
        })
    }

    fn rollback_async(self: Box<Self>) -> DbFuture<'session, ()> {
        Box::pin(async move {
            let mut this = *self;
            let res = this.session.rollback_inner().await;
            this.done = true;
            res
        })
    }
}

fn spawn_ram_worker(
    initial_bytes: Option<Zeroizing<Vec<u8>>>,
    cmd_rx: mpsc::Receiver<RamCommand>,
    init_tx: tokio::sync::oneshot::Sender<Result<(), OpenError>>,
) -> Result<JoinHandle<()>, OpenError> {
    thread::Builder::new()
        .name("vgdb-ram-sqlite".to_owned())
        .spawn(move || ram_worker_loop(initial_bytes, &cmd_rx, init_tx))
        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))
}

struct WorkerState {
    conn: Option<Connection>,
    last_total_changes: u64,
    tx_wrote_ddl: bool,
    initialized: bool,
}

fn init_fresh_connection() -> Result<Connection, OpenError> {
    let conn =
        Connection::open_in_memory().map_err(|e| OpenError::Database(map_sqlite_error(&e)))?;
    apply_and_verify_ram_pragmas(&conn, true)?;
    Ok(conn)
}

fn init_deserialized_connection(bytes: Zeroizing<Vec<u8>>) -> Result<Connection, OpenError> {
    let mut conn =
        Connection::open_in_memory().map_err(|e| OpenError::Database(map_sqlite_error(&e)))?;
    let len = bytes.len();
    conn.deserialize_read_exact(MAIN_DB, Cursor::new(bytes.as_slice()), len, false)
        .map_err(|e| OpenError::Database(map_sqlite_error(&e)))?;
    drop(bytes);
    apply_and_verify_ram_pragmas(&conn, false)?;
    Ok(conn)
}

fn apply_and_verify_ram_pragmas(conn: &Connection, set_page_size: bool) -> Result<(), OpenError> {
    if set_page_size {
        conn.execute_batch("PRAGMA page_size = 4096;")
            .map_err(|e| OpenError::Database(map_sqlite_error(&e)))?;
    }
    conn.execute_batch(
        "PRAGMA temp_store = MEMORY;
         PRAGMA journal_mode = MEMORY;
         PRAGMA mmap_size = 0;
         PRAGMA max_page_count = 65536;
         PRAGMA foreign_keys = ON;
         PRAGMA recursive_triggers = ON;
         PRAGMA secure_delete = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(|e| OpenError::Database(map_sqlite_error(&e)))?;
    verify_ram_pragmas_on_conn(conn).map_err(OpenError::Database)
}

#[allow(clippy::too_many_lines)]
fn ram_worker_loop(
    initial_bytes: Option<Zeroizing<Vec<u8>>>,
    cmd_rx: &mpsc::Receiver<RamCommand>,
    init_tx: tokio::sync::oneshot::Sender<Result<(), OpenError>>,
) {
    let init_res = match initial_bytes {
        Some(bytes) => init_deserialized_connection(bytes),
        None => init_fresh_connection(),
    };
    let conn = match init_res {
        Ok(c) => {
            let _ = init_tx.send(Ok(()));
            c
        }
        Err(e) => {
            let _ = init_tx.send(Err(e));
            return;
        }
    };

    let last_changes = conn.total_changes();
    let mut state = WorkerState {
        conn: Some(conn),
        last_total_changes: last_changes,
        tx_wrote_ddl: false,
        initialized: true,
    };

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            RamCommand::CloseAndDestroy { ack } => {
                state.conn = None;
                if let Some(a) = ack {
                    let _ = a.send(());
                }
                break;
            }
            RamCommand::Execute {
                sql,
                parameters,
                mutating_ddl_or_pragma,
                in_tx,
                defer_persist,
                persister,
                reply,
            } => {
                let res = handle_worker_execute(
                    &mut state,
                    &sql,
                    &parameters,
                    mutating_ddl_or_pragma,
                    in_tx,
                    defer_persist,
                    persister.as_deref(),
                );
                let _ = reply.send(res);
            }
            RamCommand::Fetch {
                sql,
                parameters,
                limit,
                reply,
            } => {
                let res = handle_worker_fetch(&state, &sql, &parameters, limit);
                let _ = reply.send(res);
            }
            RamCommand::Script {
                sql,
                mutating_ddl_or_pragma,
                in_tx,
                defer_persist,
                persister,
                reply,
            } => {
                let res = handle_worker_script(
                    &mut state,
                    &sql,
                    mutating_ddl_or_pragma,
                    in_tx,
                    defer_persist,
                    persister.as_deref(),
                );
                let _ = reply.send(res);
            }
            RamCommand::Begin { immediate, reply } => {
                let res = handle_worker_begin(&mut state, immediate);
                let _ = reply.send(res);
            }
            RamCommand::Commit {
                defer_persist,
                persister,
                reply,
            } => {
                let res = handle_worker_commit(&mut state, defer_persist, persister.as_deref());
                let _ = reply.send(res);
            }
            RamCommand::Rollback { reply } => {
                let res = handle_worker_rollback(&mut state);
                let _ = reply.send(res);
            }
            RamCommand::RollbackFireAndForget => {
                let _ = handle_worker_rollback(&mut state);
            }
            RamCommand::Snapshot { reply } => {
                let res = state
                    .conn
                    .as_mut()
                    .ok_or(StoreError::Store)
                    .and_then(serialize_conn_zeroizing);
                let _ = reply.send(res);
            }
            RamCommand::SnapshotFull { reply } => {
                let res = state
                    .conn
                    .as_mut()
                    .ok_or(StoreError::Store)
                    .and_then(build_full_snapshot);
                let _ = reply.send(res);
            }
            RamCommand::RoundtripNoCopy { reply } => {
                let res = handle_worker_roundtrip(&mut state);
                let _ = reply.send(res);
            }
        }
    }
}

fn handle_worker_roundtrip(state: &mut WorkerState) -> Result<(), StoreError> {
    let mut old_conn = state.conn.take().ok_or(StoreError::Store)?;
    let bytes = serialize_conn_zeroizing(&mut old_conn)?;
    drop(old_conn);
    let new_conn = init_deserialized_connection(bytes).map_err(|_| StoreError::Corrupt)?;
    state.last_total_changes = new_conn.total_changes();
    state.tx_wrote_ddl = false;
    state.conn = Some(new_conn);
    Ok(())
}

fn handle_worker_execute(
    state: &mut WorkerState,
    sql: &str,
    parameters: &[Value],
    mutating_ddl_or_pragma: bool,
    in_tx: bool,
    defer_persist: bool,
    persister: Option<&dyn Vgdb1Persister>,
) -> Result<(u64, bool, Option<RamSnapshot>), DbError> {
    if state.initialized {
        check_post_init_ram_sql(sql)?;
    }
    let conn = state
        .conn
        .as_mut()
        .ok_or_else(|| DbError::new(ErrorKind::Connection))?;
    let changed = if parameters.is_empty() && is_busy_timeout_assignment(sql) {
        conn.execute_batch(sql).map_err(|e| map_write_error(&e))?;
        0
    } else {
        let mut stmt = conn.prepare_cached(sql).map_err(|e| map_write_error(&e))?;
        bind_parameters(&mut stmt, parameters)?;
        let n = stmt.raw_execute().map_err(|e| map_write_error(&e))?;
        u64::try_from(n).map_err(|_| DbError::new(ErrorKind::Overflow))?
    };

    if in_tx {
        state.tx_wrote_ddl |= mutating_ddl_or_pragma;
        return Ok((changed, false, None));
    }

    let dirty_now = (conn.total_changes() != state.last_total_changes) || mutating_ddl_or_pragma;
    state.last_total_changes = conn.total_changes();
    if !dirty_now {
        return Ok((changed, false, None));
    }
    if defer_persist || persister.is_none() {
        return Ok((changed, true, None));
    }
    let snapshot = build_full_snapshot(conn).map_err(map_store_error_to_db)?;
    if let Some(p) = persister {
        p.validate_pre_commit(&snapshot.slots, &snapshot.hints)
            .map_err(map_store_error_to_db)?;
    }
    Ok((changed, true, Some(snapshot)))
}

fn handle_worker_fetch(
    state: &WorkerState,
    sql: &str,
    parameters: &[Value],
    limit: RowLimit,
) -> Result<Vec<Row>, DbError> {
    if state.initialized {
        check_post_init_ram_sql(sql)?;
    }
    let conn = state
        .conn
        .as_ref()
        .ok_or_else(|| DbError::new(ErrorKind::Connection))?;
    let mut stmt = conn.prepare_cached(sql).map_err(|e| map_write_error(&e))?;
    bind_parameters(&mut stmt, parameters)?;
    let columns: Vec<(String, DbType)> = stmt
        .columns()
        .map(|col| (col.name().to_owned(), null_type(col.decl_type())))
        .collect();
    let column_name_bytes = columns
        .iter()
        .try_fold(0usize, |total, (name, _)| total.checked_add(name.len()))
        .ok_or_else(|| DbError::new(ErrorKind::Overflow))?;

    let mut rows = stmt.raw_query();
    let mut result = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = rows.next().map_err(|e| map_write_error(&e))? {
        if result.len() == limit.rows() {
            return Err(DbError::new(ErrorKind::Overflow));
        }
        result.push(materialize_row(
            row,
            &columns,
            column_name_bytes,
            &mut bytes,
            limit.bytes(),
        )?);
    }
    Ok(result)
}

fn handle_worker_script(
    state: &mut WorkerState,
    sql: &str,
    mutating_ddl_or_pragma: bool,
    in_tx: bool,
    defer_persist: bool,
    persister: Option<&dyn Vgdb1Persister>,
) -> Result<(bool, Option<RamSnapshot>), DbError> {
    if state.initialized {
        check_post_init_ram_sql(sql)?;
    }
    let conn = state
        .conn
        .as_mut()
        .ok_or_else(|| DbError::new(ErrorKind::Connection))?;
    {
        let mut batch = Batch::new(conn, sql);
        while let Some(mut stmt) = batch
            .next()
            .map_err(|_| DbError::new(ErrorKind::WriteOutcomeUnknown))?
        {
            stmt.raw_query()
                .next()
                .map_err(|_| DbError::new(ErrorKind::WriteOutcomeUnknown))?;
        }
    }

    if in_tx {
        state.tx_wrote_ddl |= mutating_ddl_or_pragma;
        return Ok((false, None));
    }

    let dirty_now = (conn.total_changes() != state.last_total_changes) || mutating_ddl_or_pragma;
    state.last_total_changes = conn.total_changes();
    if !dirty_now {
        return Ok((false, None));
    }
    if defer_persist || persister.is_none() {
        return Ok((true, None));
    }
    let snapshot = build_full_snapshot(conn).map_err(map_store_error_to_db)?;
    if let Some(p) = persister {
        p.validate_pre_commit(&snapshot.slots, &snapshot.hints)
            .map_err(map_store_error_to_db)?;
    }
    Ok((true, Some(snapshot)))
}

fn handle_worker_begin(state: &mut WorkerState, immediate: bool) -> Result<(), DbError> {
    let conn = state
        .conn
        .as_ref()
        .ok_or_else(|| DbError::new(ErrorKind::Connection))?;
    let sql = if immediate {
        "BEGIN IMMEDIATE"
    } else {
        "BEGIN"
    };
    conn.execute_batch(sql).map_err(|e| map_sqlite_error(&e))?;
    state.last_total_changes = conn.total_changes();
    state.tx_wrote_ddl = false;
    Ok(())
}

fn handle_worker_commit(
    state: &mut WorkerState,
    defer_persist: bool,
    persister: Option<&dyn Vgdb1Persister>,
) -> Result<(bool, Option<RamSnapshot>), DbError> {
    let conn = state
        .conn
        .as_mut()
        .ok_or_else(|| DbError::new(ErrorKind::Connection))?;
    let tx_dirty = (conn.total_changes() != state.last_total_changes) || state.tx_wrote_ddl;

    if tx_dirty
        && !defer_persist
        && let Some(p) = persister
    {
        // Validate slot/header bounds BEFORE committing SQLite transaction so oversized
        // slot/hint mutations roll back cleanly without mutating in-memory DB state.
        let (slots, hints) = match read_slots_and_hints(conn) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                state.last_total_changes = conn.total_changes();
                state.tx_wrote_ddl = false;
                return Err(map_store_error_to_db(e));
            }
        };
        if let Err(e) = p.validate_pre_commit(&slots, &hints) {
            let _ = conn.execute_batch("ROLLBACK");
            state.last_total_changes = conn.total_changes();
            state.tx_wrote_ddl = false;
            return Err(map_store_error_to_db(e));
        }
    }

    conn.execute_batch("COMMIT")
        .map_err(|_| DbError::new(ErrorKind::CommitOutcomeUnknown))?;
    state.last_total_changes = conn.total_changes();
    state.tx_wrote_ddl = false;

    if !tx_dirty {
        return Ok((false, None));
    }
    if defer_persist || persister.is_none() {
        return Ok((true, None));
    }
    let snapshot = build_full_snapshot(conn).map_err(map_store_error_to_db)?;
    Ok((true, Some(snapshot)))
}

fn handle_worker_rollback(state: &mut WorkerState) -> Result<(), DbError> {
    let Some(conn) = state.conn.as_ref() else {
        state.tx_wrote_ddl = false;
        return Err(DbError::new(ErrorKind::Connection));
    };
    let res = conn
        .execute_batch("ROLLBACK")
        .map_err(|_| DbError::new(ErrorKind::Connection));
    state.last_total_changes = conn.total_changes();
    state.tx_wrote_ddl = false;
    res
}

fn serialize_conn_zeroizing(conn: &mut Connection) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let data = conn.serialize(MAIN_DB).map_err(|_| StoreError::Store)?;
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    out.extend_from_slice(&data);
    drop(data);
    if out.len() < 100 || out.len() > MAX_RAM_SQLITE_BYTES {
        return Err(StoreError::Corrupt);
    }
    Ok(out)
}

fn read_slots_and_hints(
    conn: &Connection,
) -> Result<(Vec<VaultLocalUnlockSlot>, Vec<VaultLocalFactorHint>), StoreError> {
    if !snapshot_table_exists(conn, "vault_local_unlock_slot")? {
        return Ok((Vec::new(), Vec::new()));
    }

    let slot_rows = fetch_rusqlite_rows(
        conn,
        &Select::from_table("vault_local_unlock_slot")
            .select_all()
            .order_asc("created_at")
            .order_asc("id"),
        RowLimit::new(256, 4 * 1024 * 1024).map_err(|_| StoreError::Store)?,
    )?;
    let slots = slot_rows
        .iter()
        .map(row_to_local_unlock_slot)
        .collect::<Result<Vec<_>, _>>()?;

    if !snapshot_table_exists(conn, "vault_local_factor_hint")? {
        return Ok((slots, Vec::new()));
    }

    let hint_rows = fetch_rusqlite_rows(
        conn,
        &Select::from_table("vault_local_factor_hint")
            .select_all()
            .order_asc("slot_id")
            .order_asc("factor_idx"),
        RowLimit::new(1024, 2 * 1024 * 1024).map_err(|_| StoreError::Store)?,
    )?;
    let hints = hint_rows
        .iter()
        .map(row_to_local_factor_hint)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((slots, hints))
}

fn build_full_snapshot(conn: &mut Connection) -> Result<RamSnapshot, StoreError> {
    let sqlite_bytes = serialize_conn_zeroizing(conn)?;
    let (slots, hints) = read_slots_and_hints(conn)?;
    Ok(RamSnapshot {
        sqlite_bytes,
        slots,
        hints,
    })
}

fn fetch_rusqlite_rows(
    conn: &Connection,
    query: &Select,
    limit: RowLimit,
) -> Result<Vec<Row>, StoreError> {
    let built = query
        .render(Dialect::Sqlite)
        .map_err(|_| StoreError::Store)?;
    if !built.parameters().is_empty() {
        return Err(StoreError::Invalid);
    }
    query_rusqlite_rows(conn, built.sql(), &[], limit)
}

fn snapshot_table_exists(conn: &Connection, name: &str) -> Result<bool, StoreError> {
    let built = Select::from_table("sqlite_master")
        .select_expr(Expr::count_all())
        .where_eq("type", "table")
        .where_eq("name", name)
        .render(Dialect::Sqlite)
        .map_err(|_| StoreError::Store)?;
    // The synchronous snapshot path owns rusqlite directly, not a DBAPI session.
    let count: i64 = conn
        .query_row(built.sql(), ["table", name], |row| row.get(0))
        .map_err(|_| StoreError::Store)?;
    Ok(count != 0)
}

pub(crate) fn query_rusqlite_rows(
    conn: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
    limit: RowLimit,
) -> Result<Vec<Row>, StoreError> {
    let mut stmt = conn.prepare_cached(sql).map_err(|_| StoreError::Store)?;
    let columns: Vec<(String, DbType)> = stmt
        .columns()
        .map(|col| (col.name().to_owned(), null_type(col.decl_type())))
        .collect();
    let column_name_bytes = columns
        .iter()
        .try_fold(0usize, |total, (name, _)| total.checked_add(name.len()))
        .ok_or(StoreError::Store)?;
    let mut rows = stmt.query(params).map_err(|_| StoreError::Store)?;
    let mut result = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = rows.next().map_err(|_| StoreError::Store)? {
        if result.len() == limit.rows() {
            return Err(StoreError::Corrupt);
        }
        result.push(
            materialize_row(row, &columns, column_name_bytes, &mut bytes, limit.bytes())
                .map_err(|_| StoreError::Store)?,
        );
    }
    Ok(result)
}

fn map_store_error_to_db(err: StoreError) -> DbError {
    match err {
        StoreError::Conflict => DbError::new(ErrorKind::Constraint),
        StoreError::NotFound => DbError::new(ErrorKind::NoRows),
        StoreError::Invalid | StoreError::Refused | StoreError::PolicyViolation => {
            DbError::new(ErrorKind::InvalidArgument)
        }
        StoreError::Unsupported => DbError::new(ErrorKind::Unsupported),
        _ => DbError::new(ErrorKind::Connection),
    }
}

fn check_sql(sql: &str) -> Result<(), DbError> {
    if sql.as_bytes().contains(&0) {
        Err(DbError::new(ErrorKind::InvalidArgument))
    } else {
        Ok(())
    }
}

fn preflight_ram_script(sql: &str) -> Result<(), DbError> {
    check_sql(sql)?;
    if sql.trim().is_empty() || sql.len() > MAX_RAM_SQLITE_BYTES {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    neotales_dbapi::trusted_sql::preflight(sql, Dialect::Sqlite)?;
    check_post_init_ram_sql(sql)
}

fn prepare_execute(options: &mut QueryOptions) -> Result<(), DbError> {
    options.prepare_execute_provider(PoolDefaults::default())?;
    check_timeout(options.provider_execute_options())
}

fn prepare_fetch(options: &mut QueryOptions) -> Result<RowLimit, DbError> {
    let limit = options.prepare_provider(PoolDefaults::default())?;
    check_timeout(options.provider_execute_options())?;
    Ok(limit)
}

fn prepare_script(options: &mut QueryOptions) -> Result<(), DbError> {
    options.prepare_script_provider(PoolDefaults::default())?;
    check_timeout(options.provider_execute_options())
}

fn check_timeout(options: ExecuteOptions) -> Result<(), DbError> {
    if options.timeout_ms.is_some() {
        Err(DbError::new(ErrorKind::Unsupported))
    } else {
        Ok(())
    }
}

fn prepare_statement(
    options: &QueryOptions,
    sql: &str,
    transaction_statement: bool,
) -> Result<(String, Vec<Value>), DbError> {
    check_sql(sql)?;
    check_one_statement(sql)?;
    check_post_init_ram_sql(sql)?;
    if !transaction_statement {
        check_not_transaction_control(sql)?;
    }
    Ok((
        sql.to_owned(),
        options
            .parameters
            .iter()
            .map(|p| p.value().clone())
            .collect(),
    ))
}

fn check_one_statement(sql: &str) -> Result<(), DbError> {
    #[derive(Clone, Copy)]
    enum State {
        Normal,
        Single,
        Double,
        Backtick,
        Bracket,
        LineComment,
        BlockComment,
    }

    let bytes = sql.as_bytes();
    let mut state = State::Normal;
    let mut index = 0;
    let mut has_code = false;
    let mut terminated = false;
    while index < bytes.len() {
        let byte = bytes[index];
        match state {
            State::Normal => match byte {
                b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' => {}
                b'-' if bytes.get(index + 1) == Some(&b'-') => {
                    state = State::LineComment;
                    index += 1;
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    state = State::BlockComment;
                    index += 1;
                }
                b';' => {
                    if !terminated {
                        if !has_code {
                            return Err(DbError::new(ErrorKind::InvalidArgument));
                        }
                        terminated = true;
                    }
                }
                b'\'' | b'"' | b'`' | b'[' => {
                    if terminated {
                        return Err(DbError::new(ErrorKind::InvalidArgument));
                    }
                    has_code = true;
                    state = match byte {
                        b'\'' => State::Single,
                        b'"' => State::Double,
                        b'`' => State::Backtick,
                        _ => State::Bracket,
                    };
                }
                _ => {
                    if terminated {
                        return Err(DbError::new(ErrorKind::InvalidArgument));
                    }
                    has_code = true;
                }
            },
            State::Single if byte == b'\'' => {
                if bytes.get(index + 1) == Some(&b'\'') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Double if byte == b'"' => {
                if bytes.get(index + 1) == Some(&b'"') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Backtick if byte == b'`' => {
                if bytes.get(index + 1) == Some(&b'`') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Bracket if byte == b']' => state = State::Normal,
            State::LineComment if byte == b'\n' => state = State::Normal,
            State::BlockComment if byte == b'*' && bytes.get(index + 1) == Some(&b'/') => {
                state = State::Normal;
                index += 1;
            }
            _ => {}
        }
        index += 1;
    }
    if !matches!(state, State::Normal | State::LineComment) || !has_code {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    Ok(())
}

fn leading_command_and_rest(sql: &str) -> Option<(&[u8], &str)> {
    let bytes = sql.as_bytes();
    let mut index = 0;
    loop {
        while bytes
            .get(index)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c'))
        {
            index += 1;
        }
        if bytes.get(index..index + 2) == Some(b"--") {
            index += 2;
            while bytes.get(index).is_some_and(|b| *b != b'\n') {
                index += 1;
            }
            continue;
        }
        if bytes.get(index..index + 2) == Some(b"/*") {
            index += 2;
            while index + 1 < bytes.len() && bytes.get(index..index + 2) != Some(b"*/") {
                index += 1;
            }
            if index + 1 >= bytes.len() {
                return None;
            }
            index += 2;
            continue;
        }
        break;
    }
    if !bytes.get(index).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let start = index;
    while bytes
        .get(index)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        index += 1;
    }
    Some((&bytes[start..index], &sql[index..]))
}

fn check_not_transaction_control(sql: &str) -> Result<(), DbError> {
    let Some((token, _)) = leading_command_and_rest(sql) else {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    };
    if token.eq_ignore_ascii_case(b"BEGIN")
        || token.eq_ignore_ascii_case(b"COMMIT")
        || token.eq_ignore_ascii_case(b"END")
        || token.eq_ignore_ascii_case(b"ROLLBACK")
        || token.eq_ignore_ascii_case(b"SAVEPOINT")
        || token.eq_ignore_ascii_case(b"RELEASE")
    {
        Err(DbError::new(ErrorKind::InvalidArgument))
    } else {
        Ok(())
    }
}

const PROTECTED_RAM_PRAGMAS: &[&str] = &[
    "temp_store",
    "journal_mode",
    "mmap_size",
    "secure_delete",
    "page_size",
    "max_page_count",
    "foreign_keys",
    "recursive_triggers",
];

fn check_post_init_ram_sql(sql: &str) -> Result<(), DbError> {
    for stmt in split_top_level_statements(sql) {
        let Some((token, rest)) = leading_command_and_rest(stmt) else {
            continue;
        };
        if token.eq_ignore_ascii_case(b"ATTACH") || token.eq_ignore_ascii_case(b"DETACH") {
            return Err(DbError::new(ErrorKind::Unsupported));
        }
        if token.eq_ignore_ascii_case(b"PRAGMA") {
            check_protected_pragma_mutation(rest)?;
        }
    }
    Ok(())
}

fn split_top_level_statements(sql: &str) -> Vec<&str> {
    #[derive(Clone, Copy)]
    enum State {
        Normal,
        Single,
        Double,
        Backtick,
        Bracket,
        LineComment,
        BlockComment,
    }

    let bytes = sql.as_bytes();
    let mut state = State::Normal;
    let mut start = 0usize;
    let mut index = 0usize;
    let mut out = Vec::new();
    while index < bytes.len() {
        let byte = bytes[index];
        match state {
            State::Normal => match byte {
                b'-' if bytes.get(index + 1) == Some(&b'-') => {
                    state = State::LineComment;
                    index += 1;
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    state = State::BlockComment;
                    index += 1;
                }
                b'\'' => state = State::Single,
                b'"' => state = State::Double,
                b'`' => state = State::Backtick,
                b'[' => state = State::Bracket,
                b';' => {
                    out.push(&sql[start..index]);
                    start = index + 1;
                }
                _ => {}
            },
            State::Single if byte == b'\'' => {
                if bytes.get(index + 1) == Some(&b'\'') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Double if byte == b'"' => {
                if bytes.get(index + 1) == Some(&b'"') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Backtick if byte == b'`' => {
                if bytes.get(index + 1) == Some(&b'`') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Bracket if byte == b']' => state = State::Normal,
            State::LineComment if byte == b'\n' => state = State::Normal,
            State::BlockComment if byte == b'*' && bytes.get(index + 1) == Some(&b'/') => {
                state = State::Normal;
                index += 1;
            }
            _ => {}
        }
        index += 1;
    }
    if start < sql.len() {
        out.push(&sql[start..]);
    }
    out
}

fn skip_ws_and_comments(bytes: &[u8], index: &mut usize) -> bool {
    loop {
        while bytes
            .get(*index)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c'))
        {
            *index += 1;
        }
        if bytes.get(*index..*index + 2) == Some(b"--") {
            *index += 2;
            while bytes.get(*index).is_some_and(|b| *b != b'\n') {
                *index += 1;
            }
            continue;
        }
        if bytes.get(*index..*index + 2) == Some(b"/*") {
            *index += 2;
            while *index + 1 < bytes.len() && bytes.get(*index..*index + 2) != Some(b"*/") {
                *index += 1;
            }
            if *index + 1 >= bytes.len() {
                return false;
            }
            *index += 2;
            continue;
        }
        return true;
    }
}

fn read_sql_ident(rest: &str, index: &mut usize) -> Option<String> {
    let bytes = rest.as_bytes();
    let first = *bytes.get(*index)?;
    match first {
        b'"' | b'`' => {
            let quote = first;
            *index += 1;
            let mut out = String::new();
            while *index < bytes.len() {
                let b = bytes[*index];
                if b == quote {
                    if bytes.get(*index + 1) == Some(&quote) {
                        out.push(quote as char);
                        *index += 2;
                        continue;
                    }
                    *index += 1;
                    return Some(out);
                }
                let ch = rest[*index..].chars().next()?;
                out.push(ch);
                *index += ch.len_utf8();
            }
            None
        }
        b'[' => {
            *index += 1;
            let start = *index;
            while *index < bytes.len() && bytes[*index] != b']' {
                *index += 1;
            }
            if *index >= bytes.len() {
                return None;
            }
            let name = rest[start..*index].to_owned();
            *index += 1;
            Some(name)
        }
        b if b.is_ascii_alphabetic() || b == b'_' => {
            let start = *index;
            while bytes
                .get(*index)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                *index += 1;
            }
            Some(rest[start..*index].to_owned())
        }
        _ => None,
    }
}

fn check_protected_pragma_mutation(rest: &str) -> Result<(), DbError> {
    let bytes = rest.as_bytes();
    let mut index = 0usize;
    if !skip_ws_and_comments(bytes, &mut index) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    let Some(mut pragma_name) = read_sql_ident(rest, &mut index) else {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    };
    if !skip_ws_and_comments(bytes, &mut index) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        if !skip_ws_and_comments(bytes, &mut index) {
            return Err(DbError::new(ErrorKind::InvalidArgument));
        }
        let Some(name) = read_sql_ident(rest, &mut index) else {
            return Err(DbError::new(ErrorKind::InvalidArgument));
        };
        pragma_name = name;
        if !skip_ws_and_comments(bytes, &mut index) {
            return Err(DbError::new(ErrorKind::InvalidArgument));
        }
    }

    let lower = pragma_name.to_ascii_lowercase();
    if !PROTECTED_RAM_PRAGMAS.contains(&lower.as_str()) {
        return Ok(());
    }

    match bytes.get(index) {
        None | Some(&b';') => Ok(()),
        Some(&b'=') => Err(DbError::new(ErrorKind::Unsupported)),
        Some(&b'(') => {
            index += 1;
            if !skip_ws_and_comments(bytes, &mut index) {
                return Err(DbError::new(ErrorKind::InvalidArgument));
            }
            if bytes.get(index) != Some(&b')') {
                return Err(DbError::new(ErrorKind::Unsupported));
            }
            index += 1;
            if !skip_ws_and_comments(bytes, &mut index) {
                return Err(DbError::new(ErrorKind::InvalidArgument));
            }
            if matches!(bytes.get(index), None | Some(&b';')) {
                Ok(())
            } else {
                Err(DbError::new(ErrorKind::InvalidArgument))
            }
        }
        Some(_) => Err(DbError::new(ErrorKind::InvalidArgument)),
    }
}

fn is_dml_write_statement(sql: &str) -> bool {
    let Some((token, _)) = leading_command_and_rest(sql) else {
        return true;
    };
    token.eq_ignore_ascii_case(b"INSERT")
        || token.eq_ignore_ascii_case(b"UPDATE")
        || token.eq_ignore_ascii_case(b"DELETE")
        || token.eq_ignore_ascii_case(b"REPLACE")
        || token.eq_ignore_ascii_case(b"WITH")
}

fn is_mutating_ddl_or_pragma(sql: &str) -> bool {
    let Some((token, rest)) = leading_command_and_rest(sql) else {
        return false;
    };
    if token.eq_ignore_ascii_case(b"CREATE")
        || token.eq_ignore_ascii_case(b"ALTER")
        || token.eq_ignore_ascii_case(b"DROP")
        || token.eq_ignore_ascii_case(b"VACUUM")
        || token.eq_ignore_ascii_case(b"REINDEX")
        || token.eq_ignore_ascii_case(b"ANALYZE")
    {
        return true;
    }
    if token.eq_ignore_ascii_case(b"PRAGMA") {
        // Session-level pragmas (foreign_keys, recursive_triggers, secure_delete, busy_timeout,
        // temp_store, journal_mode, mmap_size, max_page_count) do not modify persisted pages.
        // Database-header pragmas with `=` (including optional `<schema>.` prefix) do.
        let lower = rest.trim().to_ascii_lowercase();
        let Some((lhs, _rhs)) = lower.split_once('=') else {
            return false;
        };
        let lhs = lhs.trim();
        let pragma_name = lhs.rsplit_once('.').map_or(lhs, |(_, name)| name.trim());
        return matches!(
            pragma_name,
            "user_version"
                | "schema_version"
                | "application_id"
                | "page_size"
                | "auto_vacuum"
                | "encoding"
                | "legacy_file_format"
                | "writable_schema"
        );
    }
    false
}

fn script_has_mutating_ddl_or_dml(sql: &str) -> bool {
    const KEYWORDS: [&[u8]; 10] = [
        b"create",
        b"alter",
        b"drop",
        b"vacuum",
        b"reindex",
        b"insert",
        b"update",
        b"delete",
        b"replace",
        b"user_version",
    ];
    let bytes = sql.as_bytes();
    KEYWORDS
        .iter()
        .any(|kw| bytes.windows(kw.len()).any(|w| w.eq_ignore_ascii_case(kw)))
}

fn is_busy_timeout_assignment(sql: &str) -> bool {
    let normalized = sql.trim().to_ascii_lowercase();
    let Some(value) = normalized.strip_prefix("pragma busy_timeout =") else {
        return false;
    };
    let value = value.strip_suffix(';').unwrap_or(value).trim();
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn bind_parameters(statement: &mut Statement<'_>, parameters: &[Value]) -> Result<(), DbError> {
    use neotales_dbapi::wire;
    for (offset, value) in parameters.iter().enumerate() {
        let index = offset + 1;
        let result = match value {
            Value::Null(_) => statement.raw_bind_parameter(index, Option::<i64>::None),
            Value::Bool(v) => statement.raw_bind_parameter(index, i64::from(*v)),
            Value::I64(v) => statement.raw_bind_parameter(index, *v),
            Value::F64(v) => statement.raw_bind_parameter(index, *v),
            Value::Text(v) | Value::Decimal(v) | Value::Json(v) => {
                statement.raw_bind_parameter(index, v.as_str())
            }
            Value::Bytes(v) => statement.raw_bind_parameter(index, v.as_slice()),
            Value::Uuid(bytes) => {
                statement.raw_bind_parameter(index, wire::format_uuid_bytes(bytes))
            }
            Value::Date(days) => {
                let text = wire::format_unix_date(*days)
                    .ok_or_else(|| DbError::new(ErrorKind::InvalidArgument))?;
                statement.raw_bind_parameter(index, text)
            }
            Value::Timestamp(micros) => {
                let text = wire::format_unix_timestamp(*micros)
                    .ok_or_else(|| DbError::new(ErrorKind::InvalidArgument))?;
                statement.raw_bind_parameter(index, text)
            }
            Value::TimestampTz(micros) => {
                let text = wire::format_unix_timestamptz(*micros)
                    .ok_or_else(|| DbError::new(ErrorKind::InvalidArgument))?;
                statement.raw_bind_parameter(index, text)
            }
            _ => return Err(DbError::new(ErrorKind::InvalidArgument)),
        };
        result.map_err(|e| map_sqlite_error(&e))?;
    }
    Ok(())
}

fn value_ref_bytes(value: ValueRef<'_>) -> usize {
    match value {
        ValueRef::Null => 0,
        ValueRef::Integer(_) | ValueRef::Real(_) => 8,
        ValueRef::Text(b) | ValueRef::Blob(b) => b.len(),
    }
}

fn materialize_row(
    row: &rusqlite::Row<'_>,
    columns: &[(String, DbType)],
    names_bytes: usize,
    total_bytes: &mut usize,
    byte_limit: usize,
) -> Result<Row, DbError> {
    let mut row_bytes = names_bytes;
    for index in 0..columns.len() {
        let val = row.get_ref(index).map_err(|e| map_sqlite_error(&e))?;
        row_bytes = row_bytes
            .checked_add(value_ref_bytes(val))
            .ok_or_else(|| DbError::new(ErrorKind::Overflow))?;
    }
    let next_total = total_bytes
        .checked_add(row_bytes)
        .ok_or_else(|| DbError::new(ErrorKind::Overflow))?;
    if next_total > byte_limit {
        return Err(DbError::new(ErrorKind::Overflow));
    }
    *total_bytes = next_total;

    let mut cells = Vec::with_capacity(columns.len());
    for (index, (name, declared)) in columns.iter().enumerate() {
        let raw = row.get_ref(index).map_err(|e| map_sqlite_error(&e))?;
        let val = match raw {
            ValueRef::Null => Value::Null(*declared),
            ValueRef::Integer(v) => Value::I64(v),
            ValueRef::Real(v) => Value::F64(v),
            ValueRef::Text(b) => Value::Text(
                std::str::from_utf8(b)
                    .map_err(|_| DbError::new(ErrorKind::Decode))?
                    .to_owned(),
            ),
            ValueRef::Blob(b) => Value::Bytes(b.to_vec()),
        };
        cells.push((name.clone(), val));
    }
    Row::new(cells)
}

fn null_type(declared: Option<&str>) -> DbType {
    let Some(name) = declared else {
        return DbType::Text;
    };
    let upper = name.to_ascii_uppercase();
    if upper.contains("INT") {
        DbType::I64
    } else if upper.contains("REAL") || upper.contains("FLOA") || upper.contains("DOUB") {
        DbType::F64
    } else if upper.contains("BLOB") {
        DbType::Bytes
    } else if upper.contains("BOOL") {
        DbType::Bool
    } else {
        DbType::Text
    }
}

fn map_sqlite_error(error: &rusqlite::Error) -> DbError {
    if let Some(sqlite) = error.sqlite_error() {
        if sqlite.extended_code & 0xff == 19 {
            return DbError::new(ErrorKind::Constraint);
        }
        let kind =
            match sqlite.code {
                rusqlite::ffi::ErrorCode::DatabaseBusy
                | rusqlite::ffi::ErrorCode::DatabaseLocked => ErrorKind::Busy,
                rusqlite::ffi::ErrorCode::OperationInterrupted => ErrorKind::Cancelled,
                rusqlite::ffi::ErrorCode::ConstraintViolation => ErrorKind::Constraint,
                rusqlite::ffi::ErrorCode::TooBig => ErrorKind::Overflow,
                rusqlite::ffi::ErrorCode::TypeMismatch => ErrorKind::Decode,
                rusqlite::ffi::ErrorCode::ApiMisuse
                | rusqlite::ffi::ErrorCode::ParameterOutOfRange => ErrorKind::InvalidArgument,
                rusqlite::ffi::ErrorCode::AuthorizationForStatementDenied
                | rusqlite::ffi::ErrorCode::NoLargeFileSupport => ErrorKind::Unsupported,
                _ => ErrorKind::Connection,
            };
        return DbError::new(kind);
    }
    match error {
        rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::IntegralValueOutOfRange(..)
        | rusqlite::Error::Utf8Error(..)
        | rusqlite::Error::InvalidColumnIndex(_)
        | rusqlite::Error::InvalidColumnName(_)
        | rusqlite::Error::InvalidColumnType(..)
        | rusqlite::Error::StatementChangedRows(_) => DbError::new(ErrorKind::Decode),
        rusqlite::Error::InvalidParameterName(_)
        | rusqlite::Error::InvalidParameterCount(..)
        | rusqlite::Error::ExecuteReturnedResults
        | rusqlite::Error::NulError(_)
        | rusqlite::Error::InvalidPath(_)
        | rusqlite::Error::ToSqlConversionFailure(_)
        | rusqlite::Error::InvalidQuery
        | rusqlite::Error::MultipleStatement
        | rusqlite::Error::SqliteSingleThreadedMode => DbError::new(ErrorKind::InvalidArgument),
        rusqlite::Error::QueryReturnedNoRows => DbError::new(ErrorKind::NoRows),
        rusqlite::Error::QueryReturnedMoreThanOneRow => DbError::new(ErrorKind::TooManyRows),
        _ => DbError::new(ErrorKind::Connection),
    }
}

fn map_write_error(error: &rusqlite::Error) -> DbError {
    let mapped = map_sqlite_error(error);
    if matches!(error, rusqlite::Error::ExecuteReturnedResults)
        || matches!(
            mapped.kind(),
            ErrorKind::Connection
                | ErrorKind::Timeout
                | ErrorKind::Cancelled
                | ErrorKind::Decode
                | ErrorKind::Overflow
        )
    {
        DbError::new(ErrorKind::WriteOutcomeUnknown)
    } else {
        mapped
    }
}
