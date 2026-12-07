//! `SqliteVaultStore` implementing [`vaelguard_core::VaultStore`] by delegating all SQL
//! operations to the shared dialect-neutral [`vaelguard_store_dbapi::DbapiVaultStore`].

use std::path::Path;

use async_trait::async_trait;
use neotales_dbapi::{
    DbError, ImmediateTransaction, QueryOptions, RowLimit, Session, SqlitePool, Transaction,
    TxOptions,
};
use neotales_dbapi_sqlite::SqlitePoolProvider;
use vaelguard_core::{StoreError, StoreKind};
use vaelguard_store_dbapi::params::map_db_error;
use vaelguard_store_dbapi::{
    DbapiVaultStore, SqlDialect, VaultSessionProvider, VaultWriteSession, delegate_vault_store,
};

use crate::open::configure_session;

type DefaultProvider = SqlitePoolProvider;

struct SqliteWriteSession(Box<dyn ImmediateTransaction>);

#[async_trait]
impl VaultWriteSession for SqliteWriteSession {
    async fn begin_write_tx(&mut self) -> Result<Box<dyn Transaction<'_> + '_>, DbError> {
        self.0.begin_immediate_async().await
    }

    async fn begin_read_tx(&mut self) -> Result<Box<dyn Transaction<'_> + '_>, DbError> {
        self.0.begin_async(TxOptions::default()).await
    }

    fn as_session_mut(&mut self) -> &mut dyn Session {
        &mut *self.0
    }
}

#[derive(Debug, Clone)]
struct SqliteVaultProvider<P> {
    pool: P,
    store_kind: StoreKind,
    is_disk: bool,
    litestream_managed: bool,
}

impl<P: SqlitePool> SqliteVaultProvider<P> {
    async fn acquire_configured(&self) -> Result<Box<dyn ImmediateTransaction>, StoreError> {
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(map_db_error)?;
        configure_session(&mut *session, self.is_disk, self.litestream_managed)
            .await
            .map_err(map_db_error)?;
        Ok(session)
    }

    async fn checkpoint_truncate_inner(&self) -> Result<(), StoreError> {
        if self.litestream_managed {
            return Err(StoreError::Refused);
        }
        if !self.is_disk {
            return Ok(());
        }
        let mut session = self.acquire_configured().await?;
        let row = session
            .fetch_first_async(
                "PRAGMA wal_checkpoint(TRUNCATE)",
                QueryOptions::new().limit(RowLimit::new(1, 256).map_err(map_db_error)?),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::Store)?;
        let busy: i64 = row.read("busy").map_err(map_db_error)?;
        let log: i64 = row.read("log").map_err(map_db_error)?;
        let checkpointed: i64 = row.read("checkpointed").map_err(map_db_error)?;
        if busy != 0 || (log > 0 && checkpointed < log) {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
}

#[async_trait]
impl<P: SqlitePool> VaultSessionProvider for SqliteVaultProvider<P> {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Sqlite
    }

    fn store_kind(&self) -> StoreKind {
        self.store_kind
    }

    async fn acquire_session(&self) -> Result<Box<dyn VaultWriteSession>, StoreError> {
        let session = self.acquire_configured().await?;
        Ok(Box::new(SqliteWriteSession(session)))
    }

    async fn post_purge_hook(&self) -> Result<(), StoreError> {
        if !self.litestream_managed {
            self.checkpoint_truncate_inner().await?;
        }
        Ok(())
    }
}

/// Cloneable SQLite [`vaelguard_core::VaultStore`] handle.
#[derive(Debug, Clone)]
pub struct SqliteVaultStore<P = DefaultProvider> {
    inner: DbapiVaultStore<SqliteVaultProvider<P>>,
}

impl<P: SqlitePool> SqliteVaultStore<P> {
    /// Wrap an already-migrated pool with default `Server` store options.
    #[must_use]
    pub fn new(pool: P) -> Self {
        Self::with_options(pool, StoreKind::Server, true, false)
    }

    /// Wrap an already-migrated pool with explicit store mode and WAL management options.
    #[must_use]
    pub fn with_options(
        pool: P,
        store_kind: StoreKind,
        is_disk: bool,
        litestream_managed: bool,
    ) -> Self {
        Self {
            inner: DbapiVaultStore::new(SqliteVaultProvider {
                pool,
                store_kind,
                is_disk,
                litestream_managed,
            }),
        }
    }

    /// Borrow the underlying `neotales-dbapi` SQLite pool.
    #[must_use]
    pub fn provider(&self) -> &P {
        &self.inner.provider().pool
    }

    /// Whether Litestream manages WAL checkpoints (`false` = store truncates WAL after purge).
    #[must_use]
    pub const fn is_litestream_managed(&self) -> bool {
        self.inner.provider().litestream_managed
    }

    /// Acquire a configured session and read the active `PRAGMA wal_autocheckpoint` value.
    ///
    /// # Errors
    /// Returns [`StoreError`] if acquiring a session or querying SQLite fails.
    pub async fn current_wal_autocheckpoint(&self) -> Result<i64, StoreError> {
        let mut session = self.inner.provider().acquire_configured().await?;
        let val = session
            .fetch_scalar_async("PRAGMA wal_autocheckpoint", QueryOptions::new())
            .await
            .map_err(map_db_error)?;
        match val {
            neotales_dbapi::Value::I64(n) => Ok(n),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Run `PRAGMA wal_checkpoint(TRUNCATE);` explicitly to scrub freed WAL pages.
    ///
    /// # Errors
    /// Returns [`StoreError::Refused`] when `litestream_managed == true`, [`StoreError::Conflict`]
    /// if SQLite reports `busy != 0` or an incomplete checkpoint, or [`StoreError`] on DB failure.
    pub async fn checkpoint_truncate(&self) -> Result<(), StoreError> {
        self.inner.provider().checkpoint_truncate_inner().await
    }

    /// Create a crash-safe single-file SQLite backup at `dest_path` using `VACUUM INTO` via
    /// a `0o700` staging directory, `0o600` file permissions, and `PRAGMA integrity_check`.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if `dest_path` is empty, `:memory:`, `file:`, or a
    /// symlink, [`StoreError::Corrupt`] if `PRAGMA integrity_check` fails, or [`StoreError`]
    /// on filesystem/database I/O failures.
    pub async fn backup_to(&self, dest_path: &Path) -> Result<(), StoreError> {
        let p = self.inner.provider();
        crate::open::backup_sqlite_to(&p.pool, dest_path, p.is_disk, p.litestream_managed).await
    }
}

delegate_vault_store!(impl [P: SqlitePool] for SqliteVaultStore<P> => inner);
