//! Dialect-aware `neotales-dbapi` session/transaction wrappers and provider trait.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use neotales_dbapi::query::Query;
use neotales_dbapi::{
    DbError, Pool, QueryOptions, Row, RowLimit, Session, Transaction, TxOptions, Value,
};
use vaelguard_core::{StoreError, StoreKind};

use crate::dialect::SqlDialect;
use crate::params::map_db_error;

/// Abstraction over a write-capable `neotales-dbapi` session.
///
/// SQLite implementations start `BEGIN IMMEDIATE` transactions; PostgreSQL implementations
/// start standard `READ COMMITTED` transactions (with advisory locks where strict serialization
/// is required, e.g. `vault_audit` chain appends).
#[async_trait]
pub trait VaultWriteSession: Send {
    /// Start a write transaction on this session.
    ///
    /// # Errors
    /// Returns [`DbError`] if beginning the transaction fails.
    async fn begin_write_tx(&mut self) -> Result<Box<dyn Transaction<'_> + '_>, DbError>;

    /// Start a read transaction on this session.
    ///
    /// # Errors
    /// Returns [`DbError`] if beginning the transaction fails.
    async fn begin_read_tx(&mut self) -> Result<Box<dyn Transaction<'_> + '_>, DbError>;

    /// Borrow the underlying [`Session`] for direct read queries outside a transaction.
    fn as_session_mut(&mut self) -> &mut dyn Session;
}

/// Backend provider supplying configured `neotales-dbapi` sessions to [`crate::DbapiVaultStore`].
#[async_trait]
pub trait VaultSessionProvider: Send + Sync {
    /// SQL dialect spoken by this backend (`Sqlite` or `Postgres`).
    fn dialect(&self) -> SqlDialect;

    /// Vault operating topology (`Server`, `OfflineReplica`, or `LocalSingleUser`).
    fn store_kind(&self) -> StoreKind;

    /// Acquire a session ready for read queries or write/read transactions.
    ///
    /// # Errors
    /// Returns [`StoreError`] if connection acquisition or session configuration fails.
    async fn acquire_session(&self) -> Result<Box<dyn VaultWriteSession>, StoreError>;

    /// Optional backend hook invoked after hard-purge operations (e.g., SQLite WAL truncation).
    ///
    /// # Errors
    /// Returns [`StoreError`] if post-purge maintenance fails.
    async fn post_purge_hook(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Dialect-aware wrapper over [`VaultWriteSession`].
///
/// Query ASTs render directly to native bindings. Raw SQL exceptions use portable
/// indexed `?1`, `?2`, … bindings because alpha.4 rejects bare `?` on PostgreSQL.
pub struct DialectSession {
    dialect: SqlDialect,
    inner: Box<dyn VaultWriteSession>,
}

impl DialectSession {
    /// Execute a query AST with dialect-native bindings.
    ///
    /// # Errors
    /// Returns [`DbError`] on rendering or execution failure.
    pub async fn execute_query_async(
        &mut self,
        query: &dyn Query,
        limit: Option<RowLimit>,
    ) -> Result<u64, DbError> {
        let built = query.render(self.dialect.into_dbapi())?;
        let mut options = QueryOptions::new().bind_all(built.parameters());
        if let Some(limit) = limit {
            options = options.limit(limit);
        }
        self.inner
            .as_session_mut()
            .execute_async(built.sql(), options)
            .await
    }

    /// Fetch the first bounded row from a query AST with native bindings.
    ///
    /// # Errors
    /// Returns [`DbError`] on rendering or execution failure.
    pub async fn fetch_first_query_async(
        &mut self,
        query: &dyn Query,
        limit: RowLimit,
    ) -> Result<Option<Row>, DbError> {
        let built = query.render(self.dialect.into_dbapi())?;
        self.inner
            .as_session_mut()
            .fetch_first_async(
                built.sql(),
                QueryOptions::new()
                    .bind_all(built.parameters())
                    .limit(limit),
            )
            .await
    }

    /// Fetch bounded rows from a query AST with native bindings.
    ///
    /// # Errors
    /// Returns [`DbError`] on rendering or execution failure.
    pub async fn fetch_all_query_async(
        &mut self,
        query: &dyn Query,
        limit: RowLimit,
    ) -> Result<Vec<Row>, DbError> {
        let built = query.render(self.dialect.into_dbapi())?;
        self.inner
            .as_session_mut()
            .fetch_all_async(
                built.sql(),
                QueryOptions::new()
                    .bind_all(built.parameters())
                    .limit(limit),
            )
            .await
    }

    /// Wrap a backend session with dialect-aware query execution.
    #[must_use]
    pub fn new(dialect: SqlDialect, inner: Box<dyn VaultWriteSession>) -> Self {
        Self { dialect, inner }
    }

    /// Active SQL dialect.
    #[must_use]
    pub const fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Begin a write transaction (`BEGIN IMMEDIATE` on SQLite, `BEGIN` on PostgreSQL).
    ///
    /// # Errors
    /// Returns [`DbError`] if transaction startup fails.
    pub async fn begin_write_tx(&mut self) -> Result<DialectTx<'_>, DbError> {
        let tx = self.inner.begin_write_tx().await?;
        Ok(DialectTx {
            dialect: self.dialect,
            inner: tx,
        })
    }

    /// Begin a read transaction (`BEGIN` with default options).
    ///
    /// # Errors
    /// Returns [`DbError`] if transaction startup fails.
    pub async fn begin_read_tx(&mut self) -> Result<DialectTx<'_>, DbError> {
        let tx = self.inner.begin_read_tx().await?;
        Ok(DialectTx {
            dialect: self.dialect,
            inner: tx,
        })
    }

    /// Execute a statement outside a transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on failure.
    pub async fn execute_async(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<u64, DbError> {
        self.inner
            .as_session_mut()
            .execute_async(sql, options.indexed([]))
            .await
    }

    /// Fetch the first row of a query outside a transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on failure.
    pub async fn fetch_first_async(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<Option<Row>, DbError> {
        self.inner
            .as_session_mut()
            .fetch_first_async(sql, options.indexed([]))
            .await
    }

    /// Fetch all rows of a query outside a transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on failure.
    pub async fn fetch_all_async(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<Vec<Row>, DbError> {
        self.inner
            .as_session_mut()
            .fetch_all_async(sql, options.indexed([]))
            .await
    }

    /// Fetch a scalar value outside a transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on failure.
    pub async fn fetch_scalar_async(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<Value, DbError> {
        self.inner
            .as_session_mut()
            .fetch_scalar_async(sql, options.indexed([]))
            .await
    }
}

/// Dialect-aware transaction wrapper with native AST and indexed raw SQL execution.
pub struct DialectTx<'a> {
    dialect: SqlDialect,
    inner: Box<dyn Transaction<'a> + 'a>,
}

impl<'a> DialectTx<'a> {
    /// Wrap an existing transaction to share its snapshot with store ACL helpers.
    #[must_use]
    pub fn from_transaction(dialect: SqlDialect, inner: Box<dyn Transaction<'a> + 'a>) -> Self {
        Self { dialect, inner }
    }
}

impl DialectTx<'_> {
    /// Execute a query AST with dialect-native bindings.
    ///
    /// # Errors
    /// Returns [`DbError`] on rendering or execution failure.
    pub async fn execute_query_async(
        &mut self,
        query: &dyn Query,
        limit: Option<RowLimit>,
    ) -> Result<u64, DbError> {
        let built = query.render(self.dialect.into_dbapi())?;
        let mut options = QueryOptions::new().bind_all(built.parameters());
        if let Some(limit) = limit {
            options = options.limit(limit);
        }
        self.inner.execute_async(built.sql(), options).await
    }

    /// Fetch the first bounded row from a query AST with native bindings.
    ///
    /// # Errors
    /// Returns [`DbError`] on rendering or execution failure.
    pub async fn fetch_first_query_async(
        &mut self,
        query: &dyn Query,
        limit: RowLimit,
    ) -> Result<Option<Row>, DbError> {
        let built = query.render(self.dialect.into_dbapi())?;
        self.inner
            .fetch_first_async(
                built.sql(),
                QueryOptions::new()
                    .bind_all(built.parameters())
                    .limit(limit),
            )
            .await
    }

    /// Fetch bounded rows from a query AST with native bindings.
    ///
    /// # Errors
    /// Returns [`DbError`] on rendering or execution failure.
    pub async fn fetch_all_query_async(
        &mut self,
        query: &dyn Query,
        limit: RowLimit,
    ) -> Result<Vec<Row>, DbError> {
        let built = query.render(self.dialect.into_dbapi())?;
        self.inner
            .fetch_all_async(
                built.sql(),
                QueryOptions::new()
                    .bind_all(built.parameters())
                    .limit(limit),
            )
            .await
    }

    /// Active SQL dialect.
    #[must_use]
    pub const fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Execute a statement inside this transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on failure.
    pub async fn execute_async(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<u64, DbError> {
        self.inner.execute_async(sql, options.indexed([])).await
    }

    /// Execute the MSSQL audit application lock with native binding.
    ///
    /// DBAPI alpha.4's portable scanner mistakes procedure argument names such as
    /// `@Resource` for bind names. Keep this exception limited to this fixed statement.
    ///
    /// # Errors
    /// Returns [`DbError`] if acquiring the lock fails.
    pub(crate) async fn acquire_mssql_audit_lock(
        &mut self,
        options: QueryOptions,
    ) -> Result<u64, DbError> {
        self.inner
            .execute_async(
                "EXEC sp_getapplock @Resource = @P1, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 5000",
                options,
            )
            .await
    }

    /// Fetch the first row of a query inside this transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on failure.
    pub async fn fetch_first_async(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<Option<Row>, DbError> {
        self.inner.fetch_first_async(sql, options.indexed([])).await
    }

    /// Fetch all rows of a query inside this transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on failure.
    pub async fn fetch_all_async(
        &mut self,
        sql: &str,
        options: QueryOptions,
    ) -> Result<Vec<Row>, DbError> {
        self.inner.fetch_all_async(sql, options.indexed([])).await
    }

    /// Commit this transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on commit failure.
    pub async fn commit_async(self) -> Result<(), DbError> {
        self.inner.commit_async().await
    }

    /// Roll back this transaction.
    ///
    /// # Errors
    /// Returns [`DbError`] on rollback failure.
    pub async fn rollback_async(self) -> Result<(), DbError> {
        self.inner.rollback_async().await
    }
}

/// Standard [`VaultWriteSession`] adapter for any generic `Box<dyn Session>`
/// (used by PostgreSQL, MySQL, MariaDB, MSSQL, and libSQL).
pub struct GenericWriteSession(pub Box<dyn Session>);

#[async_trait]
impl VaultWriteSession for GenericWriteSession {
    async fn begin_write_tx(&mut self) -> Result<Box<dyn Transaction<'_> + '_>, DbError> {
        self.0.begin_async(TxOptions::default()).await
    }

    async fn begin_read_tx(&mut self) -> Result<Box<dyn Transaction<'_> + '_>, DbError> {
        self.0.begin_async(TxOptions::default()).await
    }

    fn as_session_mut(&mut self) -> &mut dyn Session {
        &mut *self.0
    }
}

/// Generic [`VaultSessionProvider`] wrapping any `Arc<dyn neotales_dbapi::Pool>` and [`SqlDialect`].
///
/// Enables MySQL, MariaDB, MSSQL, libSQL, and custom `neotales-dbapi` pools to back
/// [`crate::DbapiVaultStore`] directly without a dialect-specific store crate.
#[derive(Clone)]
pub struct PoolVaultSessionProvider {
    pool: Arc<dyn Pool>,
    dialect: SqlDialect,
    store_kind: StoreKind,
}

impl fmt::Debug for PoolVaultSessionProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoolVaultSessionProvider")
            .field("dialect", &self.dialect)
            .field("store_kind", &self.store_kind)
            .finish_non_exhaustive()
    }
}

impl PoolVaultSessionProvider {
    /// Wrap `pool` for `dialect` and `store_kind`.
    #[must_use]
    pub fn new(pool: Arc<dyn Pool>, dialect: SqlDialect, store_kind: StoreKind) -> Self {
        Self {
            pool,
            dialect,
            store_kind,
        }
    }

    /// Borrow the underlying `neotales-dbapi` pool handle.
    #[must_use]
    pub fn pool(&self) -> &Arc<dyn Pool> {
        &self.pool
    }
}

#[async_trait]
impl VaultSessionProvider for PoolVaultSessionProvider {
    fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    fn store_kind(&self) -> StoreKind {
        self.store_kind
    }

    async fn acquire_session(&self) -> Result<Box<dyn VaultWriteSession>, StoreError> {
        let session = self.pool.acquire_async().await.map_err(map_db_error)?;
        Ok(Box::new(GenericWriteSession(session)))
    }
}

/// Convenience alias for a [`crate::DbapiVaultStore`] backed by any `Arc<dyn neotales_dbapi::Pool>`.
pub type PoolVaultStore = crate::DbapiVaultStore<PoolVaultSessionProvider>;

/// Helper to acquire a [`DialectSession`] from a [`VaultSessionProvider`].
///
/// # Errors
/// Returns [`StoreError`] on acquisition failure.
pub async fn acquire_dialect_session<P: VaultSessionProvider>(
    provider: &P,
) -> Result<DialectSession, StoreError> {
    let raw = provider.acquire_session().await?;
    Ok(DialectSession::new(provider.dialect(), raw))
}

/// Helper mapping [`DbError`] via [`map_db_error`].
#[must_use]
pub fn db_err(err: DbError) -> StoreError {
    map_db_error(err)
}
