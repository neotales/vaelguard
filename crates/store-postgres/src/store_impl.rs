//! `PostgresVaultStore` implementing [`vaelguard_core::VaultStore`] by delegating all SQL
//! operations to the shared dialect-neutral [`vaelguard_store_dbapi::DbapiVaultStore`].

use async_trait::async_trait;
use neotales_dbapi::Pool as _;
use neotales_dbapi_postgres::PostgresPool;
use vaelguard_core::{StoreError, StoreKind};
use vaelguard_store_dbapi::params::map_db_error;
use vaelguard_store_dbapi::{
    DbapiVaultStore, GenericWriteSession, SqlDialect, VaultSessionProvider, VaultWriteSession,
    delegate_vault_store,
};

#[derive(Debug, Clone)]
struct PostgresVaultProvider {
    pool: PostgresPool,
    store_kind: StoreKind,
}

#[async_trait]
impl VaultSessionProvider for PostgresVaultProvider {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Postgres
    }

    fn store_kind(&self) -> StoreKind {
        self.store_kind
    }

    async fn acquire_session(&self) -> Result<Box<dyn VaultWriteSession>, StoreError> {
        let session = self.pool.acquire_async().await.map_err(map_db_error)?;
        Ok(Box::new(GenericWriteSession(session)))
    }
}

/// Cloneable PostgreSQL [`vaelguard_core::VaultStore`] handle.
#[derive(Debug, Clone)]
pub struct PostgresVaultStore {
    inner: DbapiVaultStore<PostgresVaultProvider>,
}

impl PostgresVaultStore {
    /// Wrap an already-migrated [`PostgresPool`] with default `Server` store options.
    #[must_use]
    pub const fn new(pool: PostgresPool) -> Self {
        Self::with_store_kind(pool, StoreKind::Server)
    }

    /// Wrap an already-migrated [`PostgresPool`] with an explicit [`StoreKind`].
    #[must_use]
    pub const fn with_store_kind(pool: PostgresPool, store_kind: StoreKind) -> Self {
        Self {
            inner: DbapiVaultStore::new(PostgresVaultProvider { pool, store_kind }),
        }
    }

    /// Borrow the underlying [`PostgresPool`].
    #[must_use]
    pub const fn pool(&self) -> &PostgresPool {
        &self.inner.provider().pool
    }
}

delegate_vault_store!(impl for PostgresVaultStore => inner);
