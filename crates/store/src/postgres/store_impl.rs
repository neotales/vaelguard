//! `PostgresVaultStore` implementing [`vaelguard_core::VaultStore`] by delegating all SQL
//! operations to the shared dialect-neutral [`crate::DbapiVaultStore`].
//!
//! PostgreSQL strictly serves [`StoreFormat::RemoteServer`]; [`crate::postgres::open_with_pool`]
//! rejects any other requested format before migration.

use crate::params::map_db_error;
use crate::{
    DbapiVaultStore, GenericWriteSession, SqlDialect, VaultSessionProvider, VaultWriteSession,
    delegate_vault_store,
};
use async_trait::async_trait;
use neotales_dbapi::Pool as _;
use neotales_dbapi_postgres::PostgresPool;
use vaelguard_core::{StoreError, StoreFormat};

#[derive(Debug, Clone)]
struct PostgresVaultProvider {
    pool: PostgresPool,
    store_format: StoreFormat,
}

#[async_trait]
impl VaultSessionProvider for PostgresVaultProvider {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Postgres
    }

    fn store_format(&self) -> StoreFormat {
        self.store_format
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
    /// Wrap an already-migrated [`PostgresPool`] with default [`StoreFormat::RemoteServer`]
    /// store options.
    #[must_use]
    pub const fn new(pool: PostgresPool) -> Self {
        Self::with_store_format(pool, StoreFormat::RemoteServer)
    }

    /// Wrap an already-migrated [`PostgresPool`] with an explicit [`StoreFormat`]
    /// (opening via [`crate::postgres::open_with_pool`] restricts this to `RemoteServer`).
    #[must_use]
    pub const fn with_store_format(pool: PostgresPool, store_format: StoreFormat) -> Self {
        Self {
            inner: DbapiVaultStore::new(PostgresVaultProvider { pool, store_format }),
        }
    }

    /// Reseal one bounded DEK-epoch batch (see [`crate::DbapiVaultStore::apply_dek_epoch_reseal_batch`]).
    ///
    /// # Errors
    /// Returns [`StoreError`] on CAS/batch validation or database failure.
    pub async fn apply_dek_epoch_reseal_batch(
        &self,
        scope_id: vaelguard_core::Id,
        vault_id: vaelguard_core::Id,
        old_key_id: vaelguard_core::Id,
        replacements: &[crate::DekEpochReseal],
        now: vaelguard_core::Timestamp,
        audit: Option<vaelguard_core::VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.inner
            .apply_dek_epoch_reseal_batch(scope_id, vault_id, old_key_id, replacements, now, audit)
            .await
    }

    /// Settle any prior in-flight KEK transaction (see [`crate::DbapiVaultStore::kek_recovery_barrier`]).
    ///
    /// # Errors
    /// Returns [`StoreError`] on failure.
    pub async fn kek_recovery_barrier(&self) -> Result<(), StoreError> {
        self.inner.kek_recovery_barrier().await
    }

    /// Rewrap every server-KEK-backed table in one transaction (see
    /// [`crate::DbapiVaultStore::rewrap_all_server_kek`]).
    ///
    /// # Errors
    /// Returns [`crate::ext::kek::KekRewrapError`] on failure.
    pub async fn rewrap_all_server_kek(
        &self,
        scope_id: vaelguard_core::Id,
        kek_id: &str,
        plan: &crate::ext::kek::KekRewrap,
        now: vaelguard_core::Timestamp,
        audit: vaelguard_core::VaultAuditInput,
    ) -> Result<u64, crate::ext::kek::KekRewrapError> {
        self.inner
            .rewrap_all_server_kek(scope_id, kek_id, plan, now, audit)
            .await
    }

    /// Rewrap every server-KEK-backed table plus active wrapped responses in
    /// one transaction (see [`crate::DbapiVaultStore::rewrap_all_server_kek_with_wrapped`]).
    ///
    /// # Errors
    /// Returns [`crate::ext::kek::KekRewrapError`] on failure.
    pub async fn rewrap_all_server_kek_with_wrapped(
        &self,
        scope_id: vaelguard_core::Id,
        kek_id: &str,
        plan: &crate::ext::kek::KekRewrap,
        wrapped: &[crate::ext::kek::WrappedResponseRewrap],
        now: vaelguard_core::Timestamp,
        audit: vaelguard_core::VaultAuditInput,
    ) -> Result<u64, crate::ext::kek::KekRewrapError> {
        self.inner
            .rewrap_all_server_kek_with_wrapped(scope_id, kek_id, plan, wrapped, now, audit)
            .await
    }

    /// Borrow the underlying [`PostgresPool`].
    #[must_use]
    pub const fn pool(&self) -> &PostgresPool {
        &self.inner.provider().pool
    }
}

delegate_vault_store!(impl for PostgresVaultStore => inner);
