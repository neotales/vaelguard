//! Shared extension access to the vault database, never the identity database.
use std::sync::Arc;

/// Stable integration point for additive vault extensions.
pub struct ServerExt {
    /// Vault database pool (including split-database configurations).
    pub pool: Arc<dyn neotales_dbapi::Pool>,
    /// Native dialect of the vault pool.
    pub dialect: neotales_dbapi::Dialect,
}

impl ServerExt {
    /// Construct the policy persistence handle.
    #[must_use]
    pub fn access(&self) -> vaelguard_store::ext::access::AccessStore {
        vaelguard_store::ext::access::AccessStore::new(Arc::clone(&self.pool), self.dialect)
    }
}
