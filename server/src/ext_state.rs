//! Shared extension access to the vault database, never the identity database.
use std::sync::Arc;

/// Stable integration point for additive vault extensions.
pub struct ServerExt {
    /// Explicitly mounted remote stores; credentials are not cached here.
    pub remotes: Arc<crate::remote_registry::RemoteRegistry>,
    /// Vault database pool (including split-database configurations).
    pub pool: Arc<dyn neotales_dbapi::Pool>,
    /// Native dialect of the vault pool.
    pub dialect: neotales_dbapi::Dialect,
}

impl ServerExt {
    /// Ciphertext-only KDBX persistence handle.
    #[must_use]
    pub fn remote_blobs(&self) -> vaelguard_store::ext::remote::RemoteBlobStore {
        vaelguard_store::ext::remote::RemoteBlobStore::new(Arc::clone(&self.pool), self.dialect)
    }
    /// Construct the policy persistence handle.
    #[must_use]
    pub fn access(&self) -> vaelguard_store::ext::access::AccessStore {
        vaelguard_store::ext::access::AccessStore::new(Arc::clone(&self.pool), self.dialect)
    }
}
