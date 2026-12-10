//! Shared extension access to the vault database, never the identity database.
use std::sync::Arc;

/// Stable integration point for additive vault extensions.
pub struct ServerExt {
    /// Durable ephemeral credential orchestration and injectable providers.
    pub jit: Arc<crate::jit_service::JitService>,
    /// Persistent SSH CA issuance/revocation for HTTP and JIT.
    pub ssh_ca: Arc<crate::pki_ssh_signer::ServerSshCaService>,
    /// Explicitly mounted remote stores; credentials are not cached here.
    pub remotes: Arc<crate::remote_registry::RemoteRegistry>,
    /// Vault database pool (including split-database configurations).
    pub pool: Arc<dyn neotales_dbapi::Pool>,
    /// Native dialect of the vault pool.
    pub dialect: neotales_dbapi::Dialect,
}

impl ServerExt {
    /// JIT metadata persistence.
    #[must_use]
    pub fn jit_store(&self) -> vaelguard_store::ext::jit::JitStore {
        vaelguard_store::ext::jit::JitStore::new(Arc::clone(&self.pool), self.dialect)
    }
    /// PKI persistence on the vault database.
    #[must_use]
    pub fn pki(&self) -> vaelguard_store::ext::pki::PkiStore {
        vaelguard_store::ext::pki::PkiStore::new(Arc::clone(&self.pool), self.dialect)
    }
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
