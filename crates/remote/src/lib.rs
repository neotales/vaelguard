//! Bounded, metadata-only remote store interfaces.
#![forbid(unsafe_code)]

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub mod factory;
pub mod kdbx_store;
pub mod object_store;
pub use factory::{NeotalesVaultsRemote, ProviderSettings};
pub use kdbx_store::KdbxRemoteStore;
pub use object_store::{HttpBearerObjectStore, MemoryObjectStore, ObjectStore, S3SigV4ObjectStore};

pub use vaelguard_import_kdbx::*;

/// Maximum size of an individual remote value.
pub const MAX_VALUE_BYTES: usize = 256 * 1024;
/// Maximum size of a stored object.
pub const MAX_OBJECT_BYTES: usize = 8 * 1024 * 1024;

/// Sanitized failure category; never contains provider diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteError {
    /// Missing resource.
    NotFound,
    /// Invalid request.
    Invalid,
    /// Provider unavailable or failed authentication.
    Unavailable,
    /// Concurrent update.
    Conflict,
    /// Server KEK is locked.
    Locked,
}

/// Remote resource type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteKind {
    /// Secret.
    Secret,
    /// Certificate.
    Cert,
    /// Key.
    Key,
}

/// Public metadata only.
#[derive(Debug, Clone, Serialize)]
pub struct ItemMeta {
    /// Stable external identifier.
    pub id: String,
    /// Canonical relative path.
    pub path: String,
    /// Resource kind.
    pub kind: RemoteKind,
}

/// Validate a remote path before dispatch.
///
/// # Errors
/// Returns a closed invalid category for unsafe or oversized paths.
pub fn validate_path(path: &str) -> Result<(), RemoteError> {
    if path.is_empty()
        || path.len() > 256
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("..")
        || path.contains(['?', '#', '\\', '%'])
        || path.chars().any(char::is_control)
        || path.split('/').any(str::is_empty)
    {
        return Err(RemoteError::Invalid);
    }
    Ok(())
}

/// Asynchronous provider abstraction. Listing and metadata never fetch values.
#[async_trait]
pub trait RemoteStore: Send + Sync {
    /// List names only.
    async fn list_items(
        &self,
        kind: RemoteKind,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<ItemMeta>, RemoteError>;
    /// Read metadata without revealing the value.
    async fn get_meta(&self, kind: RemoteKind, path: &str) -> Result<ItemMeta, RemoteError>;
    /// Reveal into a zeroizing buffer.
    async fn reveal(&self, kind: RemoteKind, path: &str) -> Result<Zeroizing<String>, RemoteError>;
    /// Write once; callers must not retry an indeterminate result.
    async fn write(
        &self,
        kind: RemoteKind,
        path: &str,
        value: Zeroizing<String>,
    ) -> Result<(), RemoteError>;
    /// Delete without provider purge.
    async fn delete(&self, kind: RemoteKind, path: &str) -> Result<(), RemoteError>;
}

/// Deterministic in-process remote backend.
#[derive(Default)]
pub struct MemoryRemoteStore {
    entries:
        tokio::sync::RwLock<std::collections::BTreeMap<(RemoteKind, String), Zeroizing<String>>>,
}

#[async_trait]
impl RemoteStore for MemoryRemoteStore {
    async fn list_items(
        &self,
        kind: RemoteKind,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<ItemMeta>, RemoteError> {
        if !prefix.is_empty() {
            validate_path(prefix)?;
        }
        Ok(self
            .entries
            .read()
            .await
            .keys()
            .filter(|(k, p)| *k == kind && p.starts_with(prefix))
            .take(limit.min(500))
            .map(|(_, p)| ItemMeta {
                id: p.clone(),
                path: p.clone(),
                kind,
            })
            .collect())
    }
    async fn get_meta(&self, kind: RemoteKind, path: &str) -> Result<ItemMeta, RemoteError> {
        validate_path(path)?;
        if !self.entries.read().await.contains_key(&(kind, path.into())) {
            return Err(RemoteError::NotFound);
        }
        Ok(ItemMeta {
            id: path.into(),
            path: path.into(),
            kind,
        })
    }
    async fn reveal(&self, kind: RemoteKind, path: &str) -> Result<Zeroizing<String>, RemoteError> {
        validate_path(path)?;
        self.entries
            .read()
            .await
            .get(&(kind, path.into()))
            .cloned()
            .ok_or(RemoteError::NotFound)
    }
    async fn write(
        &self,
        kind: RemoteKind,
        path: &str,
        value: Zeroizing<String>,
    ) -> Result<(), RemoteError> {
        validate_path(path)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(RemoteError::Invalid);
        }
        self.entries
            .write()
            .await
            .insert((kind, path.into()), value);
        Ok(())
    }
    async fn delete(&self, kind: RemoteKind, path: &str) -> Result<(), RemoteError> {
        validate_path(path)?;
        self.entries
            .write()
            .await
            .remove(&(kind, path.into()))
            .ok_or(RemoteError::NotFound)?;
        Ok(())
    }
}
