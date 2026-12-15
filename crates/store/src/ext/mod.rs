//! Dialect-portable additive stores, independent of `VaultStore`.
//!
//! Every extension here is server-only: its tables exist solely in the Mark 2
//! `remote_server` schema (`vault_meta.store_format = 'remote_server'`, scoped by
//! `scope_id`). Each store carries its [`vaelguard_core::StoreFormat`] and rejects
//! every operation on [`vaelguard_core::StoreFormat::LocalSqlite`] with
//! [`vaelguard_core::StoreError::Unsupported`] via `ensure_remote_server`.
pub mod access;
pub mod jit;
pub mod kek;
pub mod pki;
pub mod remote;
pub mod wrap;

use vaelguard_core::{StoreError, StoreFormat};

/// Reject server-only extension operations on a local SQLite store.
///
/// # Errors
/// Returns [`StoreError::Unsupported`] when `format` is
/// [`StoreFormat::LocalSqlite`].
pub(crate) fn ensure_remote_server(format: StoreFormat) -> Result<(), StoreError> {
    match format {
        StoreFormat::RemoteServer => Ok(()),
        StoreFormat::LocalSqlite => Err(StoreError::Unsupported),
    }
}
