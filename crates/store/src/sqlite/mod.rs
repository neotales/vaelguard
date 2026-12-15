//! SQLite [`vaelguard_core::VaultStore`] adapter over `neotales-dbapi` and
//! `neotales-migration-sqlite`.
//!
//! Mark 2 supports both store formats on SQLite: [`vaelguard_core::StoreFormat::LocalSqlite`]
//! (strictly one vault/scope per `.vgdb` / local file via the `singleton` constraint) and
//! [`vaelguard_core::StoreFormat::RemoteServer`] (single-instance multi-vault server backend).
//! Composite local unlock slots and crash-safe `VACUUM INTO` backups are preserved for
//! encrypted `.vgdb` files.
//!
//! # Example
//! ```
//! use std::path::Path;
//! use vaelguard_core::StoreFormat;
//! use vaelguard_store::sqlite::{OpenOptions, validate_sqlite_open_path};
//!
//! assert_eq!(validate_sqlite_open_path(Path::new(":memory:")).unwrap(), false);
//! assert!(validate_sqlite_open_path(Path::new("file:bad.sqlite")).is_err());
//! let opts = OpenOptions {
//!     store_format: StoreFormat::LocalSqlite,
//!     ..OpenOptions::default()
//! };
//! assert_eq!(opts.store_format, StoreFormat::LocalSqlite);
//! ```

/// Compatibility exports for the shared SQLite migration driver.
pub mod migrations {
    pub use vaelguard_migrations::drivers::sqlite::*;

    // Preserve the historical store error type at both public entry points.
    pub use super::open::{migrate, migrate_with_pool};
}
mod open;
mod ram_pool;
mod store_impl;

pub use open::{
    LocalSqliteBootstrap, OpenError, OpenOptions, SUPPORTED_SCHEMA_VERSION,
    bootstrap_local_singleton, bootstrap_local_sqlite, migrate, migrate_with_pool, open,
    open_with_options, open_with_pool, render_sqlite_schema, validate_sqlite_open_path,
    verify_store_integrity_and_audit,
};
pub use ram_pool::{
    BatchPersistGuard, RamSnapshot, RamSqlitePool, VaultSqlitePool, Vgdb1Persister,
};
pub use store_impl::SqliteVaultStore;
