//! SQLite [`vaelguard_core::VaultStore`] adapter over `neotales-dbapi` and `neotales-migration-sqlite`.
//!
//! Supports server single-DB (coexisting alongside `auth_*` tables with zero hard SQL foreign
//! keys), server split-DB (`vaelguard-vault.sqlite`), `offline_replica`, and `local_single_user`
//! standalone single-file databases with composite unlock slots and crash-safe `VACUUM INTO`
//! backups.
//!
//! # Example
//! ```
//! use std::path::Path;
//! use vaelguard_core::StoreKind;
//! use vaelguard_store_sqlite::{OpenOptions, validate_sqlite_open_path};
//!
//! assert_eq!(validate_sqlite_open_path(Path::new(":memory:")).unwrap(), false);
//! assert!(validate_sqlite_open_path(Path::new("file:bad.sqlite")).is_err());
//! let opts = OpenOptions {
//!     store_kind: StoreKind::LocalSingleUser,
//!     ..OpenOptions::default()
//! };
//! assert_eq!(opts.store_kind, StoreKind::LocalSingleUser);
//! ```

#![forbid(unsafe_code)]

/// Compatibility exports for the shared SQLite migration driver.
pub mod migrations {
    pub use vaelguard_migrations::drivers::sqlite::*;

    // Preserve the historical store error type at both public entry points.
    pub use crate::open::{migrate, migrate_with_pool};
}
mod open;
mod ram_pool;
mod store_impl;

pub use open::{
    FipsResealBatch, OpenError, OpenOptions, SUPPORTED_SCHEMA_VERSION, apply_fips_reseal_batch,
    list_raw_secret_versions_for_reseal, migrate, migrate_with_pool, open, open_with_options,
    open_with_pool, render_sqlite_schema, validate_sqlite_open_path,
    verify_store_integrity_and_audit,
};
pub use ram_pool::{
    BatchPersistGuard, RamSnapshot, RamSqlitePool, VaultSqlitePool, Vgdb1Persister,
};
pub use store_impl::SqliteVaultStore;
