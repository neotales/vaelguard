//! SQLite [`vaelsguard_core::VaultStore`] adapter over `neotales-dbapi` and `neotales-migration-sqlite`.
//!
//! Supports server single-DB (coexisting alongside `auth_*` tables with zero hard SQL foreign
//! keys), server split-DB (`vaelsguard-vault.sqlite`), `offline_replica`, and `local_single_user`
//! standalone single-file databases with composite unlock slots and crash-safe `VACUUM INTO`
//! backups.
//!
//! # Example
//! ```
//! use std::path::Path;
//! use vaelsguard_core::StoreKind;
//! use vaelsguard_store_sqlite::{OpenOptions, validate_sqlite_open_path};
//!
//! assert_eq!(validate_sqlite_open_path(Path::new(":memory:")).unwrap(), false);
//! assert!(validate_sqlite_open_path(Path::new("file:bad.sqlite")).is_err());
//! let opts = OpenOptions {
//!     store_kind: StoreKind::LocalSingleUser,
//!     ..OpenOptions::default()
//! };
//! assert_eq!(opts.store_kind, StoreKind::LocalSingleUser);
//! ```

mod open;
mod params;
mod rows;
mod store_impl;
mod tx_helpers;

pub use open::{
    OpenError, OpenOptions, SCHEMA, SUPPORTED_SCHEMA_VERSION, migrate_with_pool, open_with_pool,
    validate_sqlite_open_path,
};
#[cfg(feature = "sqlx-compat")]
pub use open::{migrate, open, open_with_options};
pub use store_impl::SqliteVaultStore;
