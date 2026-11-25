//! SQLite [`vaelsguard_core::VaultStore`] adapter over `neotales-dbapi` and `neotales-migration-sqlite`.
//!
//! Supports server single-DB (coexisting alongside `auth_*` tables with zero hard SQL foreign
//! keys), server split-DB (`vaelsguard-vault.sqlite`), `offline_replica`, and `local_single_user`
//! standalone single-file databases with composite unlock slots and crash-safe `VACUUM INTO`
//! backups.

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
