//! PostgreSQL [`vaelguard_core::VaultStore`] adapter over `neotales-dbapi-postgres` and
//! `neotales-migration-postgres`.
//!
//! Supports server single-DB (coexisting alongside `auth_*` tables in PostgreSQL with zero
//! hard SQL foreign keys into `auth_*`) and server split-DB topologies. All `VaultStore`
//! queries execute through the shared dialect-neutral [`vaelguard_store_dbapi::DbapiVaultStore`].

#![forbid(unsafe_code)]

/// Compatibility exports for the shared PostgreSQL migration driver.
pub mod migrations {
    pub use vaelguard_migrations::drivers::postgres::*;

    // Preserve the historical store error type at both public entry points.
    pub use crate::open::migrate;
}
mod open;
mod store_impl;

pub use open::{
    OpenError, OpenOptions, SUPPORTED_SCHEMA_VERSION, connect_postgres_url, migrate, open_url,
    open_with_pool, render_postgres_schema,
};
pub use store_impl::PostgresVaultStore;
