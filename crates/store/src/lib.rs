//! Dialect-neutral [`vaelguard_core::VaultStore`] engine over `neotales-dbapi`.
//!
//! Feature-gated SQLite and PostgreSQL drivers share this engine so both database
//! backends execute identical domain, ACL, audit-chain, and optimistic-concurrency logic
//! without query duplication.

#![forbid(unsafe_code)]

#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

mod delegate;
pub mod dialect;
pub mod ext;
pub mod params;
pub mod provider;
pub mod rows;
pub use vaelguard_migrations::{schema, vault_schema};
mod store_impl;
pub mod tx_helpers;

pub use dialect::SqlDialect;
pub use provider::{
    DialectSession, DialectTx, GenericWriteSession, PoolVaultSessionProvider, PoolVaultStore,
    VaultSessionProvider, VaultWriteSession,
};
pub use schema::{CheckExpr, ColumnDef, ColumnType, OnDelete, PORTABLE_DIALECTS, TableBlueprint};
pub use store_impl::DbapiVaultStore;
pub use vault_schema::{
    VAULT_TABLE_NAMES, render_vault_drop, render_vault_meta_seed, render_vault_schema,
    vault_blueprints, vault_index_names,
};
