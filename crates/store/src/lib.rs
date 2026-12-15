//! Dialect-neutral [`vaelguard_core::VaultStore`] engine over `neotales-dbapi`.
//!
//! Feature-gated SQLite and PostgreSQL drivers share this engine so both database
//! backends execute identical Mark 2 domain, ACL, audit-chain, and
//! optimistic-concurrency logic without query duplication. The crate re-exports the
//! Mark 2 `vaelguard_migrations` schema surface (`StoreFormat`, `SCHEMA_FAMILY`,
//! `render_vault_schema`) so callers build and migrate the same
//! `vaelguard-vault/mark2` database that [`crate::DbapiVaultStore`] executes against.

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
mod store_impl;
pub mod tx_helpers;

pub use dialect::SqlDialect;
pub use provider::{
    DialectSession, DialectTx, GenericWriteSession, PoolVaultSessionProvider, PoolVaultStore,
    VaultSessionProvider, VaultWriteSession,
};
pub use store_impl::{DbapiVaultStore, DekEpochReseal, MAX_DEK_RESEAL_BATCH};
pub use vaelguard_migrations::{schema, vault_schema};

// Mark 2 runtime topology (mirrors `vault_meta.store_format`).
pub use vaelguard_core::StoreFormat;
// Mark 2 vault schema surface, bridged from `vaelguard_migrations`.
pub use schema::{CheckExpr, ColumnDef, ColumnType, OnDelete, PORTABLE_DIALECTS, TableBlueprint};
pub use vaelguard_migrations::{MIN_READER_VERSION, SCHEMA_FAMILY, SUPPORTED_SCHEMA_VERSION};
pub use vault_schema::StoreFormat as MigrationsStoreFormat;
pub use vault_schema::{
    LOCAL_VAULT_TABLE_NAMES, REMOTE_VAULT_TABLE_NAMES, VAULT_TABLE_NAMES, render_vault_drop,
    render_vault_meta_seed, render_vault_schema, vault_blueprints, vault_index_names,
    vault_index_names_for, vault_table_names,
};

/// Bridge the runtime [`StoreFormat`] onto the schema [`MigrationsStoreFormat`]
/// identity used by the `vaelguard_migrations` drivers (identical variant set and
/// persisted `vault_meta.store_format` values).
#[must_use]
pub const fn migrations_store_format(format: StoreFormat) -> MigrationsStoreFormat {
    match format {
        StoreFormat::LocalSqlite => MigrationsStoreFormat::LocalSqlite,
        StoreFormat::RemoteServer => MigrationsStoreFormat::RemoteServer,
    }
}
