//! Vault schema definitions and migration execution.

use neotales_dbapi::{Dialect, SqlitePool};
use neotales_dbapi_sqlite::SqlitePoolProvider;
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;
use vaelguard_store_dbapi::{
    VAULT_TABLE_NAMES, render_vault_meta_seed, render_vault_schema, vault_index_names,
};

use crate::open::OpenError;
use crate::triggers::{SQLITE_TRIGGER_NAMES, SQLITE_VAULT_TRIGGERS};

/// Highest `vault_meta.schema_version` supported by this binary.
pub const SUPPORTED_SCHEMA_VERSION: i64 = 3;

const MIGRATION_MODULE: &str = "vault";
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/sqlite/rust-v1";
const MIGRATION_LEDGER: &str = "vault_schema_history";
const MIGRATION_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Render the full net-new SQLite vault schema (27 tables, 51 indexes, `vault_meta` seed, and
/// defense-in-depth SQLite triggers) from the shared DB-agnostic Rust [`vaelguard_store_dbapi::TableBlueprint`]s.
#[must_use]
pub fn render_sqlite_schema() -> String {
    format!(
        "{}\n\n{}\n\n{}",
        render_vault_schema(Dialect::Sqlite),
        render_vault_meta_seed(Dialect::Sqlite, SUPPORTED_SCHEMA_VERSION),
        SQLITE_VAULT_TRIGGERS
    )
}

fn managed_objects() -> Vec<String> {
    let mut out: Vec<String> = VAULT_TABLE_NAMES.iter().map(|s| (*s).to_owned()).collect();
    out.extend(vault_index_names());
    out.extend(SQLITE_TRIGGER_NAMES.iter().map(|s| (*s).to_owned()));
    out
}

pub(crate) fn vault_migrations() -> Result<Migrations, neotales_migration_sqlite::Error> {
    let v1 = Migration::new(1, "vault_schema", render_sqlite_schema(), None)
        .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    Migrations::new(vec![v1]).map_err(|_| neotales_migration_sqlite::Error::Configuration)
}

/// Apply or verify the vault migration through an existing `neotales-dbapi` SQLite pool.
///
/// Uses the `"vault"` module in `vault_schema_history`, keeping it completely disjoint from
/// `"auth"` (`auth_schema_history`) so single-DB and split-DB deployments behave identically.
///
/// # Errors
/// Returns [`OpenError::Migration`] if the migration or ledger verification fails.
pub async fn migrate_with_pool(provider: &dyn SqlitePool) -> Result<(), OpenError> {
    let backend = SqliteBackend::new(MIGRATION_LEDGER, MIGRATION_BUSY_TIMEOUT_MS)
        .map_err(OpenError::Migration)?;
    let migrations = vault_migrations().map_err(OpenError::Migration)?;
    let owned = managed_objects();
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    backend
        .up_with_pool(
            provider,
            MIGRATION_MODULE,
            &migrations,
            MIGRATION_FINGERPRINT,
            &refs,
        )
        .await
        .map_err(OpenError::Migration)
}

/// Apply or verify the vault migration using the default `neotales-dbapi-sqlite` pool provider.
///
/// # Errors
/// Returns [`OpenError::Migration`] on failure.
pub async fn migrate(provider: &SqlitePoolProvider) -> Result<(), OpenError> {
    migrate_with_pool(provider).await
}
