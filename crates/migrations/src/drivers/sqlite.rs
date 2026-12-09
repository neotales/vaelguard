//! Vault schema definitions and migration execution.

use crate::{VAULT_TABLE_NAMES, render_vault_meta_seed, render_vault_schema, vault_index_names};
use neotales_dbapi::{Dialect, SqlitePool};
use neotales_dbapi_sqlite::SqlitePoolProvider;
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;

pub use super::sqlite_triggers::{SQLITE_TRIGGER_NAMES, SQLITE_VAULT_TRIGGERS};
pub use crate::vault::SUPPORTED_SCHEMA_VERSION;

/// Sanitized SQLite migration failure.
#[derive(Debug)]
pub enum SqliteMigrationError {
    /// Migration execution or ledger verification failed.
    Migration(neotales_migration_sqlite::Error),
}

impl std::fmt::Display for SqliteMigrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Migration(error) => write!(f, "migration error: {error}"),
        }
    }
}

impl std::error::Error for SqliteMigrationError {}

const MIGRATION_MODULE: &str = "vault";
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/sqlite/rust-v1";
const MIGRATION_LEDGER: &str = crate::vault::VAULT_MIGRATION_LEDGER;
const MIGRATION_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Render the full net-new SQLite vault schema (27 tables, 51 indexes, `vault_meta` seed, and
/// defense-in-depth SQLite triggers) from the shared DB-agnostic Rust [`crate::TableBlueprint`]s.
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

/// Build the checksum-stable vault migration collection.
///
/// # Errors
/// Returns a configuration error if the migration definitions are invalid.
pub fn vault_migrations() -> Result<Migrations, neotales_migration_sqlite::Error> {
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
/// Returns [`SqliteMigrationError::Migration`] if migration or ledger verification fails.
pub async fn migrate_with_pool(provider: &dyn SqlitePool) -> Result<(), SqliteMigrationError> {
    let backend = SqliteBackend::new(MIGRATION_LEDGER, MIGRATION_BUSY_TIMEOUT_MS)
        .map_err(SqliteMigrationError::Migration)?;
    let migrations = vault_migrations().map_err(SqliteMigrationError::Migration)?;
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
        .map_err(SqliteMigrationError::Migration)
}

/// Apply or verify the vault migration using the default `neotales-dbapi-sqlite` pool provider.
///
/// # Errors
/// Returns [`SqliteMigrationError::Migration`] on failure.
pub async fn migrate(provider: &SqlitePoolProvider) -> Result<(), SqliteMigrationError> {
    migrate_with_pool(provider).await
}
