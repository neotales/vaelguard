//! Vault schema definitions and migration execution (Mark 2).
//!
//! Supports both store formats on SQLite: [`StoreFormat::LocalSqlite`]
//! (strictly one vault/scope via `singleton`) and
//! [`StoreFormat::RemoteServer`] (multi-vault single instance). The two
//! layouts share one migration engine; only the `singleton` columns and
//! the server-only tables differ.

use crate::vault_schema::StoreFormat;
use crate::{render_vault_drop, render_vault_meta_seed, render_vault_schema, vault_table_names};
use neotales_dbapi::{Dialect, SqlitePool};
use neotales_dbapi_sqlite::SqlitePoolProvider;
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;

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
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/sqlite/mark2";
const MIGRATION_LEDGER: &str = crate::vault::VAULT_MIGRATION_LEDGER;
const MIGRATION_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Render the full net-new SQLite Mark 2 vault schema for `format`
/// (tables, indexes, and the `vault_meta` seed).
///
/// Returns `None` if the underlying fail-closed renderer returns `None`.
#[must_use]
pub fn render_sqlite_schema(format: StoreFormat) -> Option<String> {
    Some(format!(
        "{}\n\n{}",
        render_vault_schema(Dialect::Sqlite, format)?,
        render_vault_meta_seed(Dialect::Sqlite, format)?
    ))
}

fn managed_objects(format: StoreFormat) -> Vec<String> {
    let mut out: Vec<String> = vault_table_names(format)
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    out.extend(crate::vault_index_names_for(format));
    out
}

/// Build the single-migration Mark 2 vault collection for `format`.
///
/// # Errors
/// Returns a configuration error if the migration definitions are invalid.
pub fn vault_migrations(
    format: StoreFormat,
) -> Result<Migrations, neotales_migration_sqlite::Error> {
    let schema = Migration::new(
        1,
        "vault_schema_mark2",
        render_sqlite_schema(format).ok_or(neotales_migration_sqlite::Error::Configuration)?,
        Some(
            render_vault_drop(Dialect::Sqlite, format)
                .ok_or(neotales_migration_sqlite::Error::Configuration)?,
        ),
    )
    .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    Migrations::new(vec![schema]).map_err(|_| neotales_migration_sqlite::Error::Configuration)
}

/// Apply or verify the vault migration through an existing `neotales-dbapi` SQLite pool.
///
/// Uses the `"vault"` module in `vault_schema_history`, keeping it completely disjoint from
/// `"auth"` (`auth_schema_history`) so single-DB and split-DB deployments behave identically.
///
/// # Errors
/// Returns [`SqliteMigrationError::Migration`] if migration or ledger verification fails.
pub async fn migrate_with_pool(
    provider: &dyn SqlitePool,
    format: StoreFormat,
) -> Result<(), SqliteMigrationError> {
    let backend = SqliteBackend::new(MIGRATION_LEDGER, MIGRATION_BUSY_TIMEOUT_MS)
        .map_err(SqliteMigrationError::Migration)?;
    let migrations = vault_migrations(format).map_err(SqliteMigrationError::Migration)?;
    let owned = managed_objects(format);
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
pub async fn migrate(
    provider: &SqlitePoolProvider,
    format: StoreFormat,
) -> Result<(), SqliteMigrationError> {
    migrate_with_pool(provider, format).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_table_names;
    use neotales_dbapi::{Pool as _, QueryOptions};
    use neotales_dbapi_sqlite::SqliteConfig;

    #[tokio::test]
    async fn both_formats_migrate_and_reopen() {
        for format in StoreFormat::ALL {
            let dir = tempfile::tempdir().expect("temporary database");
            let provider =
                SqlitePoolProvider::connect(SqliteConfig::new(dir.path().join("vault.sqlite")))
                    .await
                    .expect("pool");
            migrate_with_pool(&provider, format)
                .await
                .expect("apply mark2 schema");
            migrate_with_pool(&provider, format)
                .await
                .expect("idempotent reopen");
            let mut session = provider.acquire_async().await.expect("session");
            let row = session
                .fetch_first_async(
                    "SELECT schema_version, min_reader_version, store_format FROM vault_meta",
                    QueryOptions::new(),
                )
                .await
                .expect("metadata")
                .expect("singleton");
            assert_eq!(row.read::<i64>("schema_version").expect("version"), 1);
            assert_eq!(row.read::<i64>("min_reader_version").expect("reader"), 1);
            assert_eq!(
                row.read::<String>("store_format").expect("format"),
                format.as_str()
            );
            for table in vault_table_names(format) {
                session
                    .fetch_all_async(&format!("SELECT * FROM {table}"), QueryOptions::new())
                    .await
                    .unwrap_or_else(|_| panic!("table {table} for {format:?}"));
            }
            if format == StoreFormat::LocalSqlite {
                let err = session
                    .fetch_all_async("SELECT * FROM vault_member", QueryOptions::new())
                    .await;
                assert!(err.is_err(), "local schema must omit server tables");
            }
        }
    }

    #[test]
    fn migration_is_single_v1_for_both_formats() {
        for format in StoreFormat::ALL {
            let migrations = vault_migrations(format).expect("definitions");
            assert_eq!(migrations.as_slice().len(), 1);
            assert_eq!(migrations.as_slice()[0].version(), 1);
            assert!(migrations.as_slice()[0].up_sql().contains("vault_secret"));
        }
    }
}
