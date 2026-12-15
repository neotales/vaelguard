//! Vault schema definitions and migration execution (Mark 2).
//!
//! PostgreSQL migration connections run with `search_path = ''`, so every
//! table reference (including foreign-key targets and the `vault_meta`
//! seed) is qualified with `public.`.

use std::time::Duration;

use crate::vault_schema::StoreFormat;
use crate::{render_vault_drop, render_vault_meta_seed, render_vault_schema, vault_table_names};
use neotales_dbapi::{Dialect, Pool as DbPool};
use neotales_migration::{Migration, Migrations};
use neotales_migration_postgres::PostgresBackend;

pub use crate::vault::SUPPORTED_SCHEMA_VERSION;

/// Sanitized PostgreSQL migration failure.
#[derive(Debug)]
pub enum PostgresMigrationError {
    /// Migration execution or ledger verification failed.
    Migration(neotales_migration_postgres::Error),
}

impl std::fmt::Display for PostgresMigrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Migration(error) => write!(f, "migration error: {error}"),
        }
    }
}

impl std::error::Error for PostgresMigrationError {}

const SCHEMA_NAME: &str = "public";
const MIGRATION_MODULE: &str = "vault";
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/postgres/mark2";
const MIGRATION_LEDGER: &str = crate::vault::VAULT_MIGRATION_LEDGER;
const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Render the full PostgreSQL Mark 2 vault schema for `format` (tables,
/// indexes, and the `vault_meta` seed), with every table qualified by
/// `public.`.
///
/// Returns `None` if the underlying fail-closed renderer returns `None`.
#[must_use]
pub fn render_postgres_schema(format: StoreFormat) -> Option<String> {
    Some(format!(
        "{}\n\n{}",
        render_vault_schema(Dialect::Postgres, format)?,
        render_vault_meta_seed(Dialect::Postgres, format)?
    ))
}

fn managed_objects(format: StoreFormat) -> Vec<(&'static str, &'static str)> {
    vault_table_names(format)
        .iter()
        .map(|table| (SCHEMA_NAME, *table))
        .collect()
}

/// Build the single-migration Mark 2 vault collection for `format`.
///
/// # Errors
/// Returns an invalid-definitions error if migration construction fails.
pub fn vault_migrations(
    format: StoreFormat,
) -> Result<Migrations, neotales_migration_postgres::Error> {
    let schema = Migration::new(
        1,
        "vault_schema_mark2",
        render_postgres_schema(format)
            .ok_or(neotales_migration_postgres::Error::InvalidDefinitions)?,
        Some(
            render_vault_drop(Dialect::Postgres, format)
                .ok_or(neotales_migration_postgres::Error::InvalidDefinitions)?,
        ),
    )
    .map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)?;
    Migrations::new(vec![schema])
        .map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)
}

/// Apply the PostgreSQL vault schema migrations on `pool` using `vault_schema_history`.
///
/// # Errors
/// Returns [`PostgresMigrationError::Migration`] if the ledger or schema check fails.
pub async fn migrate(pool: &dyn DbPool, format: StoreFormat) -> Result<(), PostgresMigrationError> {
    let backend = PostgresBackend::new(SCHEMA_NAME, MIGRATION_LEDGER, MIGRATION_LOCK_TIMEOUT)
        .map_err(PostgresMigrationError::Migration)?;
    let coll = vault_migrations(format).map_err(PostgresMigrationError::Migration)?;
    let managed = managed_objects(format);
    backend
        .up(
            pool,
            MIGRATION_MODULE,
            &coll,
            MIGRATION_FINGERPRINT,
            &managed,
        )
        .await
        .map_err(PostgresMigrationError::Migration)?;
    Ok(())
}
