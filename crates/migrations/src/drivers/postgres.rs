//! Vault schema definitions and migration execution.

use std::time::Duration;

use crate::{VAULT_TABLE_NAMES, render_vault_meta_seed, render_vault_schema};
use neotales_dbapi::{Dialect, Pool as DbPool};
use neotales_migration::{Migration, Migrations};
use neotales_migration_postgres::PostgresBackend;

pub use super::postgres_triggers::POSTGRES_VAULT_TRIGGERS;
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
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/postgres/rust-v1";
const MIGRATION_LEDGER: &str = crate::vault::VAULT_MIGRATION_LEDGER;
const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Render the full PostgreSQL vault schema (27 tables, 51 indexes, `vault_meta` seed, and
/// defense-in-depth PL/pgSQL triggers) from the shared DB-agnostic Rust blueprints.
#[must_use]
pub fn render_postgres_schema() -> String {
    format!(
        "{}\n\n{}\n\n{}",
        render_vault_schema(Dialect::Postgres),
        render_vault_meta_seed(Dialect::Postgres, 3),
        POSTGRES_VAULT_TRIGGERS
    )
}

fn managed_objects() -> Vec<(&'static str, &'static str)> {
    VAULT_TABLE_NAMES
        .iter()
        .chain(crate::ext::access::TABLES.iter())
        .chain(crate::ext::remote::TABLES.iter())
        .chain(crate::ext::pki::TABLES.iter())
        .chain(crate::ext::jit::TABLES.iter())
        .chain(crate::ext::wrap::TABLES.iter())
        .map(|table| (SCHEMA_NAME, *table))
        .collect()
}

/// Build the checksum-stable vault migration collection.
///
/// # Errors
/// Returns an invalid-definitions error if migration construction fails.
pub fn vault_migrations() -> Result<Migrations, neotales_migration_postgres::Error> {
    let v1 = Migration::new(1, "vault_schema", render_postgres_schema(), None)
        .map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)?;
    let mut all = vec![v1];
    all.extend(crate::ext::access::migrations(Dialect::Postgres));
    all.extend(crate::ext::remote::migrations(Dialect::Postgres));
    all.extend(crate::ext::pki::migrations(Dialect::Postgres));
    all.extend(crate::ext::jit::migrations(Dialect::Postgres));
    all.extend(crate::ext::wrap::migrations(Dialect::Postgres));
    Migrations::new(all).map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)
}

/// Apply the PostgreSQL vault schema migrations on `pool` using `vault_schema_history`.
///
/// # Errors
/// Returns [`PostgresMigrationError::Migration`] if the ledger or schema check fails.
pub async fn migrate(pool: &dyn DbPool) -> Result<(), PostgresMigrationError> {
    let backend = PostgresBackend::new(SCHEMA_NAME, MIGRATION_LEDGER, MIGRATION_LOCK_TIMEOUT)
        .map_err(PostgresMigrationError::Migration)?;
    let coll = vault_migrations().map_err(PostgresMigrationError::Migration)?;
    let managed = managed_objects();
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
