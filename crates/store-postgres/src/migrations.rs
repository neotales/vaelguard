//! Vault schema definitions and migration execution.

use std::time::Duration;

use neotales_dbapi::{Dialect, Pool as DbPool};
use neotales_migration::{Migration, Migrations};
use neotales_migration_postgres::PostgresBackend;
use vaelguard_store_dbapi::{VAULT_TABLE_NAMES, render_vault_meta_seed, render_vault_schema};

use crate::open::OpenError;
use crate::triggers::POSTGRES_VAULT_TRIGGERS;

/// Highest `vault_meta.schema_version` supported by this crate.
pub const SUPPORTED_SCHEMA_VERSION: i64 = 3;

const SCHEMA_NAME: &str = "public";
const MIGRATION_MODULE: &str = "vault";
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/postgres/rust-v1";
const MIGRATION_LEDGER: &str = "vault_schema_history";
const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Render the full PostgreSQL vault schema (27 tables, 51 indexes, `vault_meta` seed, and
/// defense-in-depth PL/pgSQL triggers) from the shared DB-agnostic Rust blueprints.
#[must_use]
pub fn render_postgres_schema() -> String {
    format!(
        "{}\n\n{}\n\n{}",
        render_vault_schema(Dialect::Postgres),
        render_vault_meta_seed(Dialect::Postgres, SUPPORTED_SCHEMA_VERSION),
        POSTGRES_VAULT_TRIGGERS
    )
}

fn managed_objects() -> Vec<(&'static str, &'static str)> {
    VAULT_TABLE_NAMES
        .iter()
        .map(|table| (SCHEMA_NAME, *table))
        .collect()
}

pub(crate) fn vault_migrations() -> Result<Migrations, neotales_migration_postgres::Error> {
    let v1 = Migration::new(1, "vault_schema", render_postgres_schema(), None)
        .map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)?;
    Migrations::new(vec![v1]).map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)
}

/// Apply the PostgreSQL vault schema migrations on `pool` using `vault_schema_history`.
///
/// # Errors
/// Returns [`OpenError::Migration`] if the migration ledger or schema check fails.
pub async fn migrate(pool: &dyn DbPool) -> Result<(), OpenError> {
    let backend = PostgresBackend::new(SCHEMA_NAME, MIGRATION_LEDGER, MIGRATION_LOCK_TIMEOUT)
        .map_err(OpenError::Migration)?;
    let coll = vault_migrations().map_err(OpenError::Migration)?;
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
        .map_err(OpenError::Migration)?;
    Ok(())
}
