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
        render_vault_meta_seed(Dialect::Sqlite, 3),
        SQLITE_VAULT_TRIGGERS
    )
}

fn managed_objects() -> Vec<String> {
    let mut out: Vec<String> = VAULT_TABLE_NAMES.iter().map(|s| (*s).to_owned()).collect();
    out.extend(vault_index_names());
    out.extend(SQLITE_TRIGGER_NAMES.iter().map(|s| (*s).to_owned()));
    for blueprint in crate::ext::access::blueprints() {
        out.push(blueprint.name().to_owned());
        out.extend(blueprint.index_names().map(str::to_owned));
    }
    for blueprint in crate::ext::remote::blueprints() {
        out.push(blueprint.name().to_owned());
        out.extend(blueprint.index_names().map(str::to_owned));
    }
    for blueprint in crate::ext::pki::blueprints() {
        out.push(blueprint.name().to_owned());
        out.extend(blueprint.index_names().map(str::to_owned));
    }
    for blueprint in crate::ext::jit::blueprints() {
        out.push(blueprint.name().to_owned());
        out.extend(blueprint.index_names().map(str::to_owned));
    }
    for blueprint in crate::ext::wrap::blueprints() {
        out.push(blueprint.name().to_owned());
        out.extend(blueprint.index_names().map(str::to_owned));
    }
    out
}

/// Build the checksum-stable vault migration collection.
///
/// # Errors
/// Returns a configuration error if the migration definitions are invalid.
pub fn vault_migrations() -> Result<Migrations, neotales_migration_sqlite::Error> {
    let v1 = Migration::new(1, "vault_schema", render_sqlite_schema(), None)
        .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    let mut all = vec![v1];
    all.extend(crate::ext::access::migrations(Dialect::Sqlite));
    all.extend(crate::ext::remote::migrations(Dialect::Sqlite));
    all.extend(crate::ext::pki::migrations(Dialect::Sqlite));
    all.extend(crate::ext::jit::migrations(Dialect::Sqlite));
    all.extend(crate::ext::wrap::migrations(Dialect::Sqlite));
    Migrations::new(all).map_err(|_| neotales_migration_sqlite::Error::Configuration)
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

#[cfg(test)]
mod tests {
    use super::*;
    use neotales_dbapi::{Pool as _, QueryOptions};
    use neotales_dbapi_sqlite::SqliteConfig;

    #[tokio::test]
    async fn existing_frozen_v1_upgrades_to_extensions_and_reopens() {
        let dir = tempfile::tempdir().expect("temporary database");
        let provider =
            SqlitePoolProvider::connect(SqliteConfig::new(dir.path().join("upgrade.sqlite")))
                .await
                .expect("pool");
        let all = vault_migrations().expect("definitions");
        let v1 = Migrations::new(vec![all.as_slice()[0].clone()]).expect("frozen v1");
        let mut objects = VAULT_TABLE_NAMES
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>();
        objects.extend(vault_index_names());
        objects.extend(SQLITE_TRIGGER_NAMES.iter().map(|s| (*s).to_owned()));
        let refs = objects.iter().map(String::as_str).collect::<Vec<_>>();
        SqliteBackend::new(MIGRATION_LEDGER, MIGRATION_BUSY_TIMEOUT_MS)
            .expect("backend")
            .up_with_pool(
                &provider,
                MIGRATION_MODULE,
                &v1,
                MIGRATION_FINGERPRINT,
                &refs,
            )
            .await
            .expect("apply only frozen v1");
        {
            let mut session = provider.acquire_async().await.expect("session");
            let row = session
                .fetch_first_async("SELECT schema_version FROM vault_meta", QueryOptions::new())
                .await
                .expect("metadata")
                .expect("singleton");
            assert_eq!(row.read::<i64>("schema_version").expect("version"), 3);
        }
        migrate_with_pool(&provider)
            .await
            .expect("upgrade extensions");
        migrate_with_pool(&provider)
            .await
            .expect("idempotent reopen");
        let mut session = provider.acquire_async().await.expect("session");
        let row = session
            .fetch_first_async(
                "SELECT schema_version, min_reader_version FROM vault_meta",
                QueryOptions::new(),
            )
            .await
            .expect("metadata")
            .expect("singleton");
        assert_eq!(
            row.read::<i64>("schema_version").expect("version"),
            SUPPORTED_SCHEMA_VERSION
        );
        assert_eq!(row.read::<i64>("min_reader_version").expect("reader"), 3);
        for table in crate::ext::access::TABLES
            .into_iter()
            .chain(crate::ext::remote::TABLES)
            .chain(crate::ext::pki::TABLES)
            .chain(crate::ext::jit::TABLES)
            .chain(crate::ext::wrap::TABLES)
        {
            session
                .fetch_all_async(&format!("SELECT id FROM {table}"), QueryOptions::new())
                .await
                .expect("extension table");
        }
    }
}
