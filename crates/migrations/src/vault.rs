//! Portable vault migration.

#[cfg(feature = "server")]
use crate::schema::PORTABLE_DIALECTS;
#[cfg(feature = "server")]
use crate::{VAULT_TABLE_NAMES, render_vault_drop, render_vault_meta_seed, render_vault_schema};
#[cfg(feature = "server")]
use neotales_migration::{Migration, Migrations};
#[cfg(feature = "server")]
use vaelx_laravel_dbapi::MigrationModule;

/// Highest `vault_meta.schema_version` supported by vaelguard.
pub const SUPPORTED_SCHEMA_VERSION: i64 = 3;

/// Ledger shared by the SQLite and PostgreSQL vault migration drivers.
pub const VAULT_MIGRATION_LEDGER: &str = "vault_schema_history";

/// Build a dialect-portable [`MigrationModule`] for all 27 `vault_*` tables and 51 indexes
/// rendered from pure Rust [`crate::schema::TableBlueprint`] definitions across SQLite, PostgreSQL, MySQL,
/// MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1.
///
/// Used directly by `MigrationRegistry` for MySQL, MariaDB, MSSQL, and libSQL providers (while
/// SQLite and PostgreSQL additionally install their defense-in-depth database triggers via
/// the `sqlite` and `postgres` drivers in `vaelguard-store`).
///
/// # Errors
/// Returns an error string if any dialect migration fails validation.
#[cfg(feature = "server")]
pub fn vaelguard_vault_module() -> Result<MigrationModule, &'static str> {
    let mut module = MigrationModule::new("vaelguard_vault", "vaelguard-vault/v1")
        .map_err(|_| "invalid vault module")?
        .managed_objects(VAULT_TABLE_NAMES);

    for dialect in PORTABLE_DIALECTS {
        let mut up = render_vault_schema(dialect);
        up.push('\n');
        up.push_str(&render_vault_meta_seed(dialect, SUPPORTED_SCHEMA_VERSION));
        let down = render_vault_drop(dialect);
        let mig = Migration::new(1, "vaelguard_vault_schema", up, Some(down))
            .map_err(|_| "invalid vault migration")?;
        let collection = Migrations::new(vec![mig]).map_err(|_| "invalid vault migration set")?;
        module = module.dialect(dialect, collection);
    }

    Ok(module)
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;

    #[test]
    fn vault_module_constructs_cleanly() {
        let vault = vaelguard_vault_module().expect("vault module");
        for dialect in PORTABLE_DIALECTS {
            assert!(vault.supports_dialect(dialect));
        }
    }
}
