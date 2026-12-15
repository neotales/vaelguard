//! Portable vault migration (Mark 2 clean slate).

#[cfg(feature = "server")]
use crate::schema::PORTABLE_DIALECTS;
#[cfg(feature = "server")]
use crate::vault_schema::{
    REMOTE_VAULT_TABLE_NAMES, StoreFormat, render_vault_drop, render_vault_meta_seed,
    render_vault_schema,
};
#[cfg(feature = "server")]
use neotales_migration::{Migration, Migrations};
#[cfg(feature = "server")]
use vaelx_laravel_dbapi::MigrationModule;

/// Highest `vault_meta.schema_version` supported by vaelguard (Mark 2).
pub const SUPPORTED_SCHEMA_VERSION: i64 = 1;

/// Minimum `vault_meta.min_reader_version` a Mark 2 reader requires.
pub const MIN_READER_VERSION: i64 = 1;

/// `vault_meta.schema_family` value for the Mark 2 clean-slate schema.
pub const SCHEMA_FAMILY: &str = "vgmk2";

/// Ledger shared by the SQLite and PostgreSQL vault migration drivers.
pub const VAULT_MIGRATION_LEDGER: &str = "vault_schema_history";

/// Build a dialect-portable [`MigrationModule`] for the Mark 2
/// `remote_server` vault schema rendered from pure Rust
/// [`crate::schema::TableBlueprint`] definitions across SQLite, PostgreSQL,
/// MySQL, MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1.
///
/// Module identity is `vaelguard_vault_mark2` / `vaelguard-vault/mark2`;
/// pre-Mark-2 `vaelguard-vault/v1` databases fail closed against it.
///
/// # Errors
/// Returns an error string if any dialect migration fails validation.
#[cfg(feature = "server")]
pub fn vaelguard_vault_module() -> Result<MigrationModule, &'static str> {
    let mut module = MigrationModule::new("vaelguard_vault_mark2", "vaelguard-vault/mark2")
        .map_err(|_| "invalid vault module")?
        .managed_objects(REMOTE_VAULT_TABLE_NAMES);

    for dialect in PORTABLE_DIALECTS {
        let mut up = render_vault_schema(dialect, StoreFormat::RemoteServer)
            .ok_or("unsupported vault dialect")?;
        up.push('\n');
        up.push_str(
            &render_vault_meta_seed(dialect, StoreFormat::RemoteServer)
                .ok_or("unsupported vault dialect")?,
        );
        let down = render_vault_drop(dialect, StoreFormat::RemoteServer)
            .ok_or("unsupported vault dialect")?;
        let mig = Migration::new(1, "vault_schema_mark2", up, Some(down))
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
        assert_eq!(vault.name(), "vaelguard_vault_mark2");
        for dialect in PORTABLE_DIALECTS {
            assert!(vault.supports_dialect(dialect));
        }
    }

    #[test]
    fn mark2_constants_are_pinned() {
        assert_eq!(SUPPORTED_SCHEMA_VERSION, 1);
        assert_eq!(MIN_READER_VERSION, 1);
        assert_eq!(SCHEMA_FAMILY, "vgmk2");
        assert_eq!(VAULT_MIGRATION_LEDGER, "vault_schema_history");
    }
}
