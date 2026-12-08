//! DB-agnostic Rust schema & table blueprint modules for `vaelguard-server` (`vg_system_bootstrap`
//! and `vaelx_audit_events`), powered by [`vaelguard_store_dbapi::schema`].

use neotales_dbapi::Dialect;
use neotales_migration::{Migration, Migrations};
use vaelguard_store_dbapi::{
    VAULT_TABLE_NAMES, render_vault_drop, render_vault_meta_seed, render_vault_schema,
};
use vaelguard_store_sqlite::SUPPORTED_SCHEMA_VERSION;
use vaelx_audit_sink_dbapi::AuditMigrationSpec;
use vaelx_laravel_dbapi::MigrationModule;

pub use vaelguard_store_dbapi::schema::{
    CheckExpr, ColumnDef, ColumnType, OnDelete, PORTABLE_DIALECTS, TableBlueprint,
};

/// Build the DB-agnostic [`TableBlueprint`] for `vg_system_bootstrap`.
#[must_use]
pub fn vg_system_bootstrap_blueprint() -> TableBlueprint {
    TableBlueprint::new("vg_system_bootstrap")
        .column(
            TableBlueprint::bigint("singleton")
                .primary_key()
                .check("singleton = 1"),
        )
        .column(
            TableBlueprint::uuid_bytes("user_id")
                .not_null()
                .references("auth_user", "id"),
        )
        .column(TableBlueprint::timestamp_text("completed_at").not_null())
}

/// Build a dialect-portable [`MigrationModule`] for `vg_system_bootstrap` across SQLite,
/// PostgreSQL, MySQL, MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1.
///
/// # Errors
/// Returns an error string if the migration definition fails validation.
pub fn vaelguard_bootstrap_module() -> Result<MigrationModule, &'static str> {
    let bp = vg_system_bootstrap_blueprint();
    let mut module = MigrationModule::new("vaelguard_bootstrap", "vaelguard-bootstrap/v1")
        .map_err(|_| "invalid bootstrap module")?
        .managed_objects(["vg_system_bootstrap"]);

    for dialect in PORTABLE_DIALECTS {
        // Preserve the published v1 checksum on MySQL databases: inline
        // REFERENCES was accepted but ignored. Add the real FK in v2 instead of
        // rewriting a migration that may already precede a failed vault boot.
        let up = if dialect == Dialect::MySql {
            "CREATE TABLE vg_system_bootstrap (\n    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),\n    user_id BINARY(16) NOT NULL CHECK (octet_length(user_id) = 16) REFERENCES auth_user(id) ON DELETE RESTRICT,\n    completed_at VARCHAR(32) NOT NULL\n);".to_owned()
        } else {
            bp.render_create(dialect)
        };
        let down = bp.render_drop(dialect);
        let mig = Migration::new(1, "vg_system_bootstrap", up, Some(down))
            .map_err(|_| "invalid bootstrap migration")?;
        let mut migrations = vec![mig];
        if dialect == Dialect::MySql {
            migrations.push(
                Migration::new(
                    2,
                    "vg_system_bootstrap_user_fk",
                    "ALTER TABLE vg_system_bootstrap ADD CONSTRAINT vg_system_bootstrap_user_fk FOREIGN KEY (user_id) REFERENCES auth_user(id) ON DELETE RESTRICT;",
                    Some("ALTER TABLE vg_system_bootstrap DROP FOREIGN KEY vg_system_bootstrap_user_fk;".to_owned()),
                )
                .map_err(|_| "invalid bootstrap foreign key migration")?,
            );
        }
        let collection =
            Migrations::new(migrations).map_err(|_| "invalid bootstrap migration set")?;
        module = module.dialect(dialect, collection);
    }

    Ok(module)
}

/// Build a dialect-portable [`MigrationModule`] for all 27 `vault_*` tables and 51 indexes
/// rendered from pure Rust [`TableBlueprint`] definitions across SQLite, PostgreSQL, MySQL,
/// MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1.
///
/// Used directly by `MigrationRegistry` for MySQL, MariaDB, MSSQL, and libSQL providers (while
/// SQLite and PostgreSQL additionally install their defense-in-depth database triggers via
/// `vaelguard-store-sqlite` and `vaelguard-store-postgres`).
///
/// # Errors
/// Returns an error string if any dialect migration fails validation.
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

/// Default table name for the `vaelx-audit-sink-dbapi` secondary audit sink.
pub const VAELX_AUDIT_TABLE: &str = "vaelx_audit_events";

/// Build a dialect-portable [`MigrationModule`] for `vaelx_audit_events` using
/// [`vaelx_audit_sink_dbapi::AuditMigrationSpec`].
///
/// # Errors
/// Returns an error string if any dialect migration fails validation.
pub fn vaelguard_audit_sink_module() -> Result<MigrationModule, &'static str> {
    let mut module = MigrationModule::new("vaelx_audit", "vaelx-audit/v1")
        .map_err(|_| "invalid audit module")?
        .managed_objects([VAELX_AUDIT_TABLE]);
    for dialect in [
        Dialect::Sqlite,
        Dialect::Postgres,
        Dialect::MySql,
        Dialect::MariaDb,
        Dialect::Mssql,
        Dialect::LibSql,
        Dialect::D1,
    ] {
        // D1 uses SQLite DDL, but cannot run this server's interactive pool transactions.
        let ddl_dialect = if dialect == Dialect::D1 {
            Dialect::Sqlite
        } else {
            dialect
        };
        let spec = AuditMigrationSpec::new(ddl_dialect, VAELX_AUDIT_TABLE)
            .map_err(|_| "invalid audit migration spec")?;
        let migrations = if dialect == Dialect::Postgres {
            // `neotales-migration-postgres` runs with `search_path = ''`, so schema-qualify `public.`.
            let qualified_up = spec
                .sql
                .replace(
                    &format!("CREATE TABLE IF NOT EXISTS {VAELX_AUDIT_TABLE}"),
                    &format!("CREATE TABLE IF NOT EXISTS public.{VAELX_AUDIT_TABLE}"),
                )
                .replace(
                    &format!("ON {VAELX_AUDIT_TABLE}"),
                    &format!("ON public.{VAELX_AUDIT_TABLE}"),
                );
            let qualified_down = format!("DROP TABLE IF EXISTS public.{VAELX_AUDIT_TABLE};");
            let mig = Migration::new(1, "vaelx_audit_events", qualified_up, Some(qualified_down))
                .map_err(|_| "invalid audit postgres migration")?;
            Migrations::new(vec![mig]).map_err(|_| "invalid audit migrations")?
        } else {
            spec.into_migrations()
                .map_err(|_| "invalid audit migrations")?
        };
        module = module.dialect(dialect, migrations);
    }
    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_blueprint_renders_all_seven_dialects() {
        let bp = vg_system_bootstrap_blueprint();
        for dialect in PORTABLE_DIALECTS {
            let sql = bp.render_create(dialect);
            assert!(
                sql.contains("CREATE TABLE vg_system_bootstrap (")
                    || sql.contains("CREATE TABLE public.vg_system_bootstrap ("),
                "unexpected DDL for {dialect:?}: {sql}"
            );
            assert!(sql.contains("singleton"));
            assert!(sql.contains("user_id"));
            assert!(sql.contains("completed_at"));
        }
        assert!(bp.render_create(Dialect::Postgres).contains("BYTEA"));
        assert!(bp.render_create(Dialect::Mssql).contains("VARBINARY(16)"));
        assert!(bp.render_create(Dialect::MySql).contains("VARCHAR(32)"));
    }

    #[test]
    fn migration_modules_construct_cleanly() {
        let boot = vaelguard_bootstrap_module().expect("bootstrap module");
        for dialect in PORTABLE_DIALECTS {
            assert!(boot.supports_dialect(dialect));
        }

        let vault = vaelguard_vault_module().expect("vault module");
        for dialect in PORTABLE_DIALECTS {
            assert!(vault.supports_dialect(dialect));
        }

        let audit = vaelguard_audit_sink_module().expect("audit module");
        assert!(audit.supports_dialect(Dialect::Sqlite));
        assert!(audit.supports_dialect(Dialect::Postgres));
        assert!(audit.supports_dialect(Dialect::MySql));
        assert!(audit.supports_dialect(Dialect::MariaDb));
        assert!(audit.supports_dialect(Dialect::Mssql));
        assert!(audit.supports_dialect(Dialect::LibSql));
        assert!(audit.supports_dialect(Dialect::D1));
    }
}
