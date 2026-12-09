//! Secondary audit sink migration.

use neotales_dbapi::Dialect;
use neotales_migration::{Migration, Migrations};
use vaelx_audit_sink_dbapi::AuditMigrationSpec;
use vaelx_laravel_dbapi::MigrationModule;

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
    fn audit_module_constructs_cleanly() {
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
