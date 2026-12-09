//! Portable server schema definitions and checksum-stable migration modules.
//!
//! Bootstrap uses upstream schema plans; vault retains its compatibility renderer.
//! Published bootstrap migrations remain frozen (see `SCHEMA.md`).

use neotales_dbapi::Dialect;
use neotales_dbapi::query::Expr;
use neotales_dbapi::schema::{CreateTable, SchemaBuilder, SchemaPlan};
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

/// Define `vg_system_bootstrap` using the upstream schema builder.
///
/// Explicit types preserve our binary UUID and text timestamp storage contract;
/// upstream `uuid()` / `timestamp()` use different native representations.
/// MSSQL requires `NO ACTION`, not `RESTRICT`. PostgreSQL migration connections
/// have an empty search path, so both the table and FK target are qualified.
#[must_use]
pub fn vg_system_bootstrap_blueprint(dialect: Dialect) -> CreateTable {
    let (table, user_table, integer, binary, timestamp, length) = match dialect {
        Dialect::Postgres => (
            "public.vg_system_bootstrap",
            "public.auth_user",
            "BIGINT",
            "BYTEA",
            "TEXT",
            "octet_length(user_id) = 16",
        ),
        Dialect::MySql | Dialect::MariaDb => (
            "vg_system_bootstrap",
            "auth_user",
            "BIGINT",
            "BINARY(16)",
            "VARCHAR(32)",
            "octet_length(user_id) = 16",
        ),
        Dialect::Mssql => (
            "vg_system_bootstrap",
            "auth_user",
            "BIGINT",
            "VARBINARY(16)",
            "NVARCHAR(32)",
            "DATALENGTH(user_id) = 16",
        ),
        _ => (
            "vg_system_bootstrap",
            "auth_user",
            "INTEGER",
            "BLOB",
            "TEXT",
            "length(user_id) = 16",
        ),
    };
    CreateTable::new(table, |table| {
        table.custom_type("singleton", integer).primary();
        table.check("vg_bootstrap_singleton", Expr::raw("singleton = 1", vec![]));
        table.custom_type("user_id", binary);
        table.check("vg_bootstrap_user_id_length", Expr::raw(length, vec![]));
        let fk = table.foreign("user_id").references(user_table, "id");
        if dialect == Dialect::Mssql {
            fk.no_action_on_delete();
        } else {
            fk.restrict_on_delete();
        }
        table.custom_type("completed_at", timestamp);
    })
}

/// Build the current bootstrap schema plan, suitable for upstream migration compilation.
///
/// Existing ledgers must use [`vaelguard_bootstrap_module`] instead: replacing
/// historical SQL with equivalent newly formatted SQL changes its checksum.
#[must_use]
pub fn vg_system_bootstrap_schema(dialect: Dialect) -> SchemaPlan {
    SchemaBuilder::new()
        .op(vg_system_bootstrap_blueprint(dialect))
        .build()
}

/// Build a dialect-portable [`MigrationModule`] for `vg_system_bootstrap` across SQLite,
/// PostgreSQL, MySQL, MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1.
///
/// # Errors
/// Returns an error string if the migration definition fails validation.
pub fn vaelguard_bootstrap_module() -> Result<MigrationModule, &'static str> {
    let mut module = MigrationModule::new("vaelguard_bootstrap", "vaelguard-bootstrap/v1")
        .map_err(|_| "invalid bootstrap module")?
        .managed_objects(["vg_system_bootstrap"]);

    for dialect in PORTABLE_DIALECTS {
        // Preserve the published v1 checksum on MySQL databases: inline
        // REFERENCES was accepted but ignored. Add the real FK in v2 instead of
        // rewriting a migration that may already precede a failed vault boot.
        let up = legacy_bootstrap_sql(dialect).0.to_owned();
        let down = legacy_bootstrap_sql(dialect).1.to_owned();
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

// Historical v1 SQL is deliberately independent of either schema compiler.
// Case, whitespace, inline constraints, and down SQL all participate in the ledger checksum.
fn legacy_bootstrap_sql(dialect: Dialect) -> (&'static str, &'static str) {
    match dialect {
        Dialect::Postgres => (
            "CREATE TABLE public.vg_system_bootstrap (\n    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),\n    user_id BYTEA NOT NULL CHECK (octet_length(user_id) = 16) REFERENCES public.auth_user(id) ON DELETE RESTRICT,\n    completed_at TEXT NOT NULL\n);",
            "DROP TABLE IF EXISTS public.vg_system_bootstrap;",
        ),
        Dialect::MySql | Dialect::MariaDb => (
            "CREATE TABLE vg_system_bootstrap (\n    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),\n    user_id BINARY(16) NOT NULL CHECK (octet_length(user_id) = 16) REFERENCES auth_user(id) ON DELETE RESTRICT,\n    completed_at VARCHAR(32) NOT NULL\n);",
            "DROP TABLE IF EXISTS vg_system_bootstrap;",
        ),
        Dialect::Mssql => (
            "CREATE TABLE vg_system_bootstrap (\n    singleton BIGINT PRIMARY KEY CHECK (singleton = 1),\n    user_id VARBINARY(16) NOT NULL CHECK (DATALENGTH(user_id) = 16) REFERENCES auth_user(id) ON DELETE NO ACTION,\n    completed_at NVARCHAR(32) NOT NULL\n);",
            "IF OBJECT_ID('vg_system_bootstrap', 'U') IS NOT NULL DROP TABLE vg_system_bootstrap;",
        ),
        _ => (
            "CREATE TABLE vg_system_bootstrap (\n    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\n    user_id BLOB NOT NULL CHECK (length(user_id) = 16) REFERENCES auth_user(id) ON DELETE RESTRICT,\n    completed_at TEXT NOT NULL\n);",
            "DROP TABLE IF EXISTS vg_system_bootstrap;",
        ),
    }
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
        for dialect in PORTABLE_DIALECTS {
            let plan = vg_system_bootstrap_schema(dialect);
            let migration = Migration::from_schema_plan(1, "bootstrap", dialect, &plan)
                .expect("upstream schema migration");
            let sql = migration.up();
            assert!(sql.starts_with("create table "), "{dialect:?}: {sql}");
            assert!(sql.contains("singleton"));
            assert!(sql.contains("user_id"));
            assert!(sql.contains("completed_at"));
            assert!(sql.contains("check ((singleton = 1))"));
            assert!(sql.contains("= 16)"));
            assert!(sql.contains("foreign key"));
            assert!(
                migration
                    .down()
                    .expect("automatic down")
                    .contains("drop table")
            );
            if dialect == Dialect::Postgres {
                assert!(sql.contains("\"public\".\"vg_system_bootstrap\""));
                assert!(sql.contains("references \"public\".\"auth_user\""));
                assert!(sql.contains("BYTEA"));
            } else if dialect == Dialect::Mssql {
                assert!(sql.contains("VARBINARY(16)"));
                assert!(sql.contains("on delete no action"));
                assert!(!sql.contains("on delete restrict"));
            } else if dialect == Dialect::MySql {
                assert!(sql.contains("VARCHAR(32)"));
                assert!(sql.contains("on delete restrict"));
            }
        }
    }

    #[test]
    fn bootstrap_historical_sql_matches_the_original_renderer() {
        let original = TableBlueprint::new("vg_system_bootstrap")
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
            .column(TableBlueprint::timestamp_text("completed_at").not_null());
        for dialect in PORTABLE_DIALECTS {
            let (up, down) = legacy_bootstrap_sql(dialect);
            if dialect != Dialect::MySql {
                assert_eq!(up, original.render_create(dialect));
            }
            assert_eq!(down, original.render_drop(dialect));
        }
    }

    #[tokio::test]
    async fn upstream_and_historical_bootstrap_enforce_sqlite_constraints() {
        use neotales_dbapi::{ErrorKind, Pool as _, QueryOptions};
        use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};

        let upstream = vg_system_bootstrap_schema(Dialect::Sqlite)
            .to_script(Dialect::Sqlite)
            .expect("upstream DDL");
        for sql in [legacy_bootstrap_sql(Dialect::Sqlite).0, &upstream] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let pool = SqlitePoolProvider::connect(SqliteConfig::new(tmp.path().join("schema.db")))
                .await
                .expect("pool");
            let mut session = pool.acquire_async().await.expect("session");
            session
                .execute_trusted_script_async(
                    "PRAGMA foreign_keys = ON; CREATE TABLE auth_user (id BLOB PRIMARY KEY);",
                    QueryOptions::new(),
                )
                .await
                .expect("parent");
            session
                .execute_trusted_script_async(sql, QueryOptions::new())
                .await
                .expect("bootstrap");
            session
                .execute_async(
                    "INSERT INTO auth_user VALUES (zeroblob(16))",
                    QueryOptions::new(),
                )
                .await
                .expect("user");
            drop(session);
            for invalid in [
                "INSERT INTO vg_system_bootstrap VALUES (2, zeroblob(16), 'now')",
                "INSERT INTO vg_system_bootstrap VALUES (1, zeroblob(15), 'now')",
                "INSERT INTO vg_system_bootstrap VALUES (1, X'01010101010101010101010101010101', 'now')",
                "INSERT INTO vg_system_bootstrap VALUES (1, NULL, 'now')",
                "INSERT INTO vg_system_bootstrap VALUES (1, zeroblob(16), NULL)",
            ] {
                // SQLite discards a session after a failed write. Use a fresh
                // one and require a constraint error, not merely any failure.
                let mut session = pool.acquire_async().await.expect("constraint session");
                let error = session
                    .execute_async(invalid, QueryOptions::new())
                    .await
                    .expect_err("constraint");
                assert_eq!(error.kind(), ErrorKind::Constraint);
            }
            let mut session = pool.acquire_async().await.expect("valid session");
            session
                .execute_async(
                    "INSERT INTO vg_system_bootstrap VALUES (1, zeroblob(16), 'now')",
                    QueryOptions::new(),
                )
                .await
                .expect("valid bootstrap");
            let error = session
                .execute_async("DELETE FROM auth_user", QueryOptions::new())
                .await
                .expect_err("referenced user");
            assert_eq!(error.kind(), ErrorKind::Constraint);
            drop(session);
            let mut session = pool.acquire_async().await.expect("duplicate session");
            let error = session
                .execute_async(
                    "INSERT INTO vg_system_bootstrap VALUES (1, zeroblob(16), 'now')",
                    QueryOptions::new(),
                )
                .await
                .expect_err("singleton primary key");
            assert_eq!(error.kind(), ErrorKind::Constraint);
        }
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
