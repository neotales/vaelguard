//! Bootstrap migration.

#[cfg(any(test, feature = "server"))]
use crate::schema::PORTABLE_DIALECTS;
use neotales_dbapi::Dialect;
use neotales_dbapi::query::Expr;
use neotales_dbapi::schema::{CreateTable, SchemaBuilder, SchemaPlan};
#[cfg(any(test, feature = "server"))]
use neotales_migration::Migration;
#[cfg(feature = "server")]
use neotales_migration::Migrations;
#[cfg(feature = "server")]
use vaelx_laravel_dbapi::MigrationModule;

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
            "typeof(user_id) = 'blob' AND length(user_id) = 16",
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
/// With the `server` feature, `vaelguard_bootstrap_module` executes this plan for each dialect.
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
#[cfg(feature = "server")]
pub fn vaelguard_bootstrap_module() -> Result<MigrationModule, &'static str> {
    let mut module = MigrationModule::new("vaelguard_bootstrap", "vaelguard-bootstrap/v1")
        .map_err(|_| "invalid bootstrap module")?
        .managed_objects(["vg_system_bootstrap"]);

    for dialect in PORTABLE_DIALECTS {
        let migration = Migration::from_schema_plan(
            1,
            "vg_system_bootstrap",
            dialect,
            &vg_system_bootstrap_schema(dialect),
        )
        .map_err(|_| "invalid bootstrap migration")?;
        let collection =
            Migrations::new(vec![migration]).map_err(|_| "invalid bootstrap migration set")?;
        module = module.dialect(dialect, collection);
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

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn bootstrap_module_enforces_sqlite_constraints() {
        use neotales_dbapi::{ErrorKind, Pool as _, QueryOptions};
        use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
        use vaelx_laravel_dbapi::{
            DbapiConfig, DbapiConnectionConfig, DbapiManager, MigrationRegistry,
        };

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
                .execute_async(
                    "INSERT INTO auth_user VALUES (zeroblob(16)), ('abcdefghijklmnop'), ('éééééééééééééééé')",
                    QueryOptions::new(),
                )
                .await
                .expect("user");
        drop(session);
        let connection = DbapiConnectionConfig::custom_sqlite(std::sync::Arc::new(pool.clone()));
        let manager = DbapiManager::connect(
            &DbapiConfig::with_default("sqlite", connection).auto_migrate(false),
        )
        .await
        .expect("manager");
        let registry = MigrationRegistry::new("bootstrap_test_history")
            .expect("registry")
            .register(vaelguard_bootstrap_module().expect("bootstrap module"))
            .expect("register");
        registry
            .migrate_up(&manager, None)
            .await
            .expect("bootstrap");
        registry
            .migrate_up(&manager, None)
            .await
            .expect("reopen ledger");
        for invalid in [
            "INSERT INTO vg_system_bootstrap VALUES (2, zeroblob(16), 'now')",
            "INSERT INTO vg_system_bootstrap VALUES (1, zeroblob(15), 'now')",
            "INSERT INTO vg_system_bootstrap VALUES (1, X'01010101010101010101010101010101', 'now')",
            "INSERT INTO vg_system_bootstrap VALUES (1, NULL, 'now')",
            "INSERT INTO vg_system_bootstrap VALUES (1, zeroblob(16), NULL)",
            "INSERT INTO vg_system_bootstrap VALUES (1, 'abcdefghijklmnop', 'now')",
            "INSERT INTO vg_system_bootstrap VALUES (1, 'éééééééééééééééé', 'now')",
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

#[cfg(all(test, feature = "server"))]
mod construction_test {
    use super::*;

    #[test]
    fn bootstrap_module_constructs_cleanly() {
        let boot = vaelguard_bootstrap_module().expect("bootstrap module");
        for dialect in PORTABLE_DIALECTS {
            assert!(boot.supports_dialect(dialect));
        }
    }
}
