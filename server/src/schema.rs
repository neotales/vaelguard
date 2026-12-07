//! DB-agnostic Rust schema & table blueprint builder producing dialect-portable
//! [`vaelx_laravel_dbapi::MigrationModule`] definitions for SQLite, PostgreSQL, MySQL, MariaDB,
//! and SQL Server.

use std::fmt::Write as _;

use neotales_dbapi::Dialect;
use neotales_migration::{Migration, Migrations};
use vaelx_audit_sink_dbapi::AuditMigrationSpec;
use vaelx_laravel_dbapi::MigrationModule;

/// Supported target SQL dialects for DB-agnostic Rust table migrations.
pub const PORTABLE_DIALECTS: [Dialect; 5] = [
    Dialect::Sqlite,
    Dialect::Postgres,
    Dialect::MySql,
    Dialect::MariaDb,
    Dialect::Mssql,
];

/// Dialect-neutral column type for [`TableBlueprint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    /// 64-bit signed integer (`INTEGER` / `BIGINT`).
    BigInt,
    /// Fixed-length binary byte sequence (e.g. 16-byte `UUIDv7`).
    FixedBinary(usize),
    /// Variable-length binary payload (`BLOB` / `BYTEA` / `VARBINARY`).
    Binary,
    /// Bounded UTF-8 string (`TEXT` / `VARCHAR(n)` / `NVARCHAR(n)`).
    String(usize),
    /// Unbounded UTF-8 text (`TEXT` / `NVARCHAR(MAX)`).
    Text,
    /// Boolean flag (`INTEGER` / `BOOLEAN` / `BIT`).
    Boolean,
    /// RFC 3339 UTC timestamp string (`TEXT` / `VARCHAR(64)` / `NVARCHAR(64)`).
    TimestampText,
}

/// Column definition within a [`TableBlueprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    name: String,
    kind: ColumnType,
    not_null: bool,
    primary_key: bool,
    unique: bool,
    default_sql: Option<String>,
    check_sql: Option<String>,
    references: Option<(String, String)>,
}

impl ColumnDef {
    /// Mark this column `NOT NULL`.
    #[must_use]
    pub const fn not_null(mut self) -> Self {
        self.not_null = true;
        self
    }

    /// Mark this column as the table's `PRIMARY KEY`.
    #[must_use]
    pub const fn primary_key(mut self) -> Self {
        self.primary_key = true;
        self.not_null = true;
        self
    }

    /// Mark this column `UNIQUE`.
    #[must_use]
    pub const fn unique(mut self) -> Self {
        self.unique = true;
        self
    }

    /// Attach a raw SQL `DEFAULT` expression (literal/constant only).
    #[must_use]
    pub fn default_raw(mut self, expr: impl Into<String>) -> Self {
        self.default_sql = Some(expr.into());
        self
    }

    /// Attach a dialect-portable `CHECK (...)` constraint expression.
    #[must_use]
    pub fn check(mut self, expr: impl Into<String>) -> Self {
        self.check_sql = Some(expr.into());
        self
    }

    /// Attach a `REFERENCES <table>(<col>)` foreign key (never across `vault_*` -> `auth_*`).
    #[must_use]
    pub fn references(mut self, table: impl Into<String>, column: impl Into<String>) -> Self {
        self.references = Some((table.into(), column.into()));
        self
    }

    fn render(&self, dialect: Dialect) -> String {
        let mut out = String::new();
        let sql_type = render_type(self.kind, dialect);
        let _ = write!(&mut out, "{} {sql_type}", self.name);
        if self.primary_key {
            out.push_str(" PRIMARY KEY");
        } else if self.not_null {
            out.push_str(" NOT NULL");
        }
        if self.unique && !self.primary_key {
            out.push_str(" UNIQUE");
        }
        if let Some(default) = &self.default_sql {
            let _ = write!(&mut out, " DEFAULT {default}");
        }
        if let Some(check) = &self.check_sql {
            let _ = write!(&mut out, " CHECK({check})");
        }
        if let Some((ref_table, ref_col)) = &self.references {
            if dialect == Dialect::Postgres {
                let _ = write!(&mut out, " REFERENCES public.{ref_table}({ref_col})");
            } else {
                let _ = write!(&mut out, " REFERENCES {ref_table}({ref_col})");
            }
        }
        out
    }
}

/// Fluent Rust table definition that compiles to dialect-native `CREATE TABLE` DDL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableBlueprint {
    name: String,
    columns: Vec<ColumnDef>,
    table_checks: Vec<String>,
    indexes: Vec<(String, Vec<String>, bool)>,
}

impl TableBlueprint {
    /// Start defining a table named `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            columns: Vec::new(),
            table_checks: Vec::new(),
            indexes: Vec::new(),
        }
    }

    /// Add a column to the table blueprint.
    #[must_use]
    pub fn column(mut self, col: ColumnDef) -> Self {
        self.columns.push(col);
        self
    }

    /// Add an integer column (`INTEGER` / `BIGINT`).
    #[must_use]
    pub fn bigint(name: impl Into<String>) -> ColumnDef {
        ColumnDef {
            name: name.into(),
            kind: ColumnType::BigInt,
            not_null: false,
            primary_key: false,
            unique: false,
            default_sql: None,
            check_sql: None,
            references: None,
        }
    }

    /// Add a 16-byte binary `UUIDv7` column.
    #[must_use]
    pub fn uuid_bytes(name: impl Into<String>) -> ColumnDef {
        ColumnDef {
            name: name.into(),
            kind: ColumnType::FixedBinary(16),
            not_null: false,
            primary_key: false,
            unique: false,
            default_sql: None,
            check_sql: None,
            references: None,
        }
    }

    /// Add a UTC RFC 3339 timestamp text column.
    #[must_use]
    pub fn timestamp_text(name: impl Into<String>) -> ColumnDef {
        ColumnDef {
            name: name.into(),
            kind: ColumnType::TimestampText,
            not_null: false,
            primary_key: false,
            unique: false,
            default_sql: None,
            check_sql: None,
            references: None,
        }
    }

    /// Add a bounded string column.
    #[must_use]
    pub fn string(name: impl Into<String>, max_len: usize) -> ColumnDef {
        ColumnDef {
            name: name.into(),
            kind: ColumnType::String(max_len),
            not_null: false,
            primary_key: false,
            unique: false,
            default_sql: None,
            check_sql: None,
            references: None,
        }
    }

    /// Add a secondary or unique index on `columns`.
    #[must_use]
    pub fn index(
        mut self,
        index_name: impl Into<String>,
        columns: impl IntoIterator<Item = impl Into<String>>,
        unique: bool,
    ) -> Self {
        self.indexes.push((
            index_name.into(),
            columns.into_iter().map(Into::into).collect(),
            unique,
        ));
        self
    }

    /// Add a table-level `CHECK (...)` constraint.
    #[must_use]
    pub fn table_check(mut self, expr: impl Into<String>) -> Self {
        self.table_checks.push(expr.into());
        self
    }

    /// Render the `CREATE TABLE` (and any declared indexes) for `dialect`.
    #[must_use]
    pub fn render_create(&self, dialect: Dialect) -> String {
        let mut parts: Vec<String> = self.columns.iter().map(|c| c.render(dialect)).collect();
        for check in &self.table_checks {
            parts.push(format!("CHECK({check})"));
        }
        let table_ident = if dialect == Dialect::Postgres {
            format!("public.{}", self.name)
        } else {
            self.name.clone()
        };
        let mut sql = format!(
            "CREATE TABLE {table_ident}(\n    {}\n);",
            parts.join(",\n    ")
        );
        for (idx_name, cols, unique) in &self.indexes {
            let unique_kw = if *unique { "UNIQUE " } else { "" };
            let _ = write!(
                &mut sql,
                "\nCREATE {unique_kw}INDEX {idx_name} ON {table_ident}({});",
                cols.join(", ")
            );
        }
        sql
    }

    /// Render the corresponding `DROP TABLE` statement for `dialect`.
    #[must_use]
    pub fn render_drop(&self, dialect: Dialect) -> String {
        match dialect {
            Dialect::Mssql => format!(
                "IF OBJECT_ID('{}', 'U') IS NOT NULL DROP TABLE {};",
                self.name, self.name
            ),
            Dialect::Postgres => format!("DROP TABLE IF EXISTS public.{};", self.name),
            _ => format!("DROP TABLE IF EXISTS {};", self.name),
        }
    }
}

fn render_type(kind: ColumnType, dialect: Dialect) -> String {
    match (kind, dialect) {
        (ColumnType::BigInt | ColumnType::Boolean, Dialect::Sqlite) => "INTEGER".to_owned(),
        (ColumnType::BigInt, _) => "BIGINT".to_owned(),
        (ColumnType::FixedBinary(n), Dialect::MySql | Dialect::MariaDb | Dialect::Mssql) => {
            format!("BINARY({n})")
        }
        (ColumnType::FixedBinary(_) | ColumnType::Binary, Dialect::Postgres) => "BYTEA".to_owned(),
        (ColumnType::FixedBinary(_), _) | (ColumnType::Binary, Dialect::Sqlite) => {
            "BLOB".to_owned()
        }
        (ColumnType::Binary, Dialect::Mssql) => "VARBINARY(MAX)".to_owned(),
        (ColumnType::Binary, _) => "LONGBLOB".to_owned(),
        (
            ColumnType::String(_) | ColumnType::TimestampText,
            Dialect::Sqlite | Dialect::Postgres,
        ) => "TEXT".to_owned(),
        (ColumnType::String(n), Dialect::Mssql) => format!("NVARCHAR({n})"),
        (ColumnType::String(n), _) => format!("VARCHAR({n})"),
        (ColumnType::Text, Dialect::Mssql) => "NVARCHAR(MAX)".to_owned(),
        (ColumnType::Text, _) => "TEXT".to_owned(),
        (ColumnType::Boolean, Dialect::Mssql) => "BIT".to_owned(),
        (ColumnType::Boolean, _) => "BOOLEAN".to_owned(),
        (ColumnType::TimestampText, Dialect::Mssql) => "NVARCHAR(64)".to_owned(),
        (ColumnType::TimestampText, _) => "VARCHAR(64)".to_owned(),
    }
}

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
/// PostgreSQL, MySQL, MariaDB, and SQL Server.
///
/// # Errors
/// Returns an error string if the migration definition fails validation.
pub fn vaelguard_bootstrap_module() -> Result<MigrationModule, &'static str> {
    let bp = vg_system_bootstrap_blueprint();
    let mut module = MigrationModule::new("vaelguard_bootstrap", "vaelguard-bootstrap/v1")
        .map_err(|_| "invalid bootstrap module")?
        .managed_objects(["vg_system_bootstrap"]);

    for dialect in PORTABLE_DIALECTS {
        let up = if dialect == Dialect::Sqlite {
            // Preserve strict 16-byte UUIDv7 length check on SQLite.
            "CREATE TABLE vg_system_bootstrap(\n    \
             singleton INTEGER PRIMARY KEY CHECK(singleton = 1),\n    \
             user_id BLOB NOT NULL CHECK(length(user_id) = 16) REFERENCES auth_user(id),\n    \
             completed_at TEXT NOT NULL\n);"
                .to_owned()
        } else {
            bp.render_create(dialect)
        };
        let down = bp.render_drop(dialect);
        let mig = Migration::new(1, "vg_system_bootstrap", up, Some(down))
            .map_err(|_| "invalid bootstrap migration")?;
        let collection =
            Migrations::new(vec![mig]).map_err(|_| "invalid bootstrap migration set")?;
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
    for dialect in PORTABLE_DIALECTS {
        let spec = AuditMigrationSpec::new(dialect, VAELX_AUDIT_TABLE)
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
    fn bootstrap_blueprint_renders_all_five_dialects() {
        let bp = vg_system_bootstrap_blueprint();
        for dialect in PORTABLE_DIALECTS {
            let sql = bp.render_create(dialect);
            assert!(
                sql.contains("CREATE TABLE vg_system_bootstrap(")
                    || sql.contains("CREATE TABLE public.vg_system_bootstrap(")
            );
            assert!(sql.contains("singleton"));
            assert!(sql.contains("user_id"));
            assert!(sql.contains("completed_at"));
        }
        assert!(
            bp.render_create(Dialect::Sqlite)
                .contains("CREATE TABLE vg_system_bootstrap(")
        );
        assert!(
            bp.render_create(Dialect::Postgres)
                .contains("CREATE TABLE public.vg_system_bootstrap(")
        );
        assert!(bp.render_create(Dialect::Postgres).contains("BYTEA"));
        assert!(bp.render_create(Dialect::Mssql).contains("BINARY(16)"));
        assert!(bp.render_create(Dialect::MySql).contains("VARCHAR(64)"));
    }

    #[test]
    fn migration_modules_construct_cleanly() {
        let boot = vaelguard_bootstrap_module().expect("bootstrap module");
        assert!(boot.supports_dialect(Dialect::Sqlite));
        assert!(boot.supports_dialect(Dialect::Postgres));
        assert!(boot.supports_dialect(Dialect::MySql));
        assert!(boot.supports_dialect(Dialect::MariaDb));
        assert!(boot.supports_dialect(Dialect::Mssql));

        let audit = vaelguard_audit_sink_module().expect("audit module");
        assert!(audit.supports_dialect(Dialect::Sqlite));
        assert!(audit.supports_dialect(Dialect::Postgres));
    }
}
