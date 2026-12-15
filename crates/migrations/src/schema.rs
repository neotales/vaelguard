//! DB-agnostic Rust schema & table blueprint builder rendering dialect-native DDL across
//! SQLite, PostgreSQL, MySQL, MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1.
//!
//! Upstream schema 0.1.2 ships `IndexColumn::prefix` and
//! `PartialIndexFallback::DropPredicateNonUnique`. This local renderer owns
//! the clean-slate Mark 2 (`vaelguard-vault/mark2`) vault DDL. See
//! `tests/upstream_schema.rs`.

use std::fmt::Write as _;

use neotales_dbapi::Dialect;

/// All seven SQL dialects targeted by `vaelguard` Rust-style migrations.
pub const PORTABLE_DIALECTS: [Dialect; 7] = [
    Dialect::Sqlite,
    Dialect::Postgres,
    Dialect::MySql,
    Dialect::MariaDb,
    Dialect::Mssql,
    Dialect::LibSql,
    Dialect::D1,
];

/// Dialect-neutral column type for [`TableBlueprint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    /// 64-bit signed integer (`INTEGER` on SQLite-family, `BIGINT` elsewhere).
    BigInt,
    /// Fixed-length binary byte sequence (e.g. 16-byte `UUIDv7` or 32-byte SHA-256).
    FixedBinary(usize),
    /// Variable-length binary payload (`BLOB` / `BYTEA` / `LONGBLOB` / `VARBINARY(MAX)`).
    Binary,
    /// Bounded variable-length binary (`BLOB` on SQLite/libSQL/D1, `BYTEA` on
    /// PostgreSQL, `VARBINARY(n)` on MySQL/MariaDB/MSSQL). Used for canonical
    /// NFC UTF-8 addresses and tags so equality is exact bytewise on every
    /// dialect, with no collation, trailing-space, or truncation hazards.
    VarBinary(usize),
    /// Bounded UTF-8 string (`TEXT` on SQLite/Postgres, `VARCHAR(n)` on MySQL/MariaDB,
    /// `NVARCHAR(n)` on MSSQL — safe for primary keys, unique constraints, and indexes).
    String(usize),
    /// Unbounded UTF-8 text (`TEXT` / `NVARCHAR(MAX)`).
    Text,
    /// Boolean flag (`INTEGER` / `BOOLEAN` / `BIT`).
    Boolean,
    /// RFC 3339 UTC timestamp string (`TEXT` / `VARCHAR(32)` / `NVARCHAR(32)`).
    TimestampText,
}

/// Foreign-key `ON DELETE` referential action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDelete {
    /// Reject parent deletion while child rows exist (`ON DELETE RESTRICT`; `ON DELETE NO ACTION` on MSSQL).
    Restrict,
    /// Cascade parent deletion to child rows (`ON DELETE CASCADE`).
    Cascade,
    /// Nullify child foreign-key columns (`ON DELETE SET NULL`).
    SetNull,
}

/// Dialect-portable `CHECK` constraint expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckExpr {
    /// Standard SQL boolean expression portable across every target dialect.
    Portable(String),
    /// Exact byte length (`length(col) = n` / `octet_length(col) = n` / `DATALENGTH(col) = n`).
    ByteLenEq(String, usize),
    /// Bounded byte length (`BETWEEN min AND max`).
    ByteLenBetween(String, usize, usize),
    /// Minimum byte length (`>= min`).
    ByteLenMin(String, usize),
    /// Maximum byte length (`<= max`).
    ByteLenMax(String, usize),
    /// Nullable exact byte length (`col IS NULL OR <len> = n`).
    NullableByteLenEq(String, usize),
    /// Nullable bounded byte length (`col IS NULL OR <len> BETWEEN min AND max`).
    NullableByteLenBetween(String, usize, usize),
    /// Nullable minimum byte length (`col IS NULL OR <len> >= min`).
    NullableByteLenMin(String, usize),
    /// Nullable maximum byte length (`col IS NULL OR <len> <= max`).
    NullableByteLenMax(String, usize),
    /// Audit chain scope invariant: `tenant_id IS NULL` iff `chain_scope` is 16 zero bytes.
    ZeroUuidScope {
        /// Nullable tenant column name.
        tenant_col: String,
        /// Non-null chain scope column name.
        scope_col: String,
    },
    /// Root-slot invariant generalizing [`CheckExpr::ZeroUuidScope`]:
    /// `(nullable_col IS NULL AND slot_col = ROOT) OR (nullable_col IS NOT NULL
    /// AND slot_col = nullable_col)`, where `ROOT` is the 16-byte all-zero
    /// UUID. Stored non-null slot columns give identical root/group
    /// uniqueness on every dialect (no `NULL`-distinct unique-index gaps).
    ZeroUuidSlot {
        /// Nullable parent column name.
        nullable_col: String,
        /// Non-null slot column name mirroring `nullable_col` (or `ROOT`).
        slot_col: String,
    },
    /// Reserved-root exclusion: `col <> ROOT` (the 16-byte all-zero UUID is
    /// never allocated to any entity id).
    NonZeroUuid(String),
    /// Dialect-specific expression when a check uses non-portable operators (`GLOB`, `~`, `substring`).
    /// Omitted on dialects where `other` is `None` (enforced in Rust domain validation).
    DialectSpecific {
        /// SQLite / libSQL / D1 expression.
        sqlite: String,
        /// PostgreSQL expression.
        postgres: String,
        /// Optional fallback for MySQL / MariaDB / MSSQL.
        other: Option<String>,
    },
}

/// Dialect-native 16-byte all-zero (`ROOT`) UUID literal.
fn zero_uuid_literal(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Postgres => "decode('00000000000000000000000000000000', 'hex')",
        Dialect::Mssql => "0x00000000000000000000000000000000",
        _ => "X'00000000000000000000000000000000'",
    }
}

fn render_zero_uuid_slot(nullable_col: &str, slot_col: &str, dialect: Dialect) -> String {
    let zero_hex = zero_uuid_literal(dialect);
    format!(
        "({nullable_col} IS NULL AND {slot_col} = {zero_hex}) OR ({nullable_col} IS NOT NULL AND {slot_col} = {nullable_col})"
    )
}

impl CheckExpr {
    /// `is_binary` selects byte-length (not character-length) semantics on
    /// MSSQL. `blob_guard` additionally requires SQLite storage class
    /// `blob` (`typeof(col) = 'blob'`) on SQLite-family dialects; it is set
    /// for [`ColumnType::FixedBinary`] and [`ColumnType::VarBinary`] columns
    /// so canonical bytes (UUIDs, digests, addresses) cannot smuggle in as
    /// `TEXT`/`INTEGER` under SQLite's dynamic typing.
    fn render(&self, dialect: Dialect, is_binary: bool, blob_guard: bool) -> Option<String> {
        let len_expr = |col: &str| -> Option<String> {
            match dialect {
                Dialect::Sqlite | Dialect::LibSql | Dialect::D1 => Some(format!("length({col})")),
                Dialect::Postgres | Dialect::MySql | Dialect::MariaDb => {
                    Some(format!("octet_length({col})"))
                }
                Dialect::Mssql => {
                    if is_binary {
                        Some(format!("DATALENGTH({col})"))
                    } else {
                        Some(format!("(DATALENGTH({col}) / 2)"))
                    }
                }
                _ => None,
            }
        };
        // `<len_expr> <op>` comparison, with the SQLite blob guard prepended
        // where appropriate so `typeof` binds to the whole conjunction.
        let cmp = |col: &str, op: &str| -> Option<String> {
            let e = len_expr(col)?;
            let base = format!("{e} {op}");
            if blob_guard && matches!(dialect, Dialect::Sqlite | Dialect::LibSql | Dialect::D1) {
                Some(format!("typeof({col}) = 'blob' AND {base}"))
            } else {
                Some(base)
            }
        };
        match self {
            Self::Portable(expr) => Some(expr.clone()),
            Self::ByteLenEq(col, n) => cmp(col, &format!("= {n}")),
            Self::ByteLenBetween(col, min, max) => cmp(col, &format!("BETWEEN {min} AND {max}")),
            Self::ByteLenMin(col, min) => cmp(col, &format!(">= {min}")),
            Self::ByteLenMax(col, max) => cmp(col, &format!("<= {max}")),
            Self::NullableByteLenEq(col, n) => {
                cmp(col, &format!("= {n}")).map(|e| format!("{col} IS NULL OR ({e})"))
            }
            Self::NullableByteLenBetween(col, min, max) => {
                cmp(col, &format!("BETWEEN {min} AND {max}"))
                    .map(|e| format!("{col} IS NULL OR ({e})"))
            }
            Self::NullableByteLenMin(col, min) => {
                cmp(col, &format!(">= {min}")).map(|e| format!("{col} IS NULL OR ({e})"))
            }
            Self::NullableByteLenMax(col, max) => {
                cmp(col, &format!("<= {max}")).map(|e| format!("{col} IS NULL OR ({e})"))
            }
            Self::ZeroUuidScope {
                tenant_col,
                scope_col,
            } => Some(render_zero_uuid_slot(tenant_col, scope_col, dialect)),
            Self::ZeroUuidSlot {
                nullable_col,
                slot_col,
            } => Some(render_zero_uuid_slot(nullable_col, slot_col, dialect)),
            Self::NonZeroUuid(col) => Some(format!("{col} <> {}", zero_uuid_literal(dialect))),
            Self::DialectSpecific {
                sqlite,
                postgres,
                other,
            } => match dialect {
                Dialect::Sqlite | Dialect::LibSql | Dialect::D1 => Some(sqlite.clone()),
                Dialect::Postgres => Some(postgres.clone()),
                _ => other.clone(),
            },
        }
    }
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
    checks: Vec<CheckExpr>,
    references: Option<(String, String, OnDelete)>,
}

impl ColumnDef {
    /// Mark this column `NOT NULL`.
    #[must_use]
    pub const fn not_null(mut self) -> Self {
        self.not_null = true;
        self
    }

    /// Mark this column as the table's single-column `PRIMARY KEY`.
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

    /// Attach a portable `CHECK (...)` constraint expression.
    #[must_use]
    pub fn check(mut self, expr: impl Into<String>) -> Self {
        self.checks.push(CheckExpr::Portable(expr.into()));
        self
    }

    /// Attach a structured [`CheckExpr`] constraint.
    #[must_use]
    pub fn check_expr(mut self, expr: CheckExpr) -> Self {
        self.checks.push(expr);
        self
    }

    /// Attach a single-column `REFERENCES <table>(<col>)` foreign key (`ON DELETE RESTRICT`).
    /// Never add foreign keys from `vault_*` tables into `auth_*` tables.
    #[must_use]
    pub fn references(mut self, table: impl Into<String>, column: impl Into<String>) -> Self {
        self.references = Some((table.into(), column.into(), OnDelete::Restrict));
        self
    }

    /// Attach a single-column foreign key with an explicit [`OnDelete`] action.
    #[must_use]
    pub fn references_with_action(
        mut self,
        table: impl Into<String>,
        column: impl Into<String>,
        on_delete: OnDelete,
    ) -> Self {
        self.references = Some((table.into(), column.into(), on_delete));
        self
    }

    fn render(&self, dialect: Dialect) -> String {
        let mut out = String::new();
        let sql_type = render_type(self.kind, dialect);
        let _ = write!(&mut out, "{} {sql_type}", self.name);
        if self.primary_key {
            // SQLite permits NULL in a non-INTEGER PRIMARY KEY column
            // unless NOT NULL is explicit, so never suppress it here.
            out.push_str(" NOT NULL PRIMARY KEY");
        } else if self.not_null {
            out.push_str(" NOT NULL");
        }
        if self.unique && !self.primary_key {
            out.push_str(" UNIQUE");
        }
        if let Some(default) = &self.default_sql {
            let _ = write!(&mut out, " DEFAULT {default}");
        }
        let is_binary = matches!(
            self.kind,
            ColumnType::FixedBinary(_) | ColumnType::Binary | ColumnType::VarBinary(_)
        );
        let blob_guard = matches!(
            self.kind,
            ColumnType::FixedBinary(_) | ColumnType::VarBinary(_)
        );
        // MySQL column CHECKs may only mention their own column. Render all of
        // them as table constraints instead, including cross-column invariants.
        for check in self.checks.iter().filter(|_| dialect != Dialect::MySql) {
            if let Some(rendered) = check.render(dialect, is_binary, blob_guard) {
                let _ = write!(&mut out, " CHECK ({rendered})");
            }
        }
        // MySQL parses but silently ignores inline REFERENCES.
        if dialect != Dialect::MySql
            && let Some((ref_table, ref_col, on_delete)) = &self.references
        {
            let target = qualify_table(ref_table, dialect);
            let action = render_on_delete(*on_delete, dialect);
            let _ = write!(&mut out, " REFERENCES {target}({ref_col}) {action}");
        }
        out
    }
}

/// Composite foreign-key definition on a [`TableBlueprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeyDef {
    columns: Vec<String>,
    ref_table: String,
    ref_columns: Vec<String>,
    on_delete: OnDelete,
}

/// Secondary or unique (optionally filtered/partial) index definition on a [`TableBlueprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDef {
    name: String,
    columns: Vec<String>,
    unique: bool,
    where_clause: Option<String>,
    /// Optional MySQL/MariaDB column prefix overrides (e.g., `("path", 255)`) to stay within
    /// `InnoDB`'s 3072-byte composite index key ceiling on `utf8mb4`.
    mysql_prefixes: Vec<(String, usize)>,
}

/// Fluent Rust table definition that compiles to dialect-native `CREATE TABLE` and `CREATE INDEX` DDL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableBlueprint {
    name: String,
    columns: Vec<ColumnDef>,
    composite_pk: Vec<String>,
    uniques: Vec<Vec<String>>,
    table_checks: Vec<CheckExpr>,
    foreign_keys: Vec<ForeignKeyDef>,
    indexes: Vec<IndexDef>,
}

impl TableBlueprint {
    /// Start defining a table named `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            columns: Vec::new(),
            composite_pk: Vec::new(),
            uniques: Vec::new(),
            table_checks: Vec::new(),
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
        }
    }

    /// Return the unqualified table name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return every index name declared on this table.
    pub fn index_names(&self) -> impl Iterator<Item = &str> {
        self.indexes.iter().map(|i| i.name.as_str())
    }

    /// Add a column to the table blueprint.
    #[must_use]
    pub fn column(mut self, col: ColumnDef) -> Self {
        self.columns.push(col);
        self
    }

    /// Add a composite `PRIMARY KEY (c1, c2, ...)` constraint.
    #[must_use]
    pub fn composite_primary_key(
        mut self,
        columns: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.composite_pk = columns.into_iter().map(Into::into).collect();
        self
    }

    /// Add a table-level `UNIQUE (c1, c2, ...)` constraint.
    #[must_use]
    pub fn unique_columns(mut self, columns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.uniques
            .push(columns.into_iter().map(Into::into).collect());
        self
    }

    /// Add a table-level portable `CHECK (...)` constraint.
    #[must_use]
    pub fn table_check(mut self, expr: impl Into<String>) -> Self {
        self.table_checks.push(CheckExpr::Portable(expr.into()));
        self
    }

    /// Add a table-level structured [`CheckExpr`] constraint.
    #[must_use]
    pub fn table_check_expr(mut self, expr: CheckExpr) -> Self {
        self.table_checks.push(expr);
        self
    }

    /// Add a composite `FOREIGN KEY (...) REFERENCES <table>(...)` constraint.
    #[must_use]
    pub fn foreign_key(
        mut self,
        columns: impl IntoIterator<Item = impl Into<String>>,
        ref_table: impl Into<String>,
        ref_columns: impl IntoIterator<Item = impl Into<String>>,
        on_delete: OnDelete,
    ) -> Self {
        self.foreign_keys.push(ForeignKeyDef {
            columns: columns.into_iter().map(Into::into).collect(),
            ref_table: ref_table.into(),
            ref_columns: ref_columns.into_iter().map(Into::into).collect(),
            on_delete,
        });
        self
    }

    /// Add a secondary or unique index on `columns`.
    #[must_use]
    pub fn index(
        mut self,
        index_name: impl Into<String>,
        columns: impl IntoIterator<Item = impl Into<String>>,
        unique: bool,
    ) -> Self {
        self.indexes.push(IndexDef {
            name: index_name.into(),
            columns: columns.into_iter().map(Into::into).collect(),
            unique,
            where_clause: None,
            mysql_prefixes: Vec::new(),
        });
        self
    }

    /// Add a partial/filtered index (`WHERE <predicate>` on SQLite/libSQL/D1/PostgreSQL/MSSQL;
    /// falls back to a non-unique full index on MySQL/MariaDB which lack partial indexes).
    #[must_use]
    pub fn partial_index(
        mut self,
        index_name: impl Into<String>,
        columns: impl IntoIterator<Item = impl Into<String>>,
        unique: bool,
        where_clause: impl Into<String>,
    ) -> Self {
        self.indexes.push(IndexDef {
            name: index_name.into(),
            columns: columns.into_iter().map(Into::into).collect(),
            unique,
            where_clause: Some(where_clause.into()),
            mysql_prefixes: Vec::new(),
        });
        self
    }

    /// Attach a MySQL/MariaDB key prefix length to the most recently added index column.
    #[must_use]
    pub fn with_mysql_prefix(mut self, col: impl Into<String>, prefix_len: usize) -> Self {
        if let Some(last) = self.indexes.last_mut() {
            last.mysql_prefixes.push((col.into(), prefix_len));
        }
        self
    }

    /// Create an integer column (`INTEGER` / `BIGINT`).
    #[must_use]
    pub fn bigint(name: impl Into<String>) -> ColumnDef {
        Self::typed(name, ColumnType::BigInt)
    }

    /// Create a fixed-length 16-byte `UUIDv7` binary column with portable length check.
    #[must_use]
    pub fn uuid_bytes(name: impl Into<String>) -> ColumnDef {
        let name = name.into();
        let check = CheckExpr::ByteLenEq(name.clone(), 16);
        Self::typed(name, ColumnType::FixedBinary(16)).check_expr(check)
    }

    /// Create a nullable 16-byte `UUIDv7` binary column with portable length check.
    #[must_use]
    pub fn nullable_uuid_bytes(name: impl Into<String>) -> ColumnDef {
        let name = name.into();
        let check = CheckExpr::NullableByteLenEq(name.clone(), 16);
        Self::typed(name, ColumnType::FixedBinary(16)).check_expr(check)
    }

    /// Create a fixed-length binary column of `len` bytes.
    #[must_use]
    pub fn fixed_binary(name: impl Into<String>, len: usize) -> ColumnDef {
        Self::typed(name, ColumnType::FixedBinary(len))
    }

    /// Create a variable-length binary column.
    #[must_use]
    pub fn binary(name: impl Into<String>) -> ColumnDef {
        Self::typed(name, ColumnType::Binary)
    }

    /// Create a bounded variable-length binary column of at most `max_len`
    /// bytes (canonical UTF-8 address/tag bytes; see [`ColumnType::VarBinary`]).
    #[must_use]
    pub fn var_binary(name: impl Into<String>, max_len: usize) -> ColumnDef {
        Self::typed(name, ColumnType::VarBinary(max_len))
    }

    /// Create a bounded UTF-8 string column (safe for indexes and unique constraints).
    #[must_use]
    pub fn string(name: impl Into<String>, max_len: usize) -> ColumnDef {
        Self::typed(name, ColumnType::String(max_len))
    }

    /// Create an unbounded UTF-8 text column.
    #[must_use]
    pub fn text(name: impl Into<String>) -> ColumnDef {
        Self::typed(name, ColumnType::Text)
    }

    /// Create an explicitly nullable unbounded UTF-8 text column.
    #[must_use]
    pub fn nullable_text(name: impl Into<String>) -> ColumnDef {
        Self::typed(name, ColumnType::Text)
    }

    /// Create a boolean column.
    #[must_use]
    pub fn boolean(name: impl Into<String>) -> ColumnDef {
        Self::typed(name, ColumnType::Boolean)
    }

    /// Create a UTC RFC 3339 timestamp text column.
    #[must_use]
    pub fn timestamp_text(name: impl Into<String>) -> ColumnDef {
        Self::typed(name, ColumnType::TimestampText)
    }

    fn typed(name: impl Into<String>, kind: ColumnType) -> ColumnDef {
        ColumnDef {
            name: name.into(),
            kind,
            not_null: false,
            primary_key: false,
            unique: false,
            default_sql: None,
            checks: Vec::new(),
            references: None,
        }
    }

    /// Render the `CREATE TABLE` statement and all declared `CREATE [UNIQUE] INDEX` statements
    /// for `dialect`.
    ///
    /// Returns `None` when `dialect` is not in [`PORTABLE_DIALECTS`].
    #[must_use]
    pub fn render_create(&self, dialect: Dialect) -> Option<String> {
        if !PORTABLE_DIALECTS.contains(&dialect) {
            return None;
        }
        let mut parts: Vec<String> = self.columns.iter().map(|c| c.render(dialect)).collect();
        // PRIMARY KEY first, ahead of every UNIQUE/CHECK/FK constraint:
        // inline single-column keys already lead the column list, and a
        // composite key leads the table constraints. On MSSQL the PK is
        // therefore the clustered index, keeping wide UNIQUE keys such as
        // `UNIQUE (vault_id, full_prefix)` (16 + 1024 bytes) nonclustered
        // and inside the 1,700-byte nonclustered key limit.
        if !self.composite_pk.is_empty() {
            parts.push(format!("PRIMARY KEY ({})", self.composite_pk.join(", ")));
        }
        for col in &self.columns {
            if dialect == Dialect::MySql {
                let is_binary = matches!(
                    col.kind,
                    ColumnType::FixedBinary(_) | ColumnType::Binary | ColumnType::VarBinary(_)
                );
                let blob_guard = matches!(
                    col.kind,
                    ColumnType::FixedBinary(_) | ColumnType::VarBinary(_)
                );
                for check in &col.checks {
                    if let Some(rendered) = check.render(dialect, is_binary, blob_guard) {
                        parts.push(format!("CHECK ({rendered})"));
                    }
                }
            }
            if dialect == Dialect::MySql
                && let Some((ref_table, ref_col, on_delete)) = &col.references
            {
                parts.push(format!(
                    "FOREIGN KEY ({}) REFERENCES {}({ref_col}) {}",
                    col.name,
                    qualify_table(ref_table, dialect),
                    render_on_delete(*on_delete, dialect),
                ));
            }
        }
        for uniq in &self.uniques {
            parts.push(format!("UNIQUE ({})", uniq.join(", ")));
        }
        for check in &self.table_checks {
            if let Some(rendered) = check.render(dialect, true, false) {
                parts.push(format!("CHECK ({rendered})"));
            }
        }
        for fk in &self.foreign_keys {
            let target = qualify_table(&fk.ref_table, dialect);
            let action = render_on_delete(fk.on_delete, dialect);
            parts.push(format!(
                "FOREIGN KEY ({}) REFERENCES {target}({}) {action}",
                fk.columns.join(", "),
                fk.ref_columns.join(", ")
            ));
        }

        let table_ident = qualify_table(&self.name, dialect);
        let mut sql = format!(
            "CREATE TABLE {table_ident} (\n    {}\n);",
            parts.join(",\n    ")
        );

        for idx in &self.indexes {
            sql.push('\n');
            sql.push_str(&render_index(idx, &table_ident, dialect));
        }
        Some(sql)
    }

    /// Render the corresponding `DROP TABLE` statement for `dialect`.
    ///
    /// Returns `None` when `dialect` is not in [`PORTABLE_DIALECTS`].
    #[must_use]
    pub fn render_drop(&self, dialect: Dialect) -> Option<String> {
        if !PORTABLE_DIALECTS.contains(&dialect) {
            return None;
        }
        Some(match dialect {
            Dialect::Mssql => format!(
                "IF OBJECT_ID('{}', 'U') IS NOT NULL DROP TABLE {};",
                self.name, self.name
            ),
            Dialect::Postgres => format!("DROP TABLE IF EXISTS public.{};", self.name),
            _ => format!("DROP TABLE IF EXISTS {};", self.name),
        })
    }
}

fn qualify_table(name: &str, dialect: Dialect) -> String {
    if dialect == Dialect::Postgres {
        format!("public.{name}")
    } else {
        name.to_owned()
    }
}

fn render_on_delete(on_delete: OnDelete, dialect: Dialect) -> &'static str {
    match (on_delete, dialect) {
        (OnDelete::Restrict, Dialect::Mssql) => "ON DELETE NO ACTION",
        (OnDelete::Restrict, _) => "ON DELETE RESTRICT",
        (OnDelete::Cascade, _) => "ON DELETE CASCADE",
        (OnDelete::SetNull, _) => "ON DELETE SET NULL",
    }
}

fn render_index(idx: &IndexDef, table_ident: &str, dialect: Dialect) -> String {
    let supports_partial = matches!(
        dialect,
        Dialect::Sqlite | Dialect::LibSql | Dialect::D1 | Dialect::Postgres | Dialect::Mssql
    );
    let is_mysql_family = matches!(dialect, Dialect::MySql | Dialect::MariaDb);

    // MySQL and MariaDB lack partial indexes (`WHERE ...`); demote partial UNIQUE indexes
    // to regular lookup indexes so soft-deleted rows do not collide while DbapiVaultStore
    // enforces live-row uniqueness inside the write transaction.
    let emit_unique = idx.unique && (idx.where_clause.is_none() || supports_partial);
    let unique_kw = if emit_unique { "UNIQUE " } else { "" };

    let cols: Vec<String> = idx
        .columns
        .iter()
        .map(|col| {
            if is_mysql_family
                && let Some((_, prefix)) = idx.mysql_prefixes.iter().find(|(c, _)| c == col)
            {
                return format!("{col}({prefix})");
            }
            col.clone()
        })
        .collect();

    if let Some(predicate) = &idx.where_clause
        && supports_partial
    {
        format!(
            "CREATE {unique_kw}INDEX {} ON {table_ident}({}) WHERE {predicate};",
            idx.name,
            cols.join(", ")
        )
    } else {
        format!(
            "CREATE {unique_kw}INDEX {} ON {table_ident}({});",
            idx.name,
            cols.join(", ")
        )
    }
}

fn render_type(kind: ColumnType, dialect: Dialect) -> String {
    match (kind, dialect) {
        (
            ColumnType::BigInt | ColumnType::Boolean,
            Dialect::Sqlite | Dialect::LibSql | Dialect::D1,
        ) => "INTEGER".to_owned(),
        (ColumnType::BigInt, _) => "BIGINT".to_owned(),
        (ColumnType::FixedBinary(n), Dialect::MySql | Dialect::MariaDb) => {
            format!("BINARY({n})")
        }
        (ColumnType::FixedBinary(n), Dialect::Mssql) => format!("VARBINARY({n})"),
        (ColumnType::VarBinary(n), Dialect::MySql | Dialect::MariaDb | Dialect::Mssql) => {
            format!("VARBINARY({n})")
        }
        (
            ColumnType::VarBinary(_) | ColumnType::FixedBinary(_) | ColumnType::Binary,
            Dialect::Postgres,
        ) => "BYTEA".to_owned(),
        (ColumnType::FixedBinary(_) | ColumnType::VarBinary(_), _)
        | (ColumnType::Binary, Dialect::Sqlite | Dialect::LibSql | Dialect::D1) => {
            "BLOB".to_owned()
        }
        (ColumnType::Binary, Dialect::Mssql) => "VARBINARY(MAX)".to_owned(),
        (ColumnType::Binary, _) => "LONGBLOB".to_owned(),
        (
            ColumnType::String(_) | ColumnType::TimestampText,
            Dialect::Sqlite | Dialect::LibSql | Dialect::D1 | Dialect::Postgres,
        ) => "TEXT".to_owned(),
        (ColumnType::String(n), Dialect::Mssql) => {
            // MSSQL nonclustered index keys cap at 1700 bytes (850 UTF-16 chars).
            let bounded = n.min(450);
            format!("NVARCHAR({bounded})")
        }
        (ColumnType::String(n), _) => format!("VARCHAR({n})"),
        (ColumnType::Text, Dialect::Mssql) => "NVARCHAR(MAX)".to_owned(),
        (ColumnType::Text, _) => "TEXT".to_owned(),
        (ColumnType::Boolean, Dialect::Mssql) => "BIT".to_owned(),
        (ColumnType::Boolean, _) => "BOOLEAN".to_owned(),
        (ColumnType::TimestampText, Dialect::Mssql) => "NVARCHAR(32)".to_owned(),
        (ColumnType::TimestampText, _) => "VARCHAR(32)".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_cross_column_checks_are_table_constraints() {
        let bp = TableBlueprint::new("example")
            .column(TableBlueprint::bigint("ceiling").not_null())
            .column(
                TableBlueprint::bigint("used")
                    .not_null()
                    .default_raw("0")
                    .check("used >= 0 AND used <= ceiling"),
            );
        let mysql = bp.render_create(Dialect::MySql).expect("MySQL is portable");
        assert!(mysql.contains("used BIGINT NOT NULL DEFAULT 0,\n"));
        assert!(mysql.contains("    CHECK (used >= 0 AND used <= ceiling)"));
        // Do not change existing SQLite/PostgreSQL migration checksums.
        assert!(
            bp.render_create(Dialect::Postgres)
                .expect("PostgreSQL is portable")
                .contains("used BIGINT NOT NULL DEFAULT 0 CHECK (used >= 0 AND used <= ceiling)")
        );
    }

    #[test]
    fn mysql_inline_references_become_enforced_foreign_keys() {
        let bp = TableBlueprint::new("child").column(
            TableBlueprint::uuid_bytes("parent_id")
                .not_null()
                .references("parent", "id"),
        );
        let sql = bp.render_create(Dialect::MySql).expect("MySQL is portable");
        assert!(sql.contains("FOREIGN KEY (parent_id) REFERENCES parent(id) ON DELETE RESTRICT"));
        assert!(!sql.contains("CHECK (octet_length(parent_id) = 16) REFERENCES"));
        // MariaDB 10.5+ enforces inline REFERENCES; preserve its migration SQL.
        assert!(
            bp.render_create(Dialect::MariaDb)
                .expect("MariaDB is portable")
                .contains("CHECK (octet_length(parent_id) = 16) REFERENCES")
        );
    }

    #[test]
    fn rendering_fails_closed_for_unsupported_dialects() {
        let bp = TableBlueprint::new("example").column(TableBlueprint::bigint("id"));
        assert!(bp.render_create(Dialect::ClickHouse).is_none());
        assert!(bp.render_drop(Dialect::ClickHouse).is_none());
        for dialect in PORTABLE_DIALECTS {
            assert!(bp.render_create(dialect).is_some());
            assert!(bp.render_drop(dialect).is_some());
        }
    }

    #[test]
    fn var_binary_renders_per_dialect_with_sqlite_blob_guard() {
        let bp = TableBlueprint::new("example").column(
            TableBlueprint::var_binary("slug", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("slug".to_owned(), 1, 128)),
        );
        let sqlite = bp.render_create(Dialect::Sqlite).expect("portable");
        assert!(sqlite.contains("slug BLOB NOT NULL CHECK (typeof(slug) = 'blob' AND length(slug) BETWEEN 1 AND 128)"), "{sqlite}");
        for dialect in [Dialect::LibSql, Dialect::D1] {
            let sql = bp.render_create(dialect).expect("portable");
            assert!(sql.contains("slug BLOB"), "{dialect:?}: {sql}");
            assert!(sql.contains("typeof(slug) = 'blob'"), "{dialect:?}: {sql}");
        }
        let pg = bp.render_create(Dialect::Postgres).expect("portable");
        assert!(
            pg.contains("slug BYTEA NOT NULL CHECK (octet_length(slug) BETWEEN 1 AND 128)"),
            "{pg}"
        );
        for dialect in [Dialect::MySql, Dialect::MariaDb, Dialect::Mssql] {
            let sql = bp.render_create(dialect).expect("portable");
            assert!(sql.contains("slug VARBINARY(128)"), "{dialect:?}: {sql}");
        }
        let mssql = bp.render_create(Dialect::Mssql).expect("portable");
        assert!(
            mssql.contains("DATALENGTH(slug) BETWEEN 1 AND 128"),
            "{mssql}"
        );
        // Nullable VarBinary keeps the guard inside the IS NULL disjunction.
        let bp_null = TableBlueprint::new("example").column(
            TableBlueprint::var_binary("origin", 320).check_expr(
                CheckExpr::NullableByteLenBetween("origin".to_owned(), 1, 320),
            ),
        );
        let sqlite = bp_null.render_create(Dialect::Sqlite).expect("portable");
        assert!(
            sqlite.contains(
                "origin IS NULL OR (typeof(origin) = 'blob' AND length(origin) BETWEEN 1 AND 320)"
            ),
            "{sqlite}"
        );
    }

    #[test]
    fn fixed_binary_and_primary_key_render_blob_guard_and_not_null() {
        let bp = TableBlueprint::new("example")
            .column(TableBlueprint::uuid_bytes("id").primary_key())
            .column(
                TableBlueprint::fixed_binary("sha256", 32)
                    .not_null()
                    .check_expr(CheckExpr::ByteLenEq("sha256".to_owned(), 32)),
            )
            .column(
                TableBlueprint::nullable_uuid_bytes("parent_id")
                    .check_expr(CheckExpr::NullableByteLenEq("parent_id".to_owned(), 16)),
            );
        let sqlite = bp.render_create(Dialect::Sqlite).expect("portable");
        // Single-column PKs carry explicit NOT NULL (SQLite otherwise
        // allows NULL in a non-INTEGER PRIMARY KEY column).
        assert!(sqlite.contains("id BLOB NOT NULL PRIMARY KEY"), "{sqlite}");
        // FixedBinary checks are blob-guarded exactly like VarBinary.
        assert!(
            sqlite.contains("CHECK (typeof(id) = 'blob' AND length(id) = 16)"),
            "{sqlite}"
        );
        assert!(
            sqlite.contains("CHECK (typeof(sha256) = 'blob' AND length(sha256) = 32)"),
            "{sqlite}"
        );
        assert!(
            sqlite.contains(
                "parent_id IS NULL OR (typeof(parent_id) = 'blob' AND length(parent_id) = 16)"
            ),
            "{sqlite}"
        );
        for dialect in PORTABLE_DIALECTS {
            let sql = bp.render_create(dialect).expect("portable");
            assert!(sql.contains("NOT NULL PRIMARY KEY"), "{dialect:?}: {sql}");
        }
        let pg = bp.render_create(Dialect::Postgres).expect("portable");
        assert!(pg.contains("id BYTEA NOT NULL PRIMARY KEY"), "{pg}");
        assert!(!pg.contains("typeof("), "{pg}");
    }

    #[test]
    fn zero_uuid_slot_and_nonzero_uuid_render_per_dialect() {
        let bp = TableBlueprint::new("example")
            .column(TableBlueprint::uuid_bytes("id").not_null())
            .column(TableBlueprint::nullable_uuid_bytes("parent_id"))
            .column(TableBlueprint::uuid_bytes("parent_slot").not_null())
            .table_check_expr(CheckExpr::ZeroUuidSlot {
                nullable_col: "parent_id".to_owned(),
                slot_col: "parent_slot".to_owned(),
            })
            .table_check_expr(CheckExpr::NonZeroUuid("id".to_owned()));
        let sqlite = bp.render_create(Dialect::Sqlite).expect("portable");
        assert!(sqlite.contains("(parent_id IS NULL AND parent_slot = X'00000000000000000000000000000000') OR (parent_id IS NOT NULL AND parent_slot = parent_id)"), "{sqlite}");
        assert!(
            sqlite.contains("id <> X'00000000000000000000000000000000'"),
            "{sqlite}"
        );
        let pg = bp.render_create(Dialect::Postgres).expect("portable");
        assert!(
            pg.contains("parent_slot = decode('00000000000000000000000000000000', 'hex')"),
            "{pg}"
        );
        assert!(
            pg.contains("id <> decode('00000000000000000000000000000000', 'hex')"),
            "{pg}"
        );
        for dialect in [Dialect::MySql, Dialect::MariaDb, Dialect::Mssql] {
            let sql = bp.render_create(dialect).expect("portable");
            assert!(
                sql.contains("0x00000000000000000000000000000000") == (dialect == Dialect::Mssql),
                "{dialect:?}: {sql}"
            );
            assert!(
                sql.contains("parent_slot = parent_id"),
                "{dialect:?}: {sql}"
            );
        }
        // Legacy ZeroUuidScope renders identically through the shared helper.
        let legacy = TableBlueprint::new("example")
            .column(TableBlueprint::nullable_uuid_bytes("tenant_id"))
            .column(TableBlueprint::uuid_bytes("chain_scope").not_null())
            .table_check_expr(CheckExpr::ZeroUuidScope {
                tenant_col: "tenant_id".to_owned(),
                scope_col: "chain_scope".to_owned(),
            })
            .render_create(Dialect::Sqlite)
            .expect("portable");
        assert!(legacy.contains("(tenant_id IS NULL AND chain_scope = X'00000000000000000000000000000000') OR (tenant_id IS NOT NULL AND chain_scope = tenant_id)"), "{legacy}");
    }

    #[test]
    fn primary_key_renders_before_unique_constraints() {
        let bp = TableBlueprint::new("vault_group")
            .column(TableBlueprint::uuid_bytes("vault_id").not_null())
            .column(TableBlueprint::uuid_bytes("id").not_null())
            .column(TableBlueprint::var_binary("full_prefix", 1024).not_null())
            .composite_primary_key(["vault_id", "id"])
            .unique_columns(["vault_id", "full_prefix"]);
        for dialect in PORTABLE_DIALECTS {
            let sql = bp.render_create(dialect).expect("portable");
            let pk = sql.find("PRIMARY KEY (vault_id, id)").expect("pk");
            let uniq = sql.find("UNIQUE (vault_id, full_prefix)").expect("unique");
            assert!(pk < uniq, "{dialect:?}: {sql}");
        }
    }

    #[test]
    fn mysql_vault_foreign_keys_have_matching_types_and_unique_parent_keys() {
        for format in [
            crate::StoreFormat::LocalSqlite,
            crate::StoreFormat::RemoteServer,
        ] {
            let tables = crate::vault_schema::vault_blueprints(format);
            for table in &tables {
                for fk in &table.foreign_keys {
                    let parent = tables
                        .iter()
                        .find(|p| p.name == fk.ref_table)
                        .expect("parent");
                    let primary: Vec<_> = parent
                        .columns
                        .iter()
                        .filter(|c| c.primary_key)
                        .map(|c| c.name.clone())
                        .collect();
                    assert!(
                        parent.uniques.contains(&fk.ref_columns)
                            || parent.composite_pk == fk.ref_columns
                            || primary == fk.ref_columns,
                        "{} -> {} must reference a complete unique key (MySQL 8.4)",
                        table.name,
                        parent.name
                    );
                    for (child_col, parent_col) in fk.columns.iter().zip(&fk.ref_columns) {
                        let child = table
                            .columns
                            .iter()
                            .find(|c| &c.name == child_col)
                            .expect("child column");
                        let referenced = parent
                            .columns
                            .iter()
                            .find(|c| &c.name == parent_col)
                            .expect("parent column");
                        assert_eq!(
                            child.kind, referenced.kind,
                            "{} -> {}",
                            table.name, parent.name
                        );
                    }
                }
            }
        }
    }
}
