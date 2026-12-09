//! SQL dialect capabilities shared across supported `neotales-dbapi` providers.

use neotales_dbapi::Dialect;

/// Supported SQL dialect for [`crate::DbapiVaultStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    /// SQLite (`BEGIN IMMEDIATE`).
    Sqlite,
    /// PostgreSQL (`pg_advisory_xact_lock`).
    Postgres,
    /// MySQL (`GET_LOCK`).
    MySql,
    /// MariaDB (`GET_LOCK`).
    MariaDb,
    /// Microsoft SQL Server (`sp_getapplock`).
    Mssql,
    /// Remote libSQL / Turso (SQLite-compatible DDL).
    LibSql,
    /// Cloudflare D1 (SQLite-compatible DDL).
    D1,
}

impl SqlDialect {
    /// Convert to [`neotales_dbapi::Dialect`].
    #[must_use]
    pub const fn into_dbapi(self) -> Dialect {
        match self {
            Self::Sqlite => Dialect::Sqlite,
            Self::Postgres => Dialect::Postgres,
            Self::MySql => Dialect::MySql,
            Self::MariaDb => Dialect::MariaDb,
            Self::Mssql => Dialect::Mssql,
            Self::LibSql => Dialect::LibSql,
            Self::D1 => Dialect::D1,
        }
    }

    /// Convert from [`neotales_dbapi::Dialect`], returning `None` for unsupported dialects.
    #[must_use]
    pub const fn from_dbapi(dialect: Dialect) -> Option<Self> {
        match dialect {
            Dialect::Sqlite => Some(Self::Sqlite),
            Dialect::Postgres => Some(Self::Postgres),
            Dialect::MySql => Some(Self::MySql),
            Dialect::MariaDb => Some(Self::MariaDb),
            Dialect::Mssql => Some(Self::Mssql),
            Dialect::LibSql => Some(Self::LibSql),
            Dialect::D1 => Some(Self::D1),
            Dialect::ClickHouse => None,
        }
    }

    /// Whether this dialect supports `UPDATE ... RETURNING <col>` natively.
    #[must_use]
    pub const fn supports_update_returning(self) -> bool {
        matches!(
            self,
            Self::Sqlite | Self::Postgres | Self::LibSql | Self::D1
        )
    }

    /// Whether this dialect supports `INSERT ... ON CONFLICT(...) DO UPDATE`.
    #[must_use]
    pub const fn supports_on_conflict(self) -> bool {
        matches!(
            self,
            Self::Sqlite | Self::Postgres | Self::LibSql | Self::D1
        )
    }

    /// Whether this dialect uses SQLite-family SQL (`SQLite`, `libSQL`, `D1`).
    #[must_use]
    pub const fn is_sqlite_family(self) -> bool {
        matches!(self, Self::Sqlite | Self::LibSql | Self::D1)
    }
}
