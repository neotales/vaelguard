//! SQL dialect abstraction and safe placeholder rewriter (`?` -> `$1..$N` for PostgreSQL,
//! `@P1..@PN` for MSSQL) for trusted static SQL statements shared across all supported
//! `neotales-dbapi` providers.

use std::borrow::Cow;
use std::fmt::Write as _;

use neotales_dbapi::Dialect;

/// Supported SQL dialect for [`crate::DbapiVaultStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    /// SQLite (`?` positional parameters, `BEGIN IMMEDIATE`).
    Sqlite,
    /// PostgreSQL (`$1, $2, ...` positional parameters, `pg_advisory_xact_lock`).
    Postgres,
    /// MySQL (`?` positional parameters, `GET_LOCK`).
    MySql,
    /// MariaDB (`?` positional parameters, `GET_LOCK`).
    MariaDb,
    /// Microsoft SQL Server (`@P1, @P2, ...` positional parameters, `sp_getapplock`).
    Mssql,
    /// Remote libSQL / Turso (`?` positional parameters, SQLite-compatible DDL).
    LibSql,
    /// Cloudflare D1 (`?` positional parameters, SQLite-compatible DDL).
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

/// Rewrite positional `?` bind markers into dialect-native placeholders:
/// - [`SqlDialect::Postgres`]: `$1, $2, ...`
/// - [`SqlDialect::Mssql`]: `@P1, @P2, ...`
/// - [`SqlDialect::Sqlite`], [`SqlDialect::MySql`], [`SqlDialect::MariaDb`],
///   [`SqlDialect::LibSql`], [`SqlDialect::D1`]: zero-allocation `Cow::Borrowed(sql)`.
///
/// Preserves string literals (`'...'`), quoted identifiers (`"..."`), SQL line comments
/// (`-- ...`), block comments (`/* ... */`), dollar-quoted blocks (`$tag$...$tag$`), and
/// PostgreSQL JSONB operators (`?|`, `?&`).
#[must_use]
pub fn rewrite_sql(dialect: SqlDialect, sql: &str) -> Cow<'_, str> {
    match dialect {
        SqlDialect::Sqlite
        | SqlDialect::MySql
        | SqlDialect::MariaDb
        | SqlDialect::LibSql
        | SqlDialect::D1 => Cow::Borrowed(sql),
        SqlDialect::Postgres => {
            if !sql.as_bytes().contains(&b'?') {
                return Cow::Borrowed(sql);
            }
            Cow::Owned(rewrite_numbered_placeholders(sql, "$", true))
        }
        SqlDialect::Mssql => {
            if !sql.as_bytes().contains(&b'?') {
                return Cow::Borrowed(sql);
            }
            Cow::Owned(rewrite_numbered_placeholders(sql, "@P", false))
        }
    }
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if bytes[i] == quote {
            if i + 1 < len && bytes[i + 1] == quote {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    len
}

fn rewrite_numbered_placeholders(sql: &str, prefix: &str, preserve_pg_ops: bool) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 16);
    let mut i = 0usize;
    let mut param_idx = 0usize;

    while i < len {
        match bytes[i] {
            b'\'' | b'"' => {
                let end = skip_quoted(bytes, i, bytes[i]);
                out.push_str(&sql[i..end]);
                i = end;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                let start = i;
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&sql[start..i]);
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                let start = i;
                let mut depth = 1usize;
                i += 2;
                while i < len && depth > 0 {
                    if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                out.push_str(&sql[start..i]);
            }
            b'$' if preserve_pg_ops => {
                if let Some(tag_end) = parse_dollar_tag(bytes, i) {
                    let tag = &sql[i..=tag_end];
                    let start = i;
                    i = tag_end + 1;
                    if let Some(rel_close) = sql[i..].find(tag) {
                        i += rel_close + tag.len();
                    } else {
                        i = len;
                    }
                    out.push_str(&sql[start..i]);
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            b'?' => {
                if preserve_pg_ops && i + 1 < len && matches!(bytes[i + 1], b'|' | b'&') {
                    out.push('?');
                    out.push(char::from(bytes[i + 1]));
                    i += 2;
                } else {
                    param_idx += 1;
                    let _ = write!(out, "{prefix}{param_idx}");
                    i += 1;
                }
            }
            _ => {
                let ch = sql[i..].chars().next().expect("valid UTF-8 slice");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    out
}

fn parse_dollar_tag(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 1 >= len || bytes[start] != b'$' {
        return None;
    }
    if bytes[start + 1] == b'$' {
        return Some(start + 1);
    }
    if !(bytes[start + 1].is_ascii_alphabetic() || bytes[start + 1] == b'_') {
        return None;
    }
    let mut j = start + 2;
    while j < len {
        if bytes[j] == b'$' {
            return Some(j);
        }
        if !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            return None;
        }
        j += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{SqlDialect, rewrite_sql};

    #[test]
    fn sqlite_family_and_mysql_are_borrowed_noops() {
        let sql = "SELECT * FROM vault WHERE id = ? AND slug = ?";
        for dialect in [
            SqlDialect::Sqlite,
            SqlDialect::MySql,
            SqlDialect::MariaDb,
            SqlDialect::LibSql,
            SqlDialect::D1,
        ] {
            let out = rewrite_sql(dialect, sql);
            assert!(matches!(out, std::borrow::Cow::Borrowed(_)));
            assert_eq!(out, sql);
        }
    }

    #[test]
    fn postgres_rewrites_placeholders_and_preserves_literals_comments_and_operators() {
        let sql = "SELECT 'what?''s up?', \"col?\", payload ?| array['a'] -- ? comment\n \
                   /* nested /* ? */ ? */ FROM vault WHERE id = ? AND tag = $q$?$q$ AND slug = ?";
        let out = rewrite_sql(SqlDialect::Postgres, sql);
        assert_eq!(
            out,
            "SELECT 'what?''s up?', \"col?\", payload ?| array['a'] -- ? comment\n \
             /* nested /* ? */ ? */ FROM vault WHERE id = $1 AND tag = $q$?$q$ AND slug = $2"
        );
    }

    #[test]
    fn mssql_rewrites_placeholders_to_at_p_notation() {
        let sql = "SELECT * FROM vault WHERE tenant_id = ? AND slug = ? AND note <> '?'";
        let out = rewrite_sql(SqlDialect::Mssql, sql);
        assert_eq!(
            out,
            "SELECT * FROM vault WHERE tenant_id = @P1 AND slug = @P2 AND note <> '?'"
        );
    }
}
