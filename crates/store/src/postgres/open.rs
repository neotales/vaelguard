//! PostgreSQL connection pool creation, Mark 2 migration execution
//! (`neotales-migration-postgres`), and `vault_meta` schema-family / format validation.
//!
//! PostgreSQL strictly serves [`StoreFormat::RemoteServer`]: any other requested
//! format is rejected with [`OpenError::StoreModeMismatch`] before any migration runs.

use std::fmt;
use std::time::Duration;

use neotales_dbapi::query::prelude::{Query, Select};
use neotales_dbapi::{DbError, Pool as DbPool, QueryOptions, RowLimit, TxOptions};
use neotales_dbapi_postgres::{Config, PoolOptions, PostgresPool, Profile, VerifiedTls};
use vaelguard_core::{StoreError, StoreFormat};

use crate::{SCHEMA_FAMILY, SqlDialect, migrations_store_format};

pub use crate::postgres::migrations::SUPPORTED_SCHEMA_VERSION;
use crate::postgres::store_impl::PostgresVaultStore;

/// Render the Mark 2 PostgreSQL vault schema (tables + indexes + `vault_meta` seed,
/// every table qualified with `public.`) for `format`.
///
/// Returns `None` only if the fail-closed renderer returns `None` (never panics).
#[must_use]
pub fn render_postgres_schema(format: StoreFormat) -> Option<String> {
    vaelguard_migrations::drivers::postgres::render_postgres_schema(migrations_store_format(format))
}

impl From<crate::postgres::migrations::PostgresMigrationError> for OpenError {
    fn from(error: crate::postgres::migrations::PostgresMigrationError) -> Self {
        match error {
            crate::postgres::migrations::PostgresMigrationError::Migration(error) => {
                Self::Migration(error)
            }
        }
    }
}

/// Apply or verify the Mark 2 vault schema on an existing PostgreSQL pool.
///
/// # Errors
/// Returns [`OpenError::Migration`] on migration or ledger failure.
pub async fn migrate(pool: &dyn DbPool, format: StoreFormat) -> Result<(), OpenError> {
    vaelguard_migrations::drivers::postgres::migrate(pool, migrations_store_format(format))
        .await
        .map_err(Into::into)
}

/// Options controlling how [`open_url`] and [`open_with_pool`] open a PostgreSQL vault store.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Physical store topology (`vault_meta.store_format`). PostgreSQL requires
    /// [`StoreFormat::RemoteServer`]; [`StoreFormat::LocalSqlite`] is rejected.
    pub store_format: StoreFormat,
    /// Maximum pool connections (`16` default).
    pub max_connections: u32,
    /// Whole-query timeout ceiling (`30s` default).
    pub query_timeout: Duration,
    /// Connection establishment timeout (`5s` default).
    pub connect_timeout: Duration,
    /// Idle connection TTL (`300s` default).
    pub idle_ttl: Duration,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            store_format: StoreFormat::RemoteServer,
            max_connections: 16,
            query_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
            idle_ttl: Duration::from_secs(300),
        }
    }
}

/// Sanitized error returned when opening or migrating a PostgreSQL vault store.
#[derive(Debug)]
pub enum OpenError {
    /// Driver-neutral database error (never retains raw driver strings or credentials).
    Database(DbError),
    /// Migration ledger mismatch, untracked conflicting objects, or unsupported Postgres version.
    Migration(neotales_migration_postgres::Error),
    /// `vault_meta` row is missing, is not `schema_family = 'vgmk2'`, or is otherwise malformed.
    CorruptSchema,
    /// Existing database `store_format` does not match requested [`OpenOptions::store_format`]
    /// (including any [`StoreFormat::LocalSqlite`] request against PostgreSQL).
    StoreModeMismatch,
    /// Database schema version is newer than [`SUPPORTED_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Persisted `schema_version`.
        schema_version: i64,
        /// Persisted `min_reader_version`.
        min_reader_version: i64,
    },
    /// Built-in `vault_secret_template` seeding failed.
    Seed(StoreError),
    /// Connection URL or TLS configuration is invalid.
    InvalidUrl,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(e) => write!(f, "database error: {e}"),
            Self::Migration(e) => write!(f, "migration error: {e}"),
            Self::CorruptSchema => f.write_str("corrupt vault_meta schema header"),
            Self::StoreModeMismatch => f.write_str("vault store_format mismatch"),
            Self::UnsupportedSchemaVersion {
                schema_version,
                min_reader_version,
            } => write!(
                f,
                "unsupported vault schema version (schema={schema_version}, min_reader={min_reader_version})"
            ),
            Self::Seed(e) => write!(f, "template seed error: {e}"),
            Self::InvalidUrl => f.write_str("invalid PostgreSQL connection URL"),
        }
    }
}

impl std::error::Error for OpenError {}

/// Parse a `postgres://` or `postgresql://` connection URL into a [`PostgresPool`].
///
/// Uses verified `WebPKI` TLS by default; permits `plaintext_loopback` ONLY when `sslmode=disable`
/// or `sslmode=plaintext_loopback` is explicitly set on a numeric loopback host (`127.0.0.1` / `::1`).
///
/// # Errors
/// Returns [`OpenError::InvalidUrl`] or [`OpenError::Database`] if the URL, pool policy, or TLS
/// configuration is invalid.
pub fn connect_postgres_url(url: &str, opts: &OpenOptions) -> Result<PostgresPool, OpenError> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://")) {
        return Err(OpenError::InvalidUrl);
    }
    let parsed_url = url::Url::parse(trimmed).map_err(|_| OpenError::InvalidUrl)?;
    let use_loopback_plaintext = parsed_url.query_pairs().any(|(k, v)| {
        k.eq_ignore_ascii_case("sslmode")
            && (v.eq_ignore_ascii_case("disable") || v.eq_ignore_ascii_case("plaintext_loopback"))
    });
    let config: Config = trimmed.parse().map_err(|_| OpenError::InvalidUrl)?;
    let profile = Profile::normal(opts.query_timeout, opts.connect_timeout)
        .map_err(|_| OpenError::InvalidUrl)?;
    let max_conns =
        usize::try_from(opts.max_connections.max(1)).map_err(|_| OpenError::InvalidUrl)?;
    let pool_options =
        PoolOptions::new(max_conns, profile, opts.idle_ttl).map_err(OpenError::Database)?;

    if use_loopback_plaintext {
        PostgresPool::plaintext_loopback(config, pool_options).map_err(OpenError::Database)
    } else {
        let tls = VerifiedTls::webpki().map_err(|_| OpenError::InvalidUrl)?;
        PostgresPool::new(config, tls, pool_options).map_err(OpenError::Database)
    }
}

/// Verify the Mark 2 `vault_meta` header: `schema_family == 'vgmk2'`,
/// `schema_version == SUPPORTED_SCHEMA_VERSION`, `min_reader_version <= SUPPORTED_SCHEMA_VERSION`,
/// and `store_format == "remote_server"` matching the requested format. Pre-Mark-2
/// (`vaelguard-vault/v1`) or unknown schema families fail closed with
/// [`OpenError::CorruptSchema`].
async fn verify_mark2_vault_meta(
    pool: &PostgresPool,
    requested_format: StoreFormat,
) -> Result<(), OpenError> {
    let mut session = pool.acquire_async().await.map_err(OpenError::Database)?;
    let query = Select::from_table("vault_meta")
        .select([
            "schema_family",
            "schema_version",
            "min_reader_version",
            "store_format",
        ])
        .where_eq("singleton", 1_i64)
        .render(neotales_dbapi::Dialect::Postgres)
        .map_err(OpenError::Database)?;
    let row = session
        .fetch_first_async(
            query.sql(),
            QueryOptions::new()
                .bind_all(query.parameters())
                .limit(RowLimit::new(1, 512).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?
        .ok_or(OpenError::CorruptSchema)?;

    let schema_family: String = row
        .read("schema_family")
        .map_err(|_| OpenError::CorruptSchema)?;
    if schema_family != SCHEMA_FAMILY {
        return Err(OpenError::CorruptSchema);
    }
    let schema_version: i64 = row
        .read("schema_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    let min_reader_version: i64 = row
        .read("min_reader_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    if schema_version > SUPPORTED_SCHEMA_VERSION || min_reader_version > SUPPORTED_SCHEMA_VERSION {
        return Err(OpenError::UnsupportedSchemaVersion {
            schema_version,
            min_reader_version,
        });
    }
    if schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(OpenError::CorruptSchema);
    }
    let persisted_format_str: String = row
        .read("store_format")
        .map_err(|_| OpenError::CorruptSchema)?;
    let persisted_format =
        StoreFormat::parse(&persisted_format_str).map_err(|_| OpenError::CorruptSchema)?;
    if persisted_format != StoreFormat::RemoteServer || persisted_format != requested_format {
        return Err(OpenError::StoreModeMismatch);
    }
    Ok(())
}

/// Idempotently seed the 9 built-in `vault_secret_template` definitions on `pool`.
async fn seed_builtin_templates_on_pool(pool: &PostgresPool) -> Result<(), OpenError> {
    let mut session = pool.acquire_async().await.map_err(OpenError::Database)?;
    let tx = session
        .begin_async(TxOptions::default())
        .await
        .map_err(OpenError::Database)?;
    let mut dialect_tx = crate::provider::DialectTx::from_transaction(SqlDialect::Postgres, tx);
    crate::tx_helpers::seed_builtin_templates(&mut dialect_tx)
        .await
        .map_err(OpenError::Seed)?;
    dialect_tx.commit_async().await.map_err(OpenError::Database)
}

/// Open, migrate, and validate a [`PostgresVaultStore`] on an existing [`PostgresPool`].
///
/// # Errors
/// Returns [`OpenError`] on migration failure, corrupt `vault_meta`, unsupported schema version,
/// or `store_format` mismatch. A [`StoreFormat::LocalSqlite`] request is rejected with
/// [`OpenError::StoreModeMismatch`] before any migration executes.
pub async fn open_with_pool(
    pool: PostgresPool,
    opts: OpenOptions,
) -> Result<PostgresVaultStore, OpenError> {
    if opts.store_format != StoreFormat::RemoteServer {
        return Err(OpenError::StoreModeMismatch);
    }
    migrate(&pool, opts.store_format).await?;
    verify_mark2_vault_meta(&pool, opts.store_format).await?;
    seed_builtin_templates_on_pool(&pool).await?;
    Ok(PostgresVaultStore::with_store_format(
        pool,
        opts.store_format,
    ))
}

/// Connect to a PostgreSQL URL, apply migrations, verify `vault_meta`, and return a
/// [`PostgresVaultStore`].
///
/// # Errors
/// Returns [`OpenError`] on URL, connection, migration, or schema metadata failure.
pub async fn open_url(url: &str, opts: OpenOptions) -> Result<PostgresVaultStore, OpenError> {
    let pool = connect_postgres_url(url, &opts)?;
    open_with_pool(pool, opts).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_exports_preserve_open_error() {
        fn check(pool: &PostgresPool) {
            fn output(_: impl std::future::Future<Output = Result<(), OpenError>>) {}
            output(crate::postgres::migrations::migrate(
                pool,
                StoreFormat::RemoteServer,
            ));
            output(crate::postgres::migrate(pool, StoreFormat::RemoteServer));
        }
        // Type-check both public paths without requiring a live PostgreSQL service.
        std::hint::black_box(check);
    }

    #[test]
    fn migration_definitions_and_url_validation() {
        let _coll = crate::postgres::migrations::vault_migrations(
            crate::MigrationsStoreFormat::RemoteServer,
        )
        .expect("valid postgres vault migrations");
        let rendered =
            render_postgres_schema(StoreFormat::RemoteServer).expect("remote schema renders");
        assert!(rendered.contains("vault_meta"));
        assert!(rendered.contains(SCHEMA_FAMILY));
        assert!(rendered.contains("remote_server"));
        assert!(matches!(
            connect_postgres_url("sqlite://bad", &OpenOptions::default()),
            Err(OpenError::InvalidUrl)
        ));
        assert_eq!(
            OpenOptions::default().store_format,
            StoreFormat::RemoteServer
        );
    }
}
