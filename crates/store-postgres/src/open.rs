//! PostgreSQL connection pool creation, migration execution (`neotales-migration-postgres`),
//! and `vault_meta` schema-version / `store_kind` validation.

use std::fmt;
use std::time::Duration;

use neotales_dbapi::{DbError, Pool as DbPool, QueryOptions, RowLimit};
use neotales_dbapi_postgres::{Config, PoolOptions, PostgresPool, Profile, VerifiedTls};
use neotales_migration::{Migration, Migrations};
use neotales_migration_postgres::PostgresBackend;
use vaelguard_core::StoreKind;
use vaelguard_store_dbapi::params::text;

use crate::store_impl::PostgresVaultStore;

/// Embedded net-new PostgreSQL vault schema v3 (`0001_vault.sql`).
pub const SCHEMA: &str = include_str!("../migrations/0001_vault.sql");

/// Highest `vault_meta.schema_version` supported by this crate.
pub const SUPPORTED_SCHEMA_VERSION: i64 = 3;

const SCHEMA_NAME: &str = "public";
const MIGRATION_MODULE: &str = "vault";
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/postgres/v3";
const MIGRATION_LEDGER: &str = "vault_schema_history";
const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// All 27 vault tables owned by the `"vault"` PostgreSQL migration ledger.
const MANAGED_OBJECTS: [(&str, &str); 27] = [
    (SCHEMA_NAME, "vault_meta"),
    (SCHEMA_NAME, "vault_encryption_policy"),
    (SCHEMA_NAME, "vault_org_ca"),
    (SCHEMA_NAME, "vault_org_ca_crl"),
    (SCHEMA_NAME, "vault_principal_key"),
    (SCHEMA_NAME, "vault"),
    (SCHEMA_NAME, "vault_folder"),
    (SCHEMA_NAME, "vault_key_slot"),
    (SCHEMA_NAME, "vault_secrets"),
    (SCHEMA_NAME, "vault_secret_versions"),
    (SCHEMA_NAME, "vault_key_meta"),
    (SCHEMA_NAME, "vault_cert_meta"),
    (SCHEMA_NAME, "vault_login_index"),
    (SCHEMA_NAME, "vault_secret_links"),
    (SCHEMA_NAME, "vault_grant"),
    (SCHEMA_NAME, "vault_audit"),
    (SCHEMA_NAME, "vault_change_log"),
    (SCHEMA_NAME, "vault_sync_cursor"),
    (SCHEMA_NAME, "vault_local_unlock_slot"),
    (SCHEMA_NAME, "vault_sync_remote"),
    (SCHEMA_NAME, "vault_icons"),
    (SCHEMA_NAME, "vault_secret_tags"),
    (SCHEMA_NAME, "vault_secret_files"),
    (SCHEMA_NAME, "vault_passkey_index"),
    (SCHEMA_NAME, "vault_agent_policy"),
    (SCHEMA_NAME, "vault_agent_token"),
    (SCHEMA_NAME, "vault_local_factor_hint"),
];

/// Options controlling how [`open_url`] and [`open_with_pool`] open a PostgreSQL vault store.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Expected operating topology (`Server` default).
    pub store_kind: StoreKind,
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
            store_kind: StoreKind::Server,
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
    /// `vault_meta` row is missing or malformed.
    CorruptSchema,
    /// Existing database `store_kind` does not match requested [`OpenOptions::store_kind`].
    StoreModeMismatch,
    /// Database schema version is newer than [`SUPPORTED_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Persisted `schema_version`.
        schema_version: i64,
        /// Persisted `min_reader_version`.
        min_reader_version: i64,
    },
    /// Connection URL or TLS configuration is invalid.
    InvalidUrl,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(e) => write!(f, "database error: {e}"),
            Self::Migration(e) => write!(f, "migration error: {e}"),
            Self::CorruptSchema => f.write_str("corrupt vault_meta schema header"),
            Self::StoreModeMismatch => f.write_str("vault store_kind mismatch"),
            Self::UnsupportedSchemaVersion {
                schema_version,
                min_reader_version,
            } => write!(
                f,
                "unsupported vault schema version (schema={schema_version}, min_reader={min_reader_version})"
            ),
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

fn migrations() -> Result<Migrations, neotales_migration_postgres::Error> {
    let v1 = Migration::new(1, "vault_schema_v3", SCHEMA, None)
        .map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)?;
    Migrations::new(vec![v1]).map_err(|_| neotales_migration_postgres::Error::InvalidDefinitions)
}

/// Apply the PostgreSQL vault schema migrations on `pool` using `vault_schema_history`.
///
/// # Errors
/// Returns [`OpenError::Migration`] if the migration ledger or schema check fails.
pub async fn migrate(pool: &dyn DbPool) -> Result<(), OpenError> {
    let backend = PostgresBackend::new(SCHEMA_NAME, MIGRATION_LEDGER, MIGRATION_LOCK_TIMEOUT)
        .map_err(OpenError::Migration)?;
    let coll = migrations().map_err(OpenError::Migration)?;
    backend
        .up(
            pool,
            MIGRATION_MODULE,
            &coll,
            MIGRATION_FINGERPRINT,
            &MANAGED_OBJECTS,
        )
        .await
        .map_err(OpenError::Migration)?;
    Ok(())
}

/// Open, migrate, and validate a [`PostgresVaultStore`] on an existing [`PostgresPool`].
///
/// # Errors
/// Returns [`OpenError`] on migration failure, corrupt `vault_meta`, unsupported schema version,
/// or `store_kind` mismatch.
pub async fn open_with_pool(
    pool: PostgresPool,
    opts: OpenOptions,
) -> Result<PostgresVaultStore, OpenError> {
    let mut session = pool.acquire_async().await.map_err(OpenError::Database)?;
    let existing = session
        .fetch_first_async(
            "SELECT to_regclass('public.vault_meta')::text AS reg",
            QueryOptions::new().limit(RowLimit::new(1, 256).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?;
    let already_exists = existing
        .and_then(|r| r.read::<Option<String>>("reg").ok().flatten())
        .is_some();
    drop(session);

    migrate(&pool).await?;

    let mut session = pool.acquire_async().await.map_err(OpenError::Database)?;
    if !already_exists && opts.store_kind != StoreKind::Server {
        let params = [text(opts.store_kind.as_str())];
        session
            .execute_async(
                "UPDATE vault_meta SET store_kind = $1 WHERE singleton = 1",
                QueryOptions::new().bind_all(&params),
            )
            .await
            .map_err(OpenError::Database)?;
    }

    let row = session
        .fetch_first_async(
            "SELECT schema_version, min_reader_version, store_kind FROM vault_meta WHERE singleton = 1",
            QueryOptions::new().limit(RowLimit::new(1, 512).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?
        .ok_or(OpenError::CorruptSchema)?;

    let schema_version: i64 = row
        .read("schema_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    let min_reader_version: i64 = row
        .read("min_reader_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    let store_kind_str: String = row
        .read("store_kind")
        .map_err(|_| OpenError::CorruptSchema)?;

    if min_reader_version > SUPPORTED_SCHEMA_VERSION {
        return Err(OpenError::UnsupportedSchemaVersion {
            schema_version,
            min_reader_version,
        });
    }
    let persisted_kind = StoreKind::parse(&store_kind_str).map_err(|_| OpenError::CorruptSchema)?;
    if persisted_kind != opts.store_kind {
        return Err(OpenError::StoreModeMismatch);
    }

    Ok(PostgresVaultStore::with_store_kind(pool, opts.store_kind))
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
    fn migration_definitions_and_url_validation() {
        let _coll = migrations().expect("valid postgres vault migrations");
        assert!(SCHEMA.contains("CREATE TABLE public.vault_meta"));
        assert!(SCHEMA.contains("USING ERRCODE = '23514'"));
        assert!(matches!(
            connect_postgres_url("sqlite://bad", &OpenOptions::default()),
            Err(OpenError::InvalidUrl)
        ));
    }
}
