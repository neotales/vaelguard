//! Native Laravel Rust (`laravel-rust 0.2.0`) application bootstrap for `vaelguard-server`.
//!
//! Replaces Laravel's default `sqlx`/bcrypt/env stack with our own crates:
//! - [`vaelx_laravel_config`] (`neotales-config`) for non-secret layered configuration
//! - [`vaelx_laravel_dbapi`] (`neotales-dbapi` + `MigrationRegistry`) for zero-`sqlx` DB pools & migrations
//! - [`vaelx_laravel_auth`] (`vaelx-auth` Argon2id / BLAKE3 / RBAC / audit)
//! - [`vaelx_laravel_resilience`] (`neotales-resilience` / `neotales-retry` GCRA + HTTP retries)
//! - [`vaelx_audit`] + [`neotales_notification_sinks`] for secondary audit & security alerts
//!
//! Supports seven database dialects, with provider-specific runtime restrictions, and shared
//! or split databases with zero foreign keys between `vault_*` and `auth_*`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::middleware;
use laravel::Application;
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use neotales_config::Value as ConfigValue;
use neotales_dbapi::{Pool as DbPool, SqlitePool};
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use neotales_notification_sinks::{AlertDispatcher, AlertHandle};
use vaelguard_core::api::DbModeDto;
use vaelguard_core::{
    Id as CoreId, InstanceFlavor, KeyBytes, MemberRole, MemberState, ScopeStatus, StoreError,
    StoreFormat, Timestamp, VaultMember, VaultScope, VaultStore, floor_micros,
};
use vaelguard_store::SqlDialect;
use vaelguard_store::postgres::{
    OpenOptions as PgVaultOpenOptions, connect_postgres_url, open_url as open_pg_vault_url,
    open_with_pool as open_pg_vault_with_pool,
};
use vaelguard_store::sqlite::{
    OpenOptions as VaultOpenOptions, open_with_options as open_vault_with_options,
    open_with_pool as open_vault_with_pool, validate_sqlite_open_path,
};
use vaelx_audit::AuditPipeline;
use vaelx_auth_core::{AuthModules, Id};
use vaelx_auth_store_postgres::PostgresStore as PgAuthStore;
use vaelx_auth_store_sqlite::{OpenError, SqliteStore};
use vaelx_laravel_auth::{SharedAuthStore, VaelAuthConfig, VaelAuthExt, auth_migration_modules};
use vaelx_laravel_config::{LaravelConfigBridge, NeotalesConfigExt};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiConnectionConfig, DbapiExt, DbapiManager};
use vaelx_laravel_resilience::ResilienceServiceProvider;
use zeroize::Zeroizing;

use crate::agent_proxy::{MAX_AGENT_PROXY_BODY_BYTES, post_agent_http_proxy};
use crate::audit::{VaelxAuditHook, build_alert_handle_from_config, build_audit_pipeline};
use crate::auth::{
    DATABASE_URL_VARIABLE, DigestKey, KEY_VARIABLE, Settings, StartupError,
    VAULT_DATABASE_URL_VARIABLE, VAULT_DB_VARIABLE, VAULT_KEK_VARIABLE, bootstrap_postgres,
    bootstrap_sqlite, decode_hex, host_allowlist, load_or_create_key, mount_hardened_auth_routes,
    security_headers,
};
use crate::backends::BackendRegistry;
use crate::config::CONFIG_FILE_VARIABLE;
use crate::migrations::{vaelguard_audit_sink_module, vaelguard_bootstrap_module};
use crate::proxy::TrustedProxySet;
use crate::throttle::{RateLimitState, gcra_rate_limit_middleware};
use crate::vault_api::vault_api_router;
use crate::vault_auth::API_KEY_PREFIX;
use crate::vault_state::{VaultServerState, decode_key_hex};

/// Shared migration ledger table used by `vaelx-auth-store-*` and `MigrationRegistry`.
pub const AUTH_MIGRATION_LEDGER: &str = "auth_schema_history";

/// Separate migration ledger for portable vault schema modules.
pub const VAULT_MIGRATION_LEDGER: &str = "vault_schema_history";

const PROVIDER_GATE_ERROR: &str = "SQLite and PostgreSQL are enabled in Mark 2 runtime pending MySQL/MariaDB/MSSQL/libSQL conformance & auth CI clearance";

const D1_RUNTIME_ERROR: &str = "Cloudflare D1 (d1://) requires a Workers wasm32 runtime; neotales-dbapi-d1 fails closed on interactive server Pool transactions";

/// Never format an upstream error payload: URL/config errors can retain credentials.
fn startup_query_failure(step: &'static str, error_variant: &'static str) -> StartupError {
    tracing::error!(step, error_variant, "database startup failed");
    StartupError::Query
}

pub(crate) fn log_startup_failure(step: &'static str, error: &StartupError) {
    let variant = match error {
        StartupError::Store(_) => "Store",
        StartupError::VaultStore(_) => "VaultStore",
        StartupError::PostgresVaultStore(_) => "PostgresVaultStore",
        StartupError::Auth(_) => "Auth",
        StartupError::Key(_) => "Key",
        StartupError::MissingAdmin => "MissingAdmin",
        StartupError::Query => "Query",
        StartupError::Task => "Task",
        StartupError::Listen(_) => "Listen",
        StartupError::Io(_) => "Io",
    };
    tracing::error!(step, error_variant = variant, "database startup failed");
}

pub(crate) fn startup_db_failure(
    step: &'static str,
    error: neotales_dbapi::DbError,
) -> StartupError {
    tracing::error!(step, error_variant = ?error.kind(), "database startup failed");
    StartupError::Query
}

/// Laravel [`ServiceProvider`] registering `vaelguard`'s vault state, audit pipeline, alert
/// handle, health route, and hardened root auth routes into Laravel's container and router.
#[derive(Clone)]
pub struct VaultServiceProvider {
    vault_state: VaultServerState,
    audit_pipeline: Arc<AuditPipeline>,
    alert_handle: AlertHandle,
    alert_dispatcher: Arc<AlertDispatcher>,
}

impl std::fmt::Debug for VaultServiceProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultServiceProvider")
            .field("vault_state", &self.vault_state)
            .finish_non_exhaustive()
    }
}

impl VaultServiceProvider {
    /// Construct a provider carrying initialized vault, audit, and notification handles.
    #[must_use]
    pub const fn new(
        vault_state: VaultServerState,
        audit_pipeline: Arc<AuditPipeline>,
        alert_handle: AlertHandle,
        alert_dispatcher: Arc<AlertDispatcher>,
    ) -> Self {
        Self {
            vault_state,
            audit_pipeline,
            alert_handle,
            alert_dispatcher,
        }
    }
}

impl ServiceProvider for VaultServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(self.vault_state.clone());
        app.instance(Arc::clone(&self.audit_pipeline));
        app.instance(self.alert_handle.clone());
        app.instance(Arc::clone(&self.alert_dispatcher));

        // `vaelguard`'s own `host_allowlist` layer enforces exact host:port matching
        // (`421 Misdirected Request` / `400 Bad Request`), so disable Laravel's `TrustHosts`
        // `APP_URL`-only filter from rejecting valid loopback hosts like `127.0.0.1:8787`.
        app.middleware()
            .replace(laravel::http::middleware::TrustHosts::only(["*"]));

        let mode = self.vault_state.auth_settings.mode;
        app.routing().routes(move |route| {
            mount_hardened_auth_routes(route, mode);
            #[cfg(feature = "embed-ui")]
            route.fallback(crate::ui::file);
        });
    }
}

/// Build the non-secret `neotales-config` bridge for Laravel Rust.
///
/// Secrets (`VAELGUARD_AUTH_KEY`, `VAELGUARD_VAULT_KEK`, `VAELGUARD_ADMIN_PASSWORD`,
/// database URLs carrying credentials) are NEVER placed into `neotales-config` snapshots.
fn build_config_bridge(
    settings: &Settings,
    db_mode: DbModeDto,
    dialect: SqlDialect,
) -> LaravelConfigBridge {
    let app_section = BTreeMap::from([
        (
            "name".to_owned(),
            ConfigValue::String("vaelguard".to_owned()),
        ),
        (
            "env".to_owned(),
            ConfigValue::String("production".to_owned()),
        ),
        (
            "url".to_owned(),
            ConfigValue::String("http://127.0.0.1:8787".to_owned()),
        ),
        ("debug".to_owned(), ConfigValue::Bool(false)),
    ]);

    let mut cache_section = BTreeMap::new();
    cache_section.insert("store".to_owned(), ConfigValue::String("memory".to_owned()));

    let mut session_section = BTreeMap::new();
    session_section.insert(
        "driver".to_owned(),
        ConfigValue::String("memory".to_owned()),
    );

    let mut queue_section = BTreeMap::new();
    queue_section.insert(
        "connection".to_owned(),
        ConfigValue::String("sync".to_owned()),
    );

    let mut vaelguard_section = BTreeMap::new();
    vaelguard_section.insert(
        "db_driver".to_owned(),
        ConfigValue::String(
            match dialect {
                SqlDialect::Sqlite => "sqlite",
                SqlDialect::Postgres => "postgres",
                SqlDialect::MySql => "mysql",
                SqlDialect::MariaDb => "mariadb",
                SqlDialect::Mssql => "mssql",
                SqlDialect::LibSql => "libsql",
                SqlDialect::D1 => "d1",
            }
            .to_owned(),
        ),
    );
    vaelguard_section.insert(
        "db_mode".to_owned(),
        ConfigValue::String(
            match db_mode {
                DbModeDto::Shared => "shared",
                DbModeDto::Separate => "separate",
            }
            .to_owned(),
        ),
    );
    vaelguard_section.insert(
        "cookie_secure".to_owned(),
        ConfigValue::Bool(settings.cookie_secure()),
    );
    vaelguard_section.insert(
        "litestream_managed".to_owned(),
        ConfigValue::Bool(settings.litestream_managed()),
    );
    vaelguard_section.insert(
        "allowed_hosts".to_owned(),
        ConfigValue::Array(
            settings
                .allowed_hosts()
                .iter()
                .cloned()
                .map(ConfigValue::String)
                .collect(),
        ),
    );
    vaelguard_section.insert(
        "allowed_origins".to_owned(),
        ConfigValue::Array(
            settings
                .allowed_origins()
                .iter()
                .cloned()
                .map(ConfigValue::String)
                .collect(),
        ),
    );

    let mut root = BTreeMap::new();
    root.insert("app".to_owned(), ConfigValue::Map(app_section));
    root.insert("cache".to_owned(), ConfigValue::Map(cache_section));
    root.insert("session".to_owned(), ConfigValue::Map(session_section));
    root.insert("queue".to_owned(), ConfigValue::Map(queue_section));
    root.insert("vaelguard".to_owned(), ConfigValue::Map(vaelguard_section));

    let bridge = LaravelConfigBridge::new()
        .replace_env(true)
        .memory("vaelguard-defaults", ConfigValue::Map(root));

    with_optional_config_file(bridge)
}

fn with_optional_config_file(mut bridge: LaravelConfigBridge) -> LaravelConfigBridge {
    if let Ok(path) = std::env::var(CONFIG_FILE_VARIABLE) {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            bridge = bridge.toml_file(
                "vaelguard-toml",
                neotales_config::TomlFile::new(trimmed).optional(true),
            );
        }
    }

    bridge
}

fn build_dbapi_config(
    default_name: &str,
    auth_conn: DbapiConnectionConfig,
    vault_conn: Option<DbapiConnectionConfig>,
    include_auth_modules: bool,
) -> Result<DbapiConfig, StartupError> {
    let bootstrap_module = vaelguard_bootstrap_module().map_err(|_| StartupError::Query)?;
    let audit_module = vaelguard_audit_sink_module().map_err(|_| StartupError::Query)?;

    let mut cfg = DbapiConfig::with_default(default_name, auth_conn)
        .migration_ledger(AUTH_MIGRATION_LEDGER)
        .replace_session_driver(false)
        .replace_cache_driver(false)
        .replace_queue_driver(false)
        .auto_migrate(true)
        .with_migration_module(bootstrap_module)
        .with_migration_module(audit_module);

    if include_auth_modules {
        let auth_modules =
            auth_migration_modules(AuthModules::all()).map_err(|_| StartupError::Query)?;
        cfg = cfg.with_migration_modules(auth_modules);
    }

    if let Some(vc) = vault_conn {
        cfg = cfg.connection("vault", vc);
    }

    Ok(cfg)
}

struct OpenedStores {
    auth_store: SharedAuthStore,
    auth_pool: Arc<dyn DbPool>,
    auth_dialect: SqlDialect,
    vault_store: Arc<dyn VaultStore>,
    db_mode: DbModeDto,
    tenant: Id,
    dbapi_cfg: DbapiConfig,
}

fn vault_database_url(settings: &Settings) -> Result<Option<Zeroizing<String>>, StartupError> {
    match settings.vault_database_url() {
        Some(url) if !url.trim().is_empty() => Ok(Some(Zeroizing::new(url.to_owned()))),
        Some(_) => Ok(None),
        None => match std::env::var(VAULT_DATABASE_URL_VARIABLE) {
            Ok(val) if !val.trim().is_empty() => Ok(Some(Zeroizing::new(val))),
            Ok(_) | Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(StartupError::Key(
                "VAELGUARD_VAULT_DATABASE_URL is not valid text",
            )),
        },
    }
}

// Compatibility adapter until the pinned Laravel bridge publishes `mariadb_url`.
pub(crate) fn mariadb_url(value: &str) -> Result<DbapiConnectionConfig, StartupError> {
    use neotales_dbapi_mariadb::{MariaDbConfig, MariaDbTls};

    let suffix = value
        .strip_prefix("mariadb://")
        .ok_or(StartupError::Query)?;
    let mysql_url = Zeroizing::new(format!("mysql://{suffix}"));
    // Reuse the bridge's strict URL and option validation before constructing the facade.
    DbapiConnectionConfig::mysql_url(&mysql_url).map_err(|_| StartupError::Query)?;
    let parsed = url::Url::parse(&mysql_url).map_err(|_| StartupError::Query)?;
    let decode = |text: &str| {
        let encoded = Zeroizing::new(format!(
            "value={}",
            text.replace('+', "%2B").replace('&', "%26")
        ));
        url::form_urlencoded::parse(encoded.as_bytes())
            .next()
            .map_or_default(|(_, value)| value.into_owned())
    };
    let host = parsed.host_str().ok_or(StartupError::Query)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let user = Zeroizing::new(decode(parsed.username()));
    let database = decode(parsed.path().trim_start_matches('/'));
    let params = mariadb_options(&parsed)?;
    let mut config = match params.get("tls").map(String::as_str) {
        Some("plaintext_loopback" | "plaintext-loopback") => {
            MariaDbConfig::plaintext_loopback(host, parsed.port().unwrap_or(3306), &*user, database)
                .map_err(|_| StartupError::Query)?
        }
        // The MariaDB facade deliberately has no non-loopback plaintext constructor.
        Some("disabled" | "disable" | "plaintext") => {
            return Err(StartupError::Key(
                "mariadb:// plaintext requires tls=plaintext_loopback and a numeric loopback host",
            ));
        }
        Some("insecure") => {
            MariaDbConfig::new(host, parsed.port().unwrap_or(3306), &*user, database)
                .tls(MariaDbTls::Insecure)
        }
        _ => MariaDbConfig::new(host, parsed.port().unwrap_or(3306), &*user, database),
    };
    if let Some(password) = parsed.password() {
        config = config.password(decode(password));
    }
    if let Some(ca) = params.get("ca") {
        config = config.ca_file(ca.as_str());
    }
    if let Some(count) = params.get("max_connections") {
        config = config.max_connections(count.parse().map_err(|_| StartupError::Query)?);
    }
    Ok(DbapiConnectionConfig::mariadb(config))
}

fn mariadb_options(parsed: &url::Url) -> Result<BTreeMap<&'static str, String>, StartupError> {
    let mut options = BTreeMap::new();
    for (name, value) in parsed.query_pairs() {
        let name = match name.to_ascii_lowercase().as_str() {
            "tls" | "ssl-mode" | "sslmode" => "tls",
            "ca" | "sslrootcert" => "ca",
            "max_connections" => "max_connections",
            _ => {
                return Err(StartupError::Key(
                    "unsupported mariadb:// connection option",
                ));
            }
        };
        let value = if name == "tls" {
            value.to_ascii_lowercase()
        } else {
            value.into_owned()
        };
        if options.get(name).is_some_and(|previous| previous != &value) {
            return Err(StartupError::Key(
                "conflicting mariadb:// connection options",
            ));
        }
        options.insert(name, value);
    }
    Ok(options)
}

fn is_d1_url(value: &str) -> bool {
    value
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("d1://"))
}

async fn open_vault_from_url(
    vault_url: &str,
) -> Result<(Arc<dyn VaultStore>, Option<DbapiConnectionConfig>), StartupError> {
    let trimmed = vault_url.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        let store = open_pg_vault_url(trimmed, PgVaultOpenOptions::default()).await?;
        let connection = DbapiConnectionConfig::postgres_pool(store.pool().clone());
        return Ok((Arc::new(store), Some(connection)));
    }
    // Locked Decision 1: validate syntax credential-safely first (malformed -> Query),
    // then fail closed with the runtime provider gate for unsupported providers.
    if trimmed.starts_with("mysql://") {
        DbapiConnectionConfig::mysql_url(trimmed)
            .map_err(|error| startup_db_failure("vault.mysql_url", error))?;
        return Err(StartupError::Key(PROVIDER_GATE_ERROR));
    }
    if trimmed.starts_with("mariadb://") {
        mariadb_url(trimmed)?;
        return Err(StartupError::Key(PROVIDER_GATE_ERROR));
    }
    if trimmed.starts_with("mssql://") || trimmed.starts_with("sqlserver://") {
        DbapiConnectionConfig::mssql_url(trimmed).map_err(|_| StartupError::Query)?;
        return Err(StartupError::Key(PROVIDER_GATE_ERROR));
    }
    if ["libsql://", "https://", "http://"]
        .iter()
        .any(|scheme| trimmed.starts_with(scheme))
    {
        DbapiConnectionConfig::libsql_url(trimmed).map_err(|_| StartupError::Query)?;
        return Err(StartupError::Key(PROVIDER_GATE_ERROR));
    }
    if is_d1_url(trimmed) {
        DbapiConnectionConfig::d1_url(trimmed).map_err(|_| StartupError::Query)?;
        return Err(StartupError::Key(D1_RUNTIME_ERROR));
    }
    Err(StartupError::Key(
        "unsupported VAELGUARD_VAULT_DATABASE_URL scheme (supported at runtime: postgres://, postgresql://, SQLite path; gated: mysql://, mariadb://, mssql://, sqlserver://, libsql://; Workers-only: d1://)",
    ))
}

async fn open_sqlite_stores(settings: &Settings) -> Result<OpenedStores, StartupError> {
    let vault_url = vault_database_url(settings)?;
    let vault_database = if vault_url.is_some() {
        None
    } else {
        match settings.vault_database() {
            Some(path) => Some(path.to_path_buf()),
            None => match std::env::var(VAULT_DB_VARIABLE) {
                Ok(val) if !val.trim().is_empty() => Some(PathBuf::from(val)),
                Ok(_) | Err(std::env::VarError::NotPresent) => None,
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(StartupError::Key("VAELGUARD_VAULT_DB is not valid text"));
                }
            },
        }
    };

    // vaelx-auth-store-sqlite uses deferred read-then-write transactions. Serialize
    // this pool with the background DbapiAuditSink to prevent WAL SQLITE_BUSY_SNAPSHOT
    // upgrades (busy_timeout cannot retry a stale snapshot). Keep the busy timeout
    // for contention with external connections.
    let auth_pool_provider =
        SqlitePoolProvider::connect(SqliteConfig::new(settings.database()).max_connections(1))
            .await
            .map_err(OpenError::Database)?;

    let auth_pool_sqlite: Arc<dyn SqlitePool> = Arc::new(auth_pool_provider.clone());
    let preflight_dbapi_cfg = build_dbapi_config(
        "sqlite",
        DbapiConnectionConfig::custom_sqlite(Arc::clone(&auth_pool_sqlite)),
        None,
        true,
    )?;
    let preflight_manager = DbapiManager::connect(&preflight_dbapi_cfg)
        .await
        .map_err(|_| StartupError::Query)?;
    let preflight_registry = preflight_dbapi_cfg
        .build_migration_registry()
        .map_err(|_| StartupError::Query)?;
    preflight_registry
        .migrate_up(&preflight_manager, None)
        .await
        .map_err(|_| StartupError::Query)?;

    let tenant = bootstrap_sqlite(&auth_pool_provider, settings).await?;

    let (vault_store, db_mode, separate_vault_conn): (
        Arc<dyn VaultStore>,
        DbModeDto,
        Option<DbapiConnectionConfig>,
    ) = if let Some(vault_url) = vault_url {
        let (store, connection) = open_vault_from_url(&vault_url).await?;
        (store, DbModeDto::Separate, connection)
    } else if let Some(vault_path) = vault_database {
        let s = open_vault_with_options(
            vault_path,
            VaultOpenOptions {
                store_format: StoreFormat::RemoteServer,
                litestream_managed: settings.litestream_managed(),
                ..VaultOpenOptions::default()
            },
        )
        .await?;
        let vp: Arc<dyn SqlitePool> = Arc::new(s.provider().clone());
        (
            Arc::new(s),
            DbModeDto::Separate,
            Some(DbapiConnectionConfig::custom_sqlite(vp)),
        )
    } else {
        let is_disk = validate_sqlite_open_path(settings.database())?;
        let s = open_vault_with_pool(
            auth_pool_provider.clone(),
            VaultOpenOptions {
                store_format: StoreFormat::RemoteServer,
                litestream_managed: settings.litestream_managed(),
                ..VaultOpenOptions::default()
            },
            is_disk,
        )
        .await?;
        (Arc::new(s), DbModeDto::Shared, None)
    };

    let auth_store = SharedAuthStore(Arc::new(SqliteStore::new(auth_pool_provider.clone())));
    let auth_pool: Arc<dyn DbPool> = Arc::new(auth_pool_provider);
    let dbapi_cfg = build_dbapi_config(
        "sqlite",
        DbapiConnectionConfig::custom_sqlite(auth_pool_sqlite),
        separate_vault_conn,
        true,
    )?;

    Ok(OpenedStores {
        auth_store,
        auth_pool,
        auth_dialect: SqlDialect::Sqlite,
        vault_store,
        db_mode,
        tenant,
        dbapi_cfg,
    })
}

async fn open_postgres_stores(
    settings: &Settings,
    database_url: &str,
) -> Result<OpenedStores, StartupError> {
    let vault_database_url = vault_database_url(settings)?;

    let pg_opts = PgVaultOpenOptions::default();
    let auth_pg_pool = connect_postgres_url(database_url, &pg_opts)?;

    // Run native PostgreSQL auth migrations first so ledger fingerprints match
    // `vaelx-auth-store-postgres` (`neotales-auth/postgres/*`), then run vaelguard's own
    // DB-agnostic modules (`vg_system_bootstrap`, `vaelx_audit_events`). Passkey persistence is
    // SQLite-only upstream; enabling that module on PostgreSQL is rejected as a configuration
    // error, so keep the module set aligned with the provider's supported capabilities.
    vaelx_auth_store_postgres::migrate_with_modules_and_ledger(
        &auth_pg_pool,
        AuthModules::all().with_passkeys(false),
        AUTH_MIGRATION_LEDGER,
    )
    .await
    .map_err(|_| StartupError::Query)?;

    let preflight_dbapi_cfg = build_dbapi_config(
        "postgres",
        DbapiConnectionConfig::postgres_pool(auth_pg_pool.clone()),
        None,
        false,
    )?;
    let preflight_manager = DbapiManager::connect(&preflight_dbapi_cfg)
        .await
        .map_err(|_| StartupError::Query)?;
    let preflight_registry = preflight_dbapi_cfg
        .build_migration_registry()
        .map_err(|_| StartupError::Query)?;
    preflight_registry
        .migrate_up(&preflight_manager, None)
        .await
        .map_err(|_| StartupError::Query)?;

    let tenant = bootstrap_postgres(&auth_pg_pool, settings).await?;

    let (vault_store, db_mode, separate_vault_conn): (
        Arc<dyn VaultStore>,
        DbModeDto,
        Option<DbapiConnectionConfig>,
    ) = if let Some(vault_url) = vault_database_url {
        let (store, connection) = open_vault_from_url(&vault_url).await?;
        (store, DbModeDto::Separate, connection)
    } else {
        let s = open_pg_vault_with_pool(auth_pg_pool.clone(), pg_opts).await?;
        (Arc::new(s), DbModeDto::Shared, None)
    };

    let auth_store = SharedAuthStore(Arc::new(PgAuthStore::new(auth_pg_pool.clone())));
    let auth_pool: Arc<dyn DbPool> = Arc::new(auth_pg_pool.clone());
    let dbapi_cfg = build_dbapi_config(
        "postgres",
        DbapiConnectionConfig::postgres_pool(auth_pg_pool),
        separate_vault_conn,
        false,
    )?;

    Ok(OpenedStores {
        auth_store,
        auth_pool,
        auth_dialect: SqlDialect::Postgres,
        vault_store,
        db_mode,
        tenant,
        dbapi_cfg,
    })
}

/// Single-instance `vault_scope` bootstrap + member seeding (Locked Decision 4).
///
/// # Errors
/// Returns [`StartupError::Key`] on multiple scopes, inactive scope, or an
/// explicitly configured flavor conflicting with the persisted scope.
async fn bootstrap_vault_scope(
    opened: &OpenedStores,
    settings: &Settings,
) -> Result<(CoreId, InstanceFlavor), StartupError> {
    let scopes = opened
        .vault_store
        .list_scopes()
        .await
        .map_err(|_| StartupError::Query)?;
    let scope = match scopes.len() {
        0 => {
            let now = floor_micros(Timestamp::now_utc()).map_err(|_| StartupError::Query)?;
            let scope = VaultScope {
                id: CoreId::now_v7(),
                flavor: settings.instance_flavor(),
                status: ScopeStatus::Active,
                created_at: now,
                updated_at: now,
                row_version: 0,
            };
            opened
                .vault_store
                .create_scope(&scope, None)
                .await
                .map_err(|_| StartupError::Query)?;
            scope
        }
        1 => {
            let scope = scopes.into_iter().next().expect("len 1");
            if scope.status != ScopeStatus::Active {
                return Err(StartupError::Key("vault_scope is not active"));
            }
            if settings.instance_flavor_explicit() && settings.instance_flavor() != scope.flavor {
                return Err(StartupError::Key(
                    "configured instance_flavor conflicts with persisted vault_scope flavor",
                ));
            }
            scope
        }
        _ => {
            return Err(StartupError::Key(
                "Core deployment refuses multiple vault_scope rows",
            ));
        }
    };
    seed_vault_members(opened, &scope).await?;
    Ok((scope.id, scope.flavor))
}

/// Seed active `vault_member` rows for standalone admin/owner users (zero FKs into `auth_*`).
///
/// # Errors
/// Returns [`StartupError::Query`] on auth/vault store failures.
async fn seed_vault_members(opened: &OpenedStores, scope: &VaultScope) -> Result<(), StartupError> {
    use neotales_dbapi::{DbType, Parameter, QueryOptions, Value};
    let rows = opened
        .auth_pool
        .fetch_all_async(
            "SELECT DISTINCT m.user_id AS user_id, r.name AS role_name FROM auth_membership m \
             JOIN auth_membership_role mr ON mr.membership_id = m.id \
             JOIN auth_role r ON r.id = mr.role_id \
             WHERE m.tenant_id = ?1 AND r.tenant_id = ?2 AND m.status = 'active' \
             AND r.name IN ('owner', 'admin') ORDER BY r.name DESC, m.user_id ASC",
            QueryOptions::new()
                .indexed([])
                .bind(
                    Parameter::new(
                        DbType::Bytes,
                        Value::Bytes(opened.tenant.as_bytes().to_vec()),
                    )
                    .map_err(|_| StartupError::Query)?,
                )
                .bind(
                    Parameter::new(
                        DbType::Bytes,
                        Value::Bytes(opened.tenant.as_bytes().to_vec()),
                    )
                    .map_err(|_| StartupError::Query)?,
                ),
        )
        .await
        .map_err(|_| StartupError::Query)?;
    let mut seeded_user_flavor = false;
    if scope.flavor == InstanceFlavor::User {
        // Include revoked rows so a revoked sole user cannot be replaced by
        // another admin; store errors fail closed instead of being swallowed.
        let members = opened
            .vault_store
            .list_members(scope.id, true)
            .await
            .map_err(|_| StartupError::Query)?;
        seeded_user_flavor = !members.is_empty();
    }
    let now = floor_micros(Timestamp::now_utc()).map_err(|_| StartupError::Query)?;
    for row in rows {
        let raw: Vec<u8> = row.read("user_id").map_err(|_| StartupError::Query)?;
        let principal_id = CoreId::from_slice(&raw).map_err(|_| StartupError::Query)?;
        let role_name: String = row.read("role_name").map_err(|_| StartupError::Query)?;
        let role = if role_name == "owner" {
            MemberRole::Owner
        } else {
            MemberRole::Admin
        };
        match opened.vault_store.get_member(scope.id, principal_id).await {
            Ok(_) => continue,
            Err(StoreError::NotFound) => {}
            Err(_) => return Err(StartupError::Query),
        }
        if scope.flavor == InstanceFlavor::User {
            if seeded_user_flavor {
                continue;
            }
            seeded_user_flavor = true;
        }
        let member = VaultMember {
            scope_id: scope.id,
            principal_id,
            role,
            state: MemberState::Active,
            created_at: now,
            updated_at: now,
            row_version: 0,
        };
        opened
            .vault_store
            .upsert_member(&member, None)
            .await
            .map_err(|_| StartupError::Query)?;
    }
    Ok(())
}

/// Build and boot a native Laravel Rust [`Application`] configured with `vaelx-laravel-config`,
/// `vaelx-laravel-dbapi`, `vaelx-laravel-auth`, `vaelx-laravel-resilience`, and
/// [`VaultServiceProvider`].
///
/// Selects PostgreSQL using [`Settings::with_database_url`] or
/// `VAELGUARD_DATABASE_URL`, otherwise uses SQLite (`settings.database()`).
/// Locked Decision 1: MySQL/MariaDB/MSSQL/libSQL URLs are syntax-validated, then
/// fail closed pending conformance & auth CI clearance; D1 requires a Workers runtime.
///
/// # Errors
/// Returns [`StartupError`] when the digest key, KEK, store, migrations, bootstrap, or Laravel
/// provider boot fails.
#[allow(clippy::too_many_lines)]
pub async fn build_laravel_app(settings: Settings) -> Result<Application, StartupError> {
    if settings.vaelspire_client_secret_invalid() {
        return Err(StartupError::Key(
            "VAELGUARD_VAELSPIRE_CLIENT_SECRET is not valid text",
        ));
    }
    if settings.instance_flavor_env_invalid() {
        return Err(StartupError::Key(
            "VAELGUARD_INSTANCE_FLAVOR must be 'user', 'family', or 'business'",
        ));
    }
    if settings.cert_key_ui_env_invalid() {
        return Err(StartupError::Key(
            "VAELGUARD_CERT_KEY_UI_ENABLED must be 'true' or 'false'",
        ));
    }
    crate::auth::vaelspire::validate_settings(settings.auth()).map_err(StartupError::Key)?;
    let key: DigestKey = match settings.key() {
        Some(key) => key.clone(),
        None => match std::env::var(KEY_VARIABLE) {
            Ok(value) => {
                let value = Zeroizing::new(value);
                decode_hex(&value).ok_or(StartupError::Key(
                    "VAELGUARD_AUTH_KEY must be 64 hexadecimal characters",
                ))?
            }
            Err(std::env::VarError::NotPresent) => load_or_create_key(settings.database())?,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key("VAELGUARD_AUTH_KEY is not valid text"));
            }
        },
    };

    let initial_vault_kek = match settings.initial_vault_kek() {
        Some(kek) => Some(KeyBytes::new(*kek.expose())),
        None => match std::env::var(VAULT_KEK_VARIABLE) {
            Ok(value) => {
                let value = Zeroizing::new(value);
                let decoded = decode_key_hex(&value).ok_or(StartupError::Key(
                    "VAELGUARD_VAULT_KEK must be 64 hexadecimal characters",
                ))?;
                Some(decoded)
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key("VAELGUARD_VAULT_KEK is not valid text"));
            }
        },
    };

    let database_url = match settings.database_url() {
        Some(url) if !url.trim().is_empty() => Some(Zeroizing::new(url.to_owned())),
        Some(_) => None,
        None => match std::env::var(DATABASE_URL_VARIABLE) {
            Ok(val) if !val.trim().is_empty() => Some(Zeroizing::new(val)),
            Ok(_) | Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key(
                    "VAELGUARD_DATABASE_URL is not valid text",
                ));
            }
        },
    };

    // Reject D1 split-vault configuration before auth migrations/bootstrap can commit.
    if let Some(url) = vault_database_url(&settings)?
        && is_d1_url(url.trim())
    {
        DbapiConnectionConfig::d1_url(url.trim()).map_err(|_| StartupError::Query)?;
        return Err(StartupError::Key(D1_RUNTIME_ERROR));
    }

    let opened = if let Some(url) = database_url {
        let trimmed = url.trim();
        if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
            open_postgres_stores(&settings, trimmed).await?
        } else if trimmed.starts_with("mysql://") {
            DbapiConnectionConfig::mysql_url(trimmed)
                .map_err(|error| startup_db_failure("auth.mysql_url", error))?;
            return Err(StartupError::Key(PROVIDER_GATE_ERROR));
        } else if trimmed.starts_with("mssql://") || trimmed.starts_with("sqlserver://") {
            DbapiConnectionConfig::mssql_url(trimmed).map_err(|_| StartupError::Query)?;
            return Err(StartupError::Key(PROVIDER_GATE_ERROR));
        } else if trimmed.starts_with("mariadb://") {
            mariadb_url(trimmed)?;
            return Err(StartupError::Key(PROVIDER_GATE_ERROR));
        } else if trimmed.starts_with("libsql://") {
            DbapiConnectionConfig::libsql_url(trimmed).map_err(|_| StartupError::Query)?;
            return Err(StartupError::Key(PROVIDER_GATE_ERROR));
        } else if is_d1_url(trimmed) {
            DbapiConnectionConfig::d1_url(trimmed).map_err(|_| StartupError::Query)?;
            return Err(StartupError::Key(D1_RUNTIME_ERROR));
        } else {
            return Err(StartupError::Key(
                "unsupported VAELGUARD_DATABASE_URL scheme (supported at runtime: postgres://, postgresql://; omit URL for SQLite; Workers-only: d1://)",
            ));
        }
    } else {
        open_sqlite_stores(&settings).await?
    };

    let (scope_id, instance_flavor) = bootstrap_vault_scope(&opened, &settings).await?;

    let audit_pipeline = build_audit_pipeline(Arc::clone(&opened.auth_pool))
        .await
        .map_err(|_| startup_query_failure("audit.chain_resume", "Query"))?;
    let (alert_handle, alert_dispatcher) = build_alert_handle_from_config(settings.alerts())
        .map_err(|_| StartupError::Key("invalid alert sink configuration"))?;
    let alert_dispatcher = Arc::new(alert_dispatcher);
    let trusted_proxies = Arc::new(
        TrustedProxySet::parse_list(settings.trusted_proxies())
            .map_err(|_| StartupError::Key("invalid trusted_proxies CIDR configuration"))?,
    );
    let mut backend_registry = BackendRegistry::from_settings(settings.backends())
        .map_err(|_| StartupError::Key("invalid external backend configuration"))?;
    for extra in settings.extra_backends() {
        backend_registry.register(Arc::clone(extra));
    }
    let backends = Arc::new(backend_registry);

    let allowed_origins: Arc<[String]> = Arc::from(settings.allowed_origins().to_vec());
    let auth_config = if matches!(opened.auth_dialect, SqlDialect::MySql | SqlDialect::Mssql) {
        VaelAuthConfig::with_store(
            Arc::clone(&opened.auth_store.0),
            opened.tenant,
            *key.as_bytes(),
        )
    } else {
        VaelAuthConfig::from_dbapi("vaelguard", *key.as_bytes())
    };
    let ext_manager = DbapiManager::connect(&opened.dbapi_cfg)
        .await
        .map_err(|_| StartupError::Query)?;
    let vault_connection = (opened.db_mode == DbModeDto::Separate).then_some("vault");
    let ext = Arc::new(crate::ext_state::ServerExt {
        jit: Arc::new(
            crate::jit_service::JitService::new()
                .map_err(|_| StartupError::Key("JIT transport unavailable"))?,
        ),
        ssh_ca: Arc::new(crate::pki_ssh_signer::ServerSshCaService::new(
            ext_manager
                .pool(vault_connection)
                .map_err(|_| StartupError::Query)?,
            ext_manager
                .dialect(vault_connection)
                .ok_or(StartupError::Query)?,
        )),
        remotes: Arc::new(
            crate::remote_registry::RemoteRegistry::from_settings(
                settings.backends(),
                Some(scope_id),
            )
            .map_err(StartupError::Key)?,
        ),
        pool: ext_manager
            .pool(vault_connection)
            .map_err(|_| StartupError::Query)?,
        dialect: ext_manager
            .dialect(vault_connection)
            .ok_or(StartupError::Query)?,
    });
    let mut vault_state = VaultServerState::new(
        ext,
        opened.auth_store,
        Arc::clone(&opened.auth_pool),
        opened.auth_dialect,
        opened.vault_store,
        opened.tenant,
        scope_id,
        instance_flavor,
        settings.cert_key_ui_enabled_for(instance_flavor),
        key.clone(),
        Arc::clone(&allowed_origins),
        settings.cookie_secure(),
        opened.db_mode,
        initial_vault_kek,
        Arc::clone(&audit_pipeline),
        alert_handle.clone(),
        trusted_proxies,
        settings.auto_lock_secs(),
        backends,
        settings.agent_proxy().clone(),
    );
    vault_state.auth_settings = settings.auth().clone();
    if settings.auth().mode.vaelspire_enabled() {
        vault_state.vaelspire = Some(Arc::new(
            crate::auth::vaelspire::VaelspireAuth::new_with_client_secret(
                settings.auth().clone(),
                settings.vaelspire_client_secret().cloned(),
            )
            .map_err(StartupError::Key)?,
        ));
    }
    if let Some(k) = vault_state.lock_key.read().await.as_ref()
        && vault_state
            .verify_kek_against_existing_slots_with_id(Some(&k.kek_id), &k.kek)
            .await
            .is_err()
    {
        return Err(StartupError::Key(
            "VAELGUARD_VAULT_KEK failed verification against existing vault key slots",
        ));
    }
    if vault_state.lock_key.read().await.is_some() {
        let members = vault_state
            .vault_store
            .list_members(scope_id, false)
            .await
            .map_err(|_| StartupError::Query)?;
        for member in members {
            if member.state != MemberState::Active {
                continue;
            }
            crate::vault_api::ensure_default_personal_vault(&vault_state, member.principal_id)
                .await
                .map_err(|_| StartupError::Query)?;
        }
    }

    let config_bridge = build_config_bridge(&settings, opened.db_mode, opened.auth_dialect);

    // Match the migration configuration above: passkey persistence is supported only on
    // SQLite, and the Laravel auth provider must not re-enable it for network databases.
    let auth_modules = if opened.auth_dialect == SqlDialect::Sqlite {
        AuthModules::all()
    } else {
        AuthModules::all().with_passkeys(false)
    };
    let mut vael_auth_cfg = auth_config
        .tenant_id(opened.tenant)
        .migration_ledger(AUTH_MIGRATION_LEDGER)
        .modules(auth_modules)
        .cookie_secure(settings.cookie_secure())
        .allowed_origins(settings.allowed_origins().iter().cloned())
        .api_keys(API_KEY_PREFIX)
        .roles(true)
        .auditing(true)
        .session_cache_ttl(std::time::Duration::ZERO)
        .audit_hook(Arc::new(VaelxAuditHook::new(Arc::clone(&audit_pipeline))))
        .mount_routes(false);

    if settings.cookie_secure() {
        vael_auth_cfg = vael_auth_cfg
            .session_cookie("__Host-neotales.session")
            .csrf_cookie("__Host-neotales.csrf");
    }

    let vault_provider =
        VaultServiceProvider::new(vault_state, audit_pipeline, alert_handle, alert_dispatcher);

    let app = Application::configure()
        .with_neotales_config(config_bridge)
        .map_err(|_| StartupError::Query)?
        .with_dbapi(opened.dbapi_cfg)
        .with_vael_auth(vael_auth_cfg)
        .with_providers(move |providers| {
            providers.add(ResilienceServiceProvider::default());
            providers.add(vault_provider);
        })
        .create();

    app.boot().await.map_err(|_| StartupError::Query)?;
    Ok(app)
}

/// Booted HTTP router together with lifecycle handles registered in Laravel's container.
pub struct BuiltApp {
    /// Complete Axum HTTP router (Laravel auth/health/UI + `/api/v1/**` + security middleware).
    pub router: Router,
    /// Shared vault/auth state (used for KEK lock/zeroization and idle auto-lock).
    pub vault_state: VaultServerState,
    /// Secondary `vaelx-audit` pipeline (flushed with bounded deadline on shutdown).
    pub audit_pipeline: Arc<AuditPipeline>,
    /// Non-blocking alert dispatcher handle (drained with bounded deadline on shutdown).
    pub alert_handle: AlertHandle,
    /// Alert dispatcher lifecycle guard retained until server shutdown.
    pub alert_dispatcher: Arc<AlertDispatcher>,
    /// Parsed trusted-proxy CIDR set shared across rate limiting and request metadata extraction.
    pub trusted_proxies: Arc<TrustedProxySet>,
}

/// Build the booted Laravel Rust application and return both its Axum [`Router`] and
/// lifecycle handles (`VaultServerState`, `AuditPipeline`, `AlertHandle`, `TrustedProxySet`).
///
/// # Errors
/// Returns [`StartupError`] when the store cannot be opened, the key is malformed, or
/// bootstrap/recovery fails closed.
pub async fn app_with_handles(settings: Settings) -> Result<BuiltApp, StartupError> {
    let allowed_hosts: Arc<[String]> = Arc::from(settings.allowed_hosts().to_vec());
    let rate_limit_settings = settings.rate_limits().clone();
    let laravel_app = build_laravel_app(settings).await?;
    let vault_state = (*laravel_app.resolve::<VaultServerState>().await).clone();
    vault_state
        .ext
        .jit
        .reap_once(&vault_state, vaelguard_core::Timestamp::now_utc())
        .await
        .map_err(|_| StartupError::Query)?;
    let audit_pipeline = (*laravel_app.resolve::<Arc<AuditPipeline>>().await).clone();
    let alert_handle = (*laravel_app.resolve::<AlertHandle>().await).clone();
    let alert_dispatcher = (*laravel_app.resolve::<Arc<AlertDispatcher>>().await).clone();
    let trusted_proxies = Arc::clone(&vault_state.trusted_proxies);
    let rate_limit_state = RateLimitState::new(
        &rate_limit_settings,
        Arc::clone(&trusted_proxies),
        alert_handle.clone(),
    );
    let vault_router = vault_api_router(vault_state.clone());
    let agent_proxy_router = Router::new()
        .route(
            "/api/v1/agent/proxy",
            axum::routing::post(post_agent_http_proxy),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_AGENT_PROXY_BODY_BYTES,
        ))
        .with_state(vault_state.clone());

    let router = laravel_app
        .into_router()
        .merge(vault_router)
        .merge(agent_proxy_router)
        .route(
            "/api/v1/auth/mode",
            axum::routing::get({
                let discovery = crate::auth::vaelspire::mode_document(&vault_state.auth_settings);
                move || async move { axum::Json(discovery) }
            }),
        )
        .layer(middleware::from_fn_with_state(
            rate_limit_state,
            gcra_rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            allowed_hosts,
            host_allowlist,
        ))
        .layer(middleware::from_fn(security_headers));

    Ok(BuiltApp {
        router,
        vault_state,
        audit_pipeline,
        alert_handle,
        alert_dispatcher,
        trusted_proxies,
    })
}

/// Build the booted Laravel Rust application and return its Axum [`Router`] merged with
/// `/api/v1/**`, host allowlist, strict security headers, and optional embedded UI fallback.
///
/// # Errors
/// Returns [`StartupError`] when the store cannot be opened, the key is malformed, or
/// bootstrap/recovery fails closed.
pub async fn app_with(settings: Settings) -> Result<Router, StartupError> {
    Ok(app_with_handles(settings).await?.router)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mariadb_tls_and_ca_aliases_are_normalized_consistently() {
        let url = url::Url::parse(
            "mariadb://user@127.0.0.1/db?TLS=VERIFY_IDENTITY&sslmode=verify_identity&SSLROOTCERT=test-ca.pem&MAX_CONNECTIONS=2",
        )
        .expect("URL");
        let options = mariadb_options(&url).expect("normalized options");
        assert_eq!(options["tls"], "verify_identity");
        assert_eq!(options["ca"], "test-ca.pem");
        assert_eq!(options["max_connections"], "2");
        assert!(mariadb_url(url.as_str()).is_ok());
    }

    #[test]
    fn mariadb_rejects_conflicting_tls_and_ca_aliases() {
        for query in [
            "tls=insecure&sslmode=verify_identity",
            "TLS=insecure&tls=verify_identity",
            "ca=first.pem&SSLROOTCERT=second.pem",
        ] {
            let url = format!("mariadb://user@127.0.0.1/db?{query}");
            assert!(matches!(
                mariadb_url(&url),
                Err(StartupError::Key(
                    "conflicting mariadb:// connection options"
                ))
            ));
        }
    }

    #[test]
    fn mariadb_plaintext_remains_numeric_loopback_only() {
        assert!(mariadb_url("mariadb://user@127.0.0.1/db?tls=plaintext_loopback").is_ok());
        assert!(mariadb_url("mariadb://user@example.com/db?tls=plaintext_loopback").is_err());
        assert!(mariadb_url("mariadb://user@example.com/db?tls=plaintext").is_err());
    }
}
