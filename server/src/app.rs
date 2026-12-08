//! Native Laravel Rust (`laravel-rust 0.2.0`) application bootstrap for `vaelguard-server`.
//!
//! Replaces Laravel's default `sqlx`/bcrypt/env stack with our own crates:
//! - [`vaelx_laravel_config`] (`neotales-config`) for non-secret layered configuration
//! - [`vaelx_laravel_dbapi`] (`neotales-dbapi` + `MigrationRegistry`) for zero-`sqlx` DB pools & migrations
//! - [`vaelx_laravel_auth`] (`vaelx-auth` Argon2id / BLAKE3 / RBAC / audit)
//! - [`vaelx_laravel_resilience`] (`neotales-resilience` / `neotales-retry` GCRA + HTTP retries)
//! - [`vaelx_audit`] + [`neotales_notification_sinks`] for secondary audit & security alerts
//!
//! Supports both **SQLite** and **PostgreSQL** in single-DB (`shared`) and split-DB (`separate`)
//! topologies with zero cross-schema foreign keys between `vault_*` and `auth_*`.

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
use neotales_notification_sinks::AlertHandle;
use vaelguard_core::api::DbModeDto;
use vaelguard_core::{KeyBytes, StoreKind, VaultStore};
use vaelguard_store_dbapi::SqlDialect;
use vaelguard_store_postgres::{
    OpenOptions as PgVaultOpenOptions, connect_postgres_url, open_url as open_pg_vault_url,
    open_with_pool as open_pg_vault_with_pool,
};
use vaelguard_store_sqlite::{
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
use crate::proxy::TrustedProxySet;
use crate::schema::{vaelguard_audit_sink_module, vaelguard_bootstrap_module};
use crate::throttle::{RateLimitState, gcra_rate_limit_middleware};
use crate::vault_api::vault_api_router;
use crate::vault_auth::API_KEY_PREFIX;
use crate::vault_state::{VaultServerState, decode_key_hex};

/// Shared migration ledger table used by `vaelx-auth-store-*` and `MigrationRegistry`.
pub const AUTH_MIGRATION_LEDGER: &str = "auth_schema_history";

/// Laravel [`ServiceProvider`] registering `vaelguard`'s vault state, audit pipeline, alert
/// handle, health route, and hardened root auth routes into Laravel's container and router.
#[derive(Clone)]
pub struct VaultServiceProvider {
    vault_state: VaultServerState,
    audit_pipeline: Arc<AuditPipeline>,
    alert_handle: AlertHandle,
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
    ) -> Self {
        Self {
            vault_state,
            audit_pipeline,
            alert_handle,
        }
    }
}

impl ServiceProvider for VaultServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(self.vault_state.clone());
        app.instance(Arc::clone(&self.audit_pipeline));
        app.instance(self.alert_handle.clone());

        // `vaelguard`'s own `host_allowlist` layer enforces exact host:port matching
        // (`421 Misdirected Request` / `400 Bad Request`), so disable Laravel's `TrustHosts`
        // `APP_URL`-only filter from rejecting valid loopback hosts like `127.0.0.1:8787`.
        app.middleware()
            .replace(laravel::http::middleware::TrustHosts::only(["*"]));

        app.routing().routes(|route| {
            mount_hardened_auth_routes(route);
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
    let mut app_section = BTreeMap::new();
    app_section.insert(
        "name".to_owned(),
        ConfigValue::String("vaelguard".to_owned()),
    );
    app_section.insert(
        "env".to_owned(),
        ConfigValue::String("production".to_owned()),
    );
    app_section.insert(
        "url".to_owned(),
        ConfigValue::String("http://127.0.0.1:8787".to_owned()),
    );
    app_section.insert("debug".to_owned(), ConfigValue::Bool(false));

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

    let mut bridge = LaravelConfigBridge::new()
        .replace_env(true)
        .memory("vaelguard-defaults", ConfigValue::Map(root));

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

async fn open_sqlite_stores(settings: &Settings) -> Result<OpenedStores, StartupError> {
    let vault_database = match settings.vault_database() {
        Some(path) => Some(path.to_path_buf()),
        None => match std::env::var(VAULT_DB_VARIABLE) {
            Ok(val) if !val.trim().is_empty() => Some(PathBuf::from(val)),
            Ok(_) | Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key("VAELGUARD_VAULT_DB is not valid text"));
            }
        },
    };

    let auth_pool_provider = SqlitePoolProvider::connect(SqliteConfig::new(settings.database()))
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
    ) = if let Some(vault_path) = vault_database {
        let s = open_vault_with_options(
            vault_path,
            VaultOpenOptions {
                store_kind: StoreKind::Server,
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
                store_kind: StoreKind::Server,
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
    let vault_database_url = match settings.vault_database_url() {
        Some(url) if !url.trim().is_empty() => Some(Zeroizing::new(url.to_owned())),
        Some(_) => None,
        None => match std::env::var(VAULT_DATABASE_URL_VARIABLE) {
            Ok(val) if !val.trim().is_empty() => Some(Zeroizing::new(val)),
            Ok(_) | Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key(
                    "VAELGUARD_VAULT_DATABASE_URL is not valid text",
                ));
            }
        },
    };

    let pg_opts = PgVaultOpenOptions::default();
    let auth_pg_pool = connect_postgres_url(database_url, &pg_opts)?;

    // Run native PostgreSQL auth migrations first so ledger fingerprints match
    // `vaelx-auth-store-postgres` (`neotales-auth/postgres/*`), then run vaelguard's own
    // DB-agnostic modules (`vg_system_bootstrap`, `vaelx_audit_events`).
    vaelx_auth_store_postgres::migrate_with_modules_and_ledger(
        &auth_pg_pool,
        AuthModules::all(),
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
        let s = open_pg_vault_url(&vault_url, pg_opts).await?;
        let vp = s.pool().clone();
        (
            Arc::new(s),
            DbModeDto::Separate,
            Some(DbapiConnectionConfig::postgres_pool(vp)),
        )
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

/// Build and boot a native Laravel Rust [`Application`] configured with `vaelx-laravel-config`,
/// `vaelx-laravel-dbapi`, `vaelx-laravel-auth`, `vaelx-laravel-resilience`, and
/// [`VaultServiceProvider`].
///
/// Selects PostgreSQL when [`Settings::with_database_url`] or `VAELGUARD_DATABASE_URL` supplies a
/// `postgres://` / `postgresql://` URL, otherwise uses SQLite (`settings.database()`).
///
/// # Errors
/// Returns [`StartupError`] when the digest key, KEK, store, migrations, bootstrap, or Laravel
/// provider boot fails.
#[allow(clippy::too_many_lines)]
pub async fn build_laravel_app(settings: Settings) -> Result<Application, StartupError> {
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

    let opened = if let Some(url) = database_url {
        let trimmed = url.trim();
        if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
            open_postgres_stores(&settings, trimmed).await?
        } else {
            return Err(StartupError::Key(
                "VAELGUARD_DATABASE_URL must start with postgres:// or postgresql://",
            ));
        }
    } else {
        open_sqlite_stores(&settings).await?
    };

    let audit_pipeline = build_audit_pipeline(Arc::clone(&opened.auth_pool));
    let alert_handle = build_alert_handle_from_config(settings.alerts())
        .map_err(|_| StartupError::Key("invalid alert sink configuration"))?;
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
    let vault_state = VaultServerState::new(
        opened.auth_store,
        Arc::clone(&opened.auth_pool),
        opened.auth_dialect,
        opened.vault_store,
        opened.tenant,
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
    if let Some(k) = vault_state.lock_key.read().await.as_ref()
        && vault_state
            .verify_kek_against_existing_slots(&k.kek)
            .await
            .is_err()
    {
        return Err(StartupError::Key(
            "VAELGUARD_VAULT_KEK failed verification against existing vault key slots",
        ));
    }

    let config_bridge = build_config_bridge(&settings, opened.db_mode, opened.auth_dialect);

    let mut vael_auth_cfg = VaelAuthConfig::from_dbapi("vaelguard", *key.as_bytes())
        .tenant_id(opened.tenant)
        .migration_ledger(AUTH_MIGRATION_LEDGER)
        .modules(AuthModules::all())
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

    let vault_provider = VaultServiceProvider::new(vault_state, audit_pipeline, alert_handle);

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
    let audit_pipeline = (*laravel_app.resolve::<Arc<AuditPipeline>>().await).clone();
    let alert_handle = (*laravel_app.resolve::<AlertHandle>().await).clone();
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
