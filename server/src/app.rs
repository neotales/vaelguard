//! Native Laravel Rust (`laravel-rust 0.2.0`) application bootstrap for `vaelguard-server`.
//!
//! Replaces Laravel's default `sqlx`/bcrypt/env stack with our own crates:
//! - [`vaelx_laravel_config`] (`neotales-config`) for non-secret layered configuration
//! - [`vaelx_laravel_dbapi`] (`neotales-dbapi` + `MigrationRegistry`) for zero-`sqlx` DB pools & migrations
//! - [`vaelx_laravel_auth`] (`vaelx-auth` Argon2id / BLAKE3 / RBAC / audit)
//! - [`vaelx_laravel_resilience`] (`neotales-resilience` / `neotales-retry` GCRA + HTTP retries)
//! - [`vaelx_audit`] + [`neotales_notification_sinks`] for secondary audit & security alerts

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::middleware;
use laravel::Application;
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use neotales_config::Value as ConfigValue;
use neotales_dbapi::SqlitePool;
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use neotales_notification_sinks::AlertHandle;
use vaelguard_core::api::DbModeDto;
use vaelguard_core::{KeyBytes, StoreKind};
use vaelguard_store_sqlite::{
    OpenOptions as VaultOpenOptions, SqliteVaultStore,
    open_with_options as open_vault_with_options, open_with_pool as open_vault_with_pool,
    validate_sqlite_open_path,
};
use vaelx_audit::AuditPipeline;
use vaelx_auth_core::AuthModules;
use vaelx_auth_store_sqlite::{OpenError, SqliteStore};
use vaelx_laravel_auth::{VaelAuthConfig, VaelAuthExt, auth_migration_modules};
use vaelx_laravel_config::{LaravelConfigBridge, NeotalesConfigExt};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiConnectionConfig, DbapiExt, DbapiManager};
use vaelx_laravel_resilience::ResilienceServiceProvider;
use zeroize::Zeroizing;

use crate::audit::{VaelxAuditHook, build_alert_handle, build_audit_pipeline};
use crate::auth::{
    DigestKey, KEY_VARIABLE, Settings, StartupError, VAULT_DB_VARIABLE, VAULT_KEK_VARIABLE,
    bootstrap, decode_hex, host_allowlist, load_or_create_key, mount_hardened_auth_routes,
    security_headers,
};
use crate::schema::{vaelguard_audit_sink_module, vaelguard_bootstrap_module};
use crate::vault_api::vault_api_router;
use crate::vault_auth::API_KEY_PREFIX;
use crate::vault_state::{VaultServerState, decode_key_hex};

/// Shared migration ledger table used by `vaelx-auth-store-sqlite` and `MigrationRegistry`.
pub const AUTH_MIGRATION_LEDGER: &str = "auth_schema_history";

/// Optional TOML configuration file path loaded into `neotales-config` (non-secret values only).
const CONFIG_FILE_VARIABLE: &str = "VAELGUARD_CONFIG";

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
/// Secrets (`VAELGUARD_AUTH_KEY`, `VAELGUARD_VAULT_KEK`, `VAELGUARD_ADMIN_PASSWORD`) are NEVER
/// placed into `neotales-config` snapshots.
fn build_config_bridge(settings: &Settings, db_mode: DbModeDto) -> LaravelConfigBridge {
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
    auth_pool: Arc<dyn SqlitePool>,
    vault_pool: Option<Arc<dyn SqlitePool>>,
) -> Result<DbapiConfig, StartupError> {
    let auth_modules =
        auth_migration_modules(AuthModules::all()).map_err(|_| StartupError::Query)?;
    let bootstrap_module = vaelguard_bootstrap_module().map_err(|_| StartupError::Query)?;
    let audit_module = vaelguard_audit_sink_module().map_err(|_| StartupError::Query)?;

    let mut cfg =
        DbapiConfig::with_default("sqlite", DbapiConnectionConfig::custom_sqlite(auth_pool))
            .migration_ledger(AUTH_MIGRATION_LEDGER)
            .replace_session_driver(false)
            .replace_cache_driver(false)
            .replace_queue_driver(false)
            .auto_migrate(true)
            .with_migration_modules(auth_modules)
            .with_migration_module(bootstrap_module)
            .with_migration_module(audit_module);

    if let Some(vp) = vault_pool {
        cfg = cfg.connection("vault", DbapiConnectionConfig::custom_sqlite(vp));
    }

    Ok(cfg)
}

/// Build and boot a native Laravel Rust [`Application`] configured with `vaelx-laravel-config`,
/// `vaelx-laravel-dbapi`, `vaelx-laravel-auth`, `vaelx-laravel-resilience`, and
/// [`VaultServiceProvider`].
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

    // Open the primary SQLite auth pool via `neotales-dbapi-sqlite` (pure rusqlite, zero sqlx).
    let auth_pool_provider = SqlitePoolProvider::connect(SqliteConfig::new(settings.database()))
        .await
        .map_err(OpenError::Database)?;

    // Run all DB-agnostic migration modules (auth_*, vg_system_bootstrap, vaelx_audit_events)
    // through `vaelx-laravel-dbapi::MigrationRegistry` on the shared `auth_schema_history` ledger.
    let auth_pool_arc: Arc<dyn SqlitePool> = Arc::new(auth_pool_provider.clone());
    let preflight_dbapi_cfg = build_dbapi_config(Arc::clone(&auth_pool_arc), None)?;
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

    let store = SqliteStore::new(auth_pool_provider.clone());
    let tenant = bootstrap(&store, &settings).await?;

    let (vault_store, db_mode, separate_vault_pool): (
        SqliteVaultStore,
        DbModeDto,
        Option<Arc<dyn SqlitePool>>,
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
        (s, DbModeDto::Separate, Some(vp))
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
        (s, DbModeDto::Shared, None)
    };

    let store = Arc::new(store);
    let vault_store = Arc::new(vault_store);

    let audit_pool: Arc<dyn neotales_dbapi::Pool> = Arc::new(auth_pool_provider.clone());
    let audit_pipeline = build_audit_pipeline(audit_pool);
    let alert_handle = build_alert_handle();

    let allowed_origins: Arc<[String]> = Arc::from(settings.allowed_origins().to_vec());
    let vault_state = VaultServerState::new(
        Arc::clone(&store),
        vault_store,
        tenant,
        key.clone(),
        Arc::clone(&allowed_origins),
        settings.cookie_secure(),
        db_mode,
        initial_vault_kek,
        Arc::clone(&audit_pipeline),
        alert_handle.clone(),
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

    let config_bridge = build_config_bridge(&settings, db_mode);
    let dbapi_cfg = build_dbapi_config(auth_pool_arc, separate_vault_pool)?;

    let mut vael_auth_cfg = VaelAuthConfig::from_dbapi("vaelguard", *key.as_bytes())
        .tenant_id(tenant)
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
        .with_dbapi(dbapi_cfg)
        .with_vael_auth(vael_auth_cfg)
        .with_providers(move |providers| {
            providers.add(ResilienceServiceProvider::default());
            providers.add(vault_provider);
        })
        .create();

    app.boot().await.map_err(|_| StartupError::Query)?;
    Ok(app)
}

/// Build the booted Laravel Rust application and return its Axum [`Router`] merged with
/// `/api/v1/**`, host allowlist, strict security headers, and optional embedded UI fallback.
///
/// # Errors
/// Returns [`StartupError`] when the store cannot be opened, the key is malformed, or
/// bootstrap/recovery fails closed.
pub async fn app_with(settings: Settings) -> Result<Router, StartupError> {
    let allowed_hosts: Arc<[String]> = Arc::from(settings.allowed_hosts().to_vec());
    let laravel_app = build_laravel_app(settings).await?;
    let vault_state = (*laravel_app.resolve::<VaultServerState>().await).clone();
    let vault_router = vault_api_router(vault_state);

    let router = laravel_app.into_router().merge(vault_router);

    Ok(router
        .layer(middleware::from_fn_with_state(
            allowed_hosts,
            host_allowlist,
        ))
        .layer(middleware::from_fn(security_headers)))
}
