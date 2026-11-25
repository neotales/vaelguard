//! The authenticated application: a SQLite-backed auth store, a bootstrap
//! administrator, and the signed-in admin and list routes.
//!
//! The store is opened through `neotales-x-auth-store-sqlite`, which speaks
//! `neotales-dbapi`; this crate does not open a second `SQLx` pool. By default on
//! loopback HTTP (`cookie_secure = false`), the session cookie, CSRF cookie, and
//! CSRF header keep the x-auth defaults (`neotales.session`, `neotales.csrf`,
//! `x-csrf-token`); when `cookie_secure = true`, cookies use `__Host-` prefixes.
//!
//! The accounts, groups, and permissions the routes create are not secrets. The
//! lists select identifiers and names only: no password hash, session token
//! digest, API-key secret digest, or TOTP column is read, and the digest key is
//! never logged or returned.

// `Response` is axum's standard return type; the fallible helpers below return it
// directly instead of boxing every error.
#![allow(clippy::result_large_err)]

use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use neotales_dbapi::{
    DbError, DbType, ErrorKind, ImmediateTransaction, Parameter, QueryOptions, Row,
    SqlitePool as _, Transaction as DbTransaction, Value,
};
use neotales_x_auth::{hash_password, normalized_email};
use neotales_x_auth_axum::{AuthRouter, AuthState, call_for, guard};
use neotales_x_auth_core::{AuthError, AuthStore, Id, MembershipStatus, SEEDED_ROLES, Timestamp};
use neotales_x_auth_store_sqlite::{OpenError, SqliteStore};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use vaelsguard_core::api::{DbModeDto, VaultHealthDto};
use vaelsguard_core::{KeyBytes, StoreKind};
use vaelsguard_store_sqlite::{
    OpenError as VaultOpenError, OpenOptions as VaultOpenOptions, SqliteVaultStore,
    open_with_options as open_vault_with_options, open_with_pool as open_vault_with_pool,
    validate_sqlite_open_path,
};
use zeroize::Zeroizing;

pub use neotales_x_auth_axum::{cookie, origin_matches};

use crate::vault_api::vault_api_router;
use crate::vault_state::{VaultServerState, decode_key_hex};

/// Database file the process opens when no other path is given.
pub const DEFAULT_DATABASE: &str = "vaelsguard.sqlite";

/// File beside the database that holds the 32-byte digest key when
/// `VAELSGUARD_AUTH_KEY` is not set.
pub const KEY_FILE: &str = "auth.key";

/// Length in bytes of the session and proof digest key.
pub const KEY_LEN: usize = 32;

/// Environment variable holding the digest key as 64 hexadecimal characters.
const KEY_VARIABLE: &str = "VAELSGUARD_AUTH_KEY";
/// Environment variable holding the first administrator's email.
const ADMIN_EMAIL_VARIABLE: &str = "VAELSGUARD_ADMIN_EMAIL";
/// Environment variable holding the first administrator's password.
const ADMIN_PASSWORD_VARIABLE: &str = "VAELSGUARD_ADMIN_PASSWORD";
/// Optional environment toggle (`1`/`true`) to include Vite's loopback dev origins.
const VITE_DEV_ORIGIN_VARIABLE: &str = "VAELSGUARD_VITE_DEV_ORIGIN";
/// Environment variable specifying an optional separate SQLite file for `vault_*` tables.
const VAULT_DB_VARIABLE: &str = "VAELSGUARD_VAULT_DB";
/// Environment variable enabling Litestream WAL management (`1`/`true`).
const LITESTREAM_VARIABLE: &str = "VAELSGUARD_LITESTREAM";
/// Environment variable holding an optional initial 64-hex server KEK (boots sealed if unset).
const VAULT_KEK_VARIABLE: &str = "VAELSGUARD_VAULT_KEK";
/// Default `Host` header values accepted by the loopback listener.
const DEFAULT_ALLOWED_HOSTS: [&str; 3] = ["127.0.0.1:8787", "localhost:8787", "[::1]:8787"];
/// Default exact `Origin` values accepted on state-changing requests.
const DEFAULT_ALLOWED_ORIGINS: [&str; 3] = [
    "http://127.0.0.1:8787",
    "http://localhost:8787",
    "http://[::1]:8787",
];
/// Vite development origins enabled when `with_vite_dev_origin(true)` or `VAELSGUARD_VITE_DEV_ORIGIN` is set.
const VITE_DEV_ORIGINS: [&str; 3] = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://[::1]:5173",
];
/// Tenant name used when the store has no tenant yet. Not a secret.
const TENANT_NAME: &str = "vaelsguard";
const CSP_HEADER_VALUE: &str =
    "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'";

/// A 32-byte digest key held in [`Zeroizing`] with redacted [`Debug`] output.
#[derive(Clone, PartialEq, Eq)]
pub struct DigestKey(Zeroizing<[u8; KEY_LEN]>);

impl DigestKey {
    /// Wrap a 32-byte digest key.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let key = Zeroizing::new(bytes);
        zeroize::Zeroize::zeroize(&mut bytes);
        Self(key)
    }

    /// Borrow the underlying 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for DigestKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DigestKey([redacted])")
    }
}

/// How [`app`] and [`app_with`] find the database, the digest key, the first
/// administrator, and HTTP transport security policies.
///
/// A key or administrator supplied here wins over the environment. The
/// environment is read only for what is missing, and the administrator
/// variables are read only when the store has no user yet (or during single-user
/// recovery verification).
pub struct Settings {
    database: PathBuf,
    vault_database: Option<PathBuf>,
    litestream_managed: bool,
    initial_vault_kek: Option<KeyBytes>,
    key: Option<DigestKey>,
    admin: Option<Admin>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    cookie_secure: bool,
}

impl fmt::Debug for Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Settings")
            .field("database", &self.database)
            .field("vault_database", &self.vault_database)
            .field("litestream_managed", &self.litestream_managed)
            .field(
                "initial_vault_kek",
                &self.initial_vault_kek.as_ref().map(|_| "[redacted]"),
            )
            .field("key", &self.key.as_ref().map(|_| "[redacted]"))
            .field("admin", &self.admin.as_ref().map(|_| "[redacted]"))
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .field("cookie_secure", &self.cookie_secure)
            .finish()
    }
}

/// The first administrator's credentials, held only long enough to hash them.
struct Admin {
    email: String,
    password: Zeroizing<String>,
}

impl Settings {
    /// Settings for the database at `database`, with loopback port `8787` Host/Origin
    /// allowlists and `cookie_secure = false` for local HTTP.
    #[must_use]
    pub fn new(database: impl Into<PathBuf>) -> Self {
        let mut allowed_origins: Vec<String> = DEFAULT_ALLOWED_ORIGINS
            .iter()
            .map(|origin| (*origin).to_owned())
            .collect();
        if std::env::var(VITE_DEV_ORIGIN_VARIABLE)
            .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        {
            for origin in VITE_DEV_ORIGINS {
                allowed_origins.push(origin.to_owned());
            }
        }
        let litestream_managed = std::env::var(LITESTREAM_VARIABLE)
            .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
        Self {
            database: database.into(),
            vault_database: None,
            litestream_managed,
            initial_vault_kek: None,
            key: None,
            admin: None,
            allowed_hosts: DEFAULT_ALLOWED_HOSTS
                .iter()
                .map(|host| (*host).to_owned())
                .collect(),
            allowed_origins,
            cookie_secure: false,
        }
    }

    /// Use a separate SQLite file for `vault_*` tables (`VAELSGUARD_VAULT_DB`).
    #[must_use]
    pub fn with_vault_database(mut self, path: impl Into<PathBuf>) -> Self {
        self.vault_database = Some(path.into());
        self
    }

    /// Enable or disable Litestream-managed WAL checkpoints (`VAELSGUARD_LITESTREAM`).
    #[must_use]
    pub fn with_litestream_managed(mut self, enabled: bool) -> Self {
        self.litestream_managed = enabled;
        self
    }

    /// Provide an initial 32-byte server vault KEK so the server boots unsealed.
    #[must_use]
    pub fn with_initial_vault_kek(mut self, kek: KeyBytes) -> Self {
        self.initial_vault_kek = Some(kek);
        self
    }

    /// Use `key` as the digest key instead of `VAELSGUARD_AUTH_KEY` or `auth.key`.
    #[must_use]
    pub fn with_key(mut self, mut key: [u8; KEY_LEN]) -> Self {
        self.key = Some(DigestKey::from_bytes(key));
        zeroize::Zeroize::zeroize(&mut key);
        self
    }

    /// Bootstrap this administrator when the store has no user yet.
    #[must_use]
    pub fn with_admin(mut self, email: impl Into<String>, password: impl Into<String>) -> Self {
        self.admin = Some(Admin {
            email: email.into(),
            password: Zeroizing::new(password.into()),
        });
        self
    }

    /// Replace the accepted `Host` header values (host and port).
    #[must_use]
    pub fn with_allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Replace the exact `Origin` values accepted on state-changing requests.
    #[must_use]
    pub fn with_allowed_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_origins = origins.into_iter().map(Into::into).collect();
        self
    }

    /// Include or exclude Vite's loopback dev origins (`:5173`) in `allowed_origins`.
    #[must_use]
    pub fn with_vite_dev_origin(mut self, enabled: bool) -> Self {
        if enabled {
            for origin in VITE_DEV_ORIGINS {
                if !self
                    .allowed_origins
                    .iter()
                    .any(|existing| existing == origin)
                {
                    self.allowed_origins.push(origin.to_owned());
                }
            }
        } else {
            self.allowed_origins
                .retain(|existing| !VITE_DEV_ORIGINS.contains(&existing.as_str()));
        }
        self
    }

    /// Configure whether cookies carry `Secure` and `__Host-` prefixes (for TLS).
    #[must_use]
    pub fn with_cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    /// The database file these settings open.
    #[must_use]
    pub fn database(&self) -> &Path {
        &self.database
    }
}

/// Opening the store or preparing the first administrator failed.
///
/// The message names the failing step or variable. It never includes a
/// password, a digest key, or a submitted value.
#[derive(Debug)]
pub enum StartupError {
    /// The auth store could not be opened or migrated.
    Store(OpenError),
    /// The vault store could not be opened or migrated.
    VaultStore(VaultOpenError),
    /// An auth workflow failed while bootstrapping the tenant or administrator.
    Auth(AuthError),
    /// The digest key was missing, malformed, or unreadable.
    Key(&'static str),
    /// The store is empty and neither the settings nor the environment supplied
    /// both administrator variables.
    MissingAdmin,
    /// A bootstrap query failed.
    Query,
    /// The blocking password-hashing task failed.
    Task,
    /// Binding or serving the listener failed.
    Listen(std::io::Error),
    /// A file beside the database could not be read or written.
    Io(std::io::Error),
}

impl fmt::Display for StartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Store(_) => "the auth store could not be opened",
            Self::VaultStore(_) => "the vault store could not be opened",
            Self::Auth(_) => "an auth workflow failed during startup",
            Self::Key(message) => message,
            Self::MissingAdmin => {
                "VAELSGUARD_ADMIN_EMAIL and VAELSGUARD_ADMIN_PASSWORD are required before the first user exists"
            }
            Self::Query => "a startup query failed",
            Self::Task => "the password hasher task failed",
            Self::Listen(_) => "the listener failed",
            Self::Io(_) => "a file beside the database could not be read or written",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for StartupError {}

impl From<OpenError> for StartupError {
    fn from(error: OpenError) -> Self {
        Self::Store(error)
    }
}

impl From<VaultOpenError> for StartupError {
    fn from(error: VaultOpenError) -> Self {
        Self::VaultStore(error)
    }
}

impl From<AuthError> for StartupError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

/// Build the application: open the store at `VAELSGUARD_AUTH_KEY`'s default location,
/// bootstrap the tenant and administrator, and mount the auth and list routes.
///
/// # Errors
/// Returns [`StartupError`] when the store cannot be opened, the key is
/// malformed, or a new store has no administrator variables.
pub async fn app() -> Result<Router, StartupError> {
    app_with(Settings::new(DEFAULT_DATABASE)).await
}

/// Build the application from explicit [`Settings`].
///
/// Every management route (`POST /sign-up`, `POST /roles`, `POST /permissions`,
/// `POST /groups`, `POST /groups/{id}/members`,
/// `DELETE /groups/{id}/members/{membership_id}`, `POST /memberships`) and
/// every list route (`GET /users`, `GET /groups`, `GET /permissions`) requires an
/// active membership and the `admin` or `owner` role before parsing any body.
/// Proof-issuing routes (`POST /invitations`, `POST /email/verify/request`,
/// `POST /password/reset/request`) are not registered until a real delivery sink
/// exists, so they answer `404`.
///
/// # Errors
/// Returns [`StartupError`] when the store cannot be opened, the key is
/// malformed, or bootstrap/recovery fails closed.
#[allow(clippy::too_many_lines)]
pub async fn app_with(settings: Settings) -> Result<Router, StartupError> {
    let key: DigestKey = match &settings.key {
        Some(key) => key.clone(),
        None => match std::env::var(KEY_VARIABLE) {
            Ok(value) => {
                let value = Zeroizing::new(value);
                decode_hex(&value).ok_or(StartupError::Key(
                    "VAELSGUARD_AUTH_KEY must be 64 hexadecimal characters",
                ))?
            }
            Err(std::env::VarError::NotPresent) => load_or_create_key(&settings.database)?,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key("VAELSGUARD_AUTH_KEY is not valid text"));
            }
        },
    };

    let initial_vault_kek = match &settings.initial_vault_kek {
        Some(kek) => Some(KeyBytes::new(*kek.expose())),
        None => match std::env::var(VAULT_KEK_VARIABLE) {
            Ok(value) => {
                let value = Zeroizing::new(value);
                let decoded = decode_key_hex(&value).ok_or(StartupError::Key(
                    "VAELSGUARD_VAULT_KEK must be 64 hexadecimal characters",
                ))?;
                Some(decoded)
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key("VAELSGUARD_VAULT_KEK is not valid text"));
            }
        },
    };

    let vault_database = match &settings.vault_database {
        Some(path) => Some(path.clone()),
        None => match std::env::var(VAULT_DB_VARIABLE) {
            Ok(val) if !val.trim().is_empty() => Some(PathBuf::from(val)),
            Ok(_) | Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(StartupError::Key("VAELSGUARD_VAULT_DB is not valid text"));
            }
        },
    };

    let store = neotales_x_auth_store_sqlite::open(&settings.database).await?;
    let tenant = bootstrap(&store, &settings).await?;

    let (vault_store, db_mode): (SqliteVaultStore, DbModeDto) =
        if let Some(vault_path) = vault_database {
            let s = open_vault_with_options(
                vault_path,
                VaultOpenOptions {
                    store_kind: StoreKind::Server,
                    litestream_managed: settings.litestream_managed,
                    ..VaultOpenOptions::default()
                },
            )
            .await?;
            (s, DbModeDto::Separate)
        } else {
            let is_disk = validate_sqlite_open_path(&settings.database)?;
            let s = open_vault_with_pool(
                store.provider().clone(),
                VaultOpenOptions {
                    store_kind: StoreKind::Server,
                    litestream_managed: settings.litestream_managed,
                    ..VaultOpenOptions::default()
                },
                is_disk,
            )
            .await?;
            (s, DbModeDto::Shared)
        };

    let store = Arc::new(store);
    let vault_store = Arc::new(vault_store);

    let allowed_origins: Arc<[String]> = Arc::from(settings.allowed_origins.clone());
    let vault_state = VaultServerState::new(
        Arc::clone(&store),
        vault_store,
        tenant,
        key.clone(),
        Arc::clone(&allowed_origins),
        settings.cookie_secure,
        db_mode,
        initial_vault_kek,
    );
    if let Some(k) = vault_state.seal_key.read().await.as_ref()
        && vault_state
            .verify_kek_against_existing_slots(&k.kek)
            .await
            .is_err()
    {
        return Err(StartupError::Key(
            "VAELSGUARD_VAULT_KEK failed verification against existing vault key slots",
        ));
    }

    let mut auth_builder = AuthRouter::new(
        Arc::clone(&store),
        tenant,
        *key.as_bytes(),
        settings.cookie_secure,
    )
    .auditing(true)
    .roles(true)
    .allowed_origins(settings.allowed_origins.iter().map(String::as_str))
    .sign_up(create_user::<SqliteStore>)
    .sign_out(sign_out::<SqliteStore>)
    .role(create_role::<SqliteStore>)
    .permission(create_permission::<SqliteStore>)
    .group(create_group::<SqliteStore>)
    .memberships(create_membership::<SqliteStore>)
    .accept_invitation(accept_invitation::<SqliteStore>)
    .email_verify(email_verify::<SqliteStore>)
    .password_reset(password_reset::<SqliteStore>)
    .route("/users", get(list_users))
    .route("/groups", get(list_groups))
    .route("/permissions", get(list_permissions));

    if settings.cookie_secure {
        auth_builder = auth_builder
            .session_cookie("__Host-neotales.session")
            .csrf_cookie("__Host-neotales.csrf");
    }

    let auth = auth_builder.into_router();
    let allowed_hosts: Arc<[String]> = Arc::from(settings.allowed_hosts);
    let vault_router = vault_api_router(vault_state.clone());

    let router = Router::new()
        .route("/health", get(vault_health).with_state(vault_state))
        .merge(auth)
        .merge(vault_router);
    #[cfg(feature = "embed-ui")]
    let router = router.fallback(crate::ui::file);

    Ok(router
        .layer(middleware::from_fn_with_state(
            allowed_hosts,
            host_allowlist,
        ))
        .layer(middleware::from_fn(security_headers)))
}

async fn vault_health(State(state): State<VaultServerState>) -> Json<VaultHealthDto> {
    let sealed = state.is_sealed().await;
    Json(VaultHealthDto {
        status: "ok".to_owned(),
        vault: true,
        sealed: Some(sealed),
    })
}

/// Acquire a SQLite connection and enforce `PRAGMA foreign_keys = ON` and `PRAGMA secure_delete = ON`.
async fn acquire_configured_sqlite(
    store: &SqliteStore,
) -> Result<Box<dyn ImmediateTransaction>, DbError> {
    let mut conn = store.provider().acquire_sqlite_async().await?;
    conn.execute_async("PRAGMA foreign_keys = ON", QueryOptions::new())
        .await?;
    let fk = conn
        .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new())
        .await?;
    if fk != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    let sd = conn
        .fetch_scalar_async("PRAGMA secure_delete = ON", QueryOptions::new())
        .await?;
    if sd != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    Ok(conn)
}

/// Ensure the store has a tenant and, once, a bootstrapped administrator inside a
/// single `BEGIN IMMEDIATE` transaction over `vg_system_bootstrap`.
async fn bootstrap(store: &SqliteStore, settings: &Settings) -> Result<Id, StartupError> {
    let mut conn = acquire_configured_sqlite(store)
        .await
        .map_err(|_| StartupError::Query)?;
    let mut tx = conn
        .begin_immediate_async()
        .await
        .map_err(|_| StartupError::Query)?;

    match bootstrap_tx(&mut *tx, settings).await {
        Ok(tenant) => {
            tx.commit_async().await.map_err(|_| StartupError::Query)?;
            Ok(tenant)
        }
        Err(error) => {
            let _ = tx.rollback_async().await;
            Err(error)
        }
    }
}

async fn bootstrap_tx(
    conn: &mut dyn DbTransaction<'_>,
    settings: &Settings,
) -> Result<Id, StartupError> {
    let tenant = tenant_for_tx(conn).await?;

    if bootstrap_row_tx(conn).await?.is_some() {
        return Ok(tenant);
    }

    if count_users_tx(conn, tenant).await? == 0 {
        create_administrator_tx(conn, settings, tenant).await?;
        return Ok(tenant);
    }

    if adopt_existing_administrator_tx(conn, tenant).await? {
        return Ok(tenant);
    }

    if recover_single_user_tx(conn, settings, tenant).await? {
        return Ok(tenant);
    }

    Err(StartupError::Auth(AuthError::Unauthorized))
}

async fn bootstrap_row_tx(conn: &mut dyn DbTransaction<'_>) -> Result<Option<Id>, StartupError> {
    conn.fetch_first_async(
        "SELECT user_id FROM vg_system_bootstrap WHERE singleton=1",
        QueryOptions::new(),
    )
    .await
    .map_err(|_| StartupError::Query)?
    .map(|row| {
        let raw: Vec<u8> = row.read("user_id").map_err(|_| StartupError::Query)?;
        Id::from_slice(&raw).map_err(|_| StartupError::Query)
    })
    .transpose()
}

async fn write_bootstrap_row_tx(
    conn: &mut dyn DbTransaction<'_>,
    user: Id,
) -> Result<(), StartupError> {
    conn.execute_async(
        "INSERT INTO vg_system_bootstrap(singleton,user_id,completed_at) \
         SELECT 1,?,strftime('%Y-%m-%dT%H:%M:%fZ','now') \
         WHERE NOT EXISTS (SELECT 1 FROM vg_system_bootstrap WHERE singleton=1)",
        QueryOptions::new().bind(id_parameter(user)),
    )
    .await
    .map_err(|_| StartupError::Query)?;
    Ok(())
}

async fn tenant_for_tx(conn: &mut dyn DbTransaction<'_>) -> Result<Id, StartupError> {
    let existing = conn
        .fetch_first_async(
            "SELECT id FROM auth_tenant ORDER BY created_at LIMIT 1",
            QueryOptions::new(),
        )
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| read_id(&row).map_err(|_| StartupError::Query))
        .transpose()?;
    let tenant = if let Some(tenant) = existing {
        tenant
    } else {
        let tenant = Id::now_v7();
        conn.execute_async(
            "INSERT INTO auth_tenant(id,name,status,created_at,updated_at) \
             VALUES(?,?,'active',strftime('%Y-%m-%dT%H:%M:%fZ','now'),strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
            QueryOptions::new()
                .bind(id_parameter(tenant))
                .bind(text_parameter(TENANT_NAME)),
        )
        .await
        .map_err(|_| StartupError::Query)?;
        tenant
    };
    for role in SEEDED_ROLES {
        conn.execute_async(
            "INSERT INTO auth_role(id,tenant_id,name) \
             SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM auth_role WHERE tenant_id=? AND name=?)",
            QueryOptions::new()
                .bind(id_parameter(Id::now_v7()))
                .bind(id_parameter(tenant))
                .bind(text_parameter(role))
                .bind(id_parameter(tenant))
                .bind(text_parameter(role)),
        )
        .await
        .map_err(|_| StartupError::Query)?;
    }
    Ok(tenant)
}

async fn count_users_tx(conn: &mut dyn DbTransaction<'_>, tenant: Id) -> Result<i64, StartupError> {
    conn.fetch_first_async(
        "SELECT COUNT(*) AS n FROM auth_user WHERE tenant_id=?",
        QueryOptions::new().bind(id_parameter(tenant)),
    )
    .await
    .map_err(|_| StartupError::Query)?
    .ok_or(StartupError::Query)?
    .read::<i64>("n")
    .map_err(|_| StartupError::Query)
}

async fn first_live_user_tx(
    conn: &mut dyn DbTransaction<'_>,
    tenant: Id,
) -> Result<Option<(Id, String)>, StartupError> {
    conn.fetch_first_async(
        "SELECT id,email FROM auth_user WHERE tenant_id=? AND deleted_at IS NULL AND status='active' ORDER BY created_at LIMIT 1",
        QueryOptions::new().bind(id_parameter(tenant)),
    )
    .await
    .map_err(|_| StartupError::Query)?
    .map(|row| {
        let id = read_id(&row).map_err(|_| StartupError::Query)?;
        let email: String = row.read("email").map_err(|_| StartupError::Query)?;
        Ok((id, email))
    })
    .transpose()
}

fn password_profile(hash: &str) -> String {
    let phc_parameters = hash.split('$').nth(3).unwrap_or("");
    json!({ "phc_parameters": phc_parameters }).to_string()
}

async fn create_administrator_tx(
    conn: &mut dyn DbTransaction<'_>,
    settings: &Settings,
    tenant: Id,
) -> Result<(), StartupError> {
    let admin = match &settings.admin {
        Some(admin) => Admin {
            email: admin.email.clone(),
            password: admin.password.clone(),
        },
        None => admin_from_env()?,
    };
    let Admin { email, password } = admin;
    let email = normalized_email(&email)?;
    let hash = tokio::task::spawn_blocking(move || hash_password(password.as_bytes()))
        .await
        .map_err(|_| StartupError::Task)?
        .map_err(StartupError::Auth)?;
    let user_id = Id::now_v7();
    conn.execute_async(
        "INSERT INTO auth_user(id,tenant_id,email,status,created_at,updated_at) \
         VALUES(?,?,?,'active',strftime('%Y-%m-%dT%H:%M:%fZ','now'),strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
        QueryOptions::new()
            .bind(id_parameter(user_id))
            .bind(id_parameter(tenant))
            .bind(text_parameter(&email)),
    )
    .await
    .map_err(|_| StartupError::Query)?;
    conn.execute_async(
        "INSERT INTO auth_password(user_id,password_hash,algorithm,parameters,password_changed_at) \
         VALUES(?,?,'argon2id',?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
        QueryOptions::new()
            .bind(id_parameter(user_id))
            .bind(text_parameter(&hash))
            .bind(text_parameter(&password_profile(&hash))),
    )
    .await
    .map_err(|_| StartupError::Query)?;
    complete_administrator_access_tx(conn, tenant, user_id).await?;
    write_bootstrap_row_tx(conn, user_id).await
}

fn configured_admin_email(settings: &Settings) -> Result<Option<String>, StartupError> {
    let raw = settings
        .admin
        .as_ref()
        .map(|admin| admin.email.clone())
        .or_else(|| std::env::var(ADMIN_EMAIL_VARIABLE).ok());
    let Some(raw) = raw else {
        return Ok(None);
    };
    let normalized = normalized_email(&raw).map_err(StartupError::Auth)?;
    Ok(Some(normalized))
}

async fn recover_single_user_tx(
    conn: &mut dyn DbTransaction<'_>,
    settings: &Settings,
    tenant: Id,
) -> Result<bool, StartupError> {
    if count_users_tx(conn, tenant).await? != 1 {
        return Ok(false);
    }
    let Some((user_id, user_email)) = first_live_user_tx(conn, tenant).await? else {
        return Ok(false);
    };
    let Some(expected_email) = configured_admin_email(settings)? else {
        return Err(StartupError::MissingAdmin);
    };
    if user_email != expected_email {
        return Err(StartupError::Auth(AuthError::Unauthorized));
    }
    complete_administrator_access_tx(conn, tenant, user_id).await?;
    write_bootstrap_row_tx(conn, user_id).await?;
    Ok(true)
}

async fn adopt_existing_administrator_tx(
    conn: &mut dyn DbTransaction<'_>,
    tenant: Id,
) -> Result<bool, StartupError> {
    let user = conn
        .fetch_first_async(
            "SELECT u.id FROM auth_user u \
             JOIN auth_membership m ON m.user_id=u.id AND m.tenant_id=u.tenant_id \
             JOIN auth_membership_role mr ON mr.membership_id=m.id AND mr.tenant_id=m.tenant_id \
             JOIN auth_role r ON r.id=mr.role_id AND r.tenant_id=u.tenant_id \
             WHERE u.tenant_id=? AND u.deleted_at IS NULL AND u.status='active' AND m.status='active' AND r.name='admin' \
             ORDER BY u.created_at LIMIT 1",
            QueryOptions::new().bind(id_parameter(tenant)),
        )
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| read_id(&row).map_err(|_| StartupError::Query))
        .transpose()?;
    let Some(user) = user else {
        return Ok(false);
    };
    write_bootstrap_row_tx(conn, user).await?;
    Ok(true)
}

async fn complete_administrator_access_tx(
    conn: &mut dyn DbTransaction<'_>,
    tenant: Id,
    user: Id,
) -> Result<(), StartupError> {
    let user_active = conn
        .fetch_first_async(
            "SELECT 1 FROM auth_user WHERE id=? AND tenant_id=? AND deleted_at IS NULL AND status='active'",
            QueryOptions::new()
                .bind(id_parameter(user))
                .bind(id_parameter(tenant)),
        )
        .await
        .map_err(|_| StartupError::Query)?
        .is_some();
    if !user_active {
        return Err(StartupError::Auth(AuthError::Unauthorized));
    }
    let existing = conn
        .fetch_first_async(
            "SELECT id,status FROM auth_membership WHERE tenant_id=? AND user_id=?",
            QueryOptions::new()
                .bind(id_parameter(tenant))
                .bind(id_parameter(user)),
        )
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| {
            let id = read_id(&row).map_err(|_| StartupError::Query)?;
            let status: String = row.read("status").map_err(|_| StartupError::Query)?;
            let status = MembershipStatus::parse(&status).map_err(|_| StartupError::Query)?;
            Ok::<_, StartupError>((id, status))
        })
        .transpose()?;
    let membership_id = match existing {
        Some((id, MembershipStatus::Active)) => id,
        Some((id, MembershipStatus::Invited)) => {
            conn.execute_async(
                "UPDATE auth_membership SET status=? WHERE id=? AND tenant_id=?",
                QueryOptions::new()
                    .bind(text_parameter(MembershipStatus::Active.as_str()))
                    .bind(id_parameter(id))
                    .bind(id_parameter(tenant)),
            )
            .await
            .map_err(|_| StartupError::Query)?;
            id
        }
        Some((_, MembershipStatus::Suspended)) => {
            return Err(StartupError::Auth(AuthError::Unauthorized));
        }
        None => {
            let id = Id::now_v7();
            conn.execute_async(
                "INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,?)",
                QueryOptions::new()
                    .bind(id_parameter(id))
                    .bind(id_parameter(tenant))
                    .bind(id_parameter(user))
                    .bind(text_parameter(MembershipStatus::Active.as_str())),
            )
            .await
            .map_err(|_| StartupError::Query)?;
            id
        }
    };
    for role_name in ["owner", "admin"] {
        let role_id = conn
            .fetch_first_async(
                "SELECT id FROM auth_role WHERE tenant_id=? AND name=?",
                QueryOptions::new()
                    .bind(id_parameter(tenant))
                    .bind(text_parameter(role_name)),
            )
            .await
            .map_err(|_| StartupError::Query)?
            .ok_or(StartupError::Query)
            .and_then(|row| read_id(&row).map_err(|_| StartupError::Query))?;
        conn.execute_async(
            "INSERT INTO auth_membership_role(tenant_id,membership_id,role_id) \
             VALUES(?,?,?) ON CONFLICT(membership_id,role_id) DO NOTHING",
            QueryOptions::new()
                .bind(id_parameter(tenant))
                .bind(id_parameter(membership_id))
                .bind(id_parameter(role_id)),
        )
        .await
        .map_err(|_| StartupError::Query)?;
    }
    Ok(())
}

/// Read the bootstrap administrator from the environment.
fn admin_from_env() -> Result<Admin, StartupError> {
    let email = std::env::var(ADMIN_EMAIL_VARIABLE).map_err(|_| StartupError::MissingAdmin)?;
    let password =
        std::env::var(ADMIN_PASSWORD_VARIABLE).map_err(|_| StartupError::MissingAdmin)?;
    if email.trim().is_empty() || password.is_empty() {
        return Err(StartupError::MissingAdmin);
    }
    Ok(Admin {
        email,
        password: Zeroizing::new(password),
    })
}

/// Decode 64 hexadecimal characters into a redacted [`DigestKey`].
#[must_use]
pub fn decode_hex(value: &str) -> Option<DigestKey> {
    let bytes = value.as_bytes();
    if bytes.len() != KEY_LEN * 2 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    for (pair, slot) in bytes.as_chunks::<2>().0.iter().zip(key.iter_mut()) {
        let pair = std::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(DigestKey(key))
}

/// A file's path in the database's directory.
fn beside_database(database: &Path, file: &str) -> PathBuf {
    let parent = database
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(file)
}

/// The key file next to the database.
fn key_path(database: &Path) -> PathBuf {
    beside_database(database, KEY_FILE)
}

#[cfg(unix)]
fn verify_key_parent(parent: &Path) -> Result<(), StartupError> {
    use std::os::unix::fs::PermissionsExt as _;

    let meta = std::fs::symlink_metadata(parent).map_err(StartupError::Io)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(StartupError::Key(
            "auth.key parent directory must be a real directory",
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(StartupError::Key(
            "auth.key parent directory permissions must not allow group or world access",
        ));
    }
    Ok(())
}

/// Read the key file, or create it atomically with 32 random bytes.
fn load_or_create_key(database: &Path) -> Result<DigestKey, StartupError> {
    let path = key_path(database);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => read_key(&path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_key(&path),
        Err(error) => Err(StartupError::Io(error)),
    }
}

/// Read an existing key file; rejects symlinks, group/world permissions, and wrong lengths.
fn read_key(path: &Path) -> Result<DigestKey, StartupError> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        verify_key_parent(parent)?;
    }

    let meta = std::fs::symlink_metadata(path).map_err(StartupError::Io)?;
    if meta.file_type().is_symlink() {
        return Err(StartupError::Key("auth.key must not be a symlink"));
    }
    if !meta.file_type().is_file() {
        return Err(StartupError::Key("auth.key must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(StartupError::Key(
                "auth.key permissions must not allow group or world access",
            ));
        }
    }

    let mut file = std::fs::File::open(path).map_err(StartupError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let fd_meta = file.metadata().map_err(StartupError::Io)?;
        if !fd_meta.file_type().is_file()
            || fd_meta.dev() != meta.dev()
            || fd_meta.ino() != meta.ino()
            || fd_meta.permissions().mode() & 0o077 != 0
        {
            return Err(StartupError::Key(
                "auth.key metadata changed or permissions are too permissive",
            ));
        }
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_LEN + 1));
    file.read_to_end(&mut bytes).map_err(StartupError::Io)?;
    if bytes.len() != KEY_LEN {
        return Err(StartupError::Key("auth.key must contain exactly 32 bytes"));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&bytes);
    Ok(DigestKey(key))
}

#[cfg(unix)]
fn prepare_key_dir(parent: &Path) -> Result<(), StartupError> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let mut missing = Vec::new();
    let mut current = parent;
    loop {
        match std::fs::symlink_metadata(current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(StartupError::Key(
                        "auth.key parent directory must be a real directory",
                    ));
                }
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.to_path_buf());
                let Some(next) = current.parent() else {
                    break;
                };
                if next.as_os_str().is_empty() {
                    break;
                }
                current = next;
            }
            Err(error) => return Err(StartupError::Io(error)),
        }
    }
    for dir in missing.into_iter().rev() {
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(StartupError::Io)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                verify_key_parent(&dir)?;
            }
            Err(error) => return Err(StartupError::Io(error)),
        }
    }
    verify_key_parent(parent)
}

/// Create the key file atomically via temp file (`0o600` in `0o700` dir) + `hard_link`.
fn create_key(path: &Path) -> Result<DigestKey, StartupError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    prepare_key_dir(parent)?;
    #[cfg(not(unix))]
    std::fs::create_dir_all(parent).map_err(StartupError::Io)?;

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut *key).map_err(|_| StartupError::Key("the random source failed"))?;

    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| StartupError::Key("the random source failed"))?;
    let suffix = u64::from_le_bytes(nonce);
    let tmp_path = parent.join(format!(
        ".auth.key.{}.{suffix:016x}.tmp",
        std::process::id()
    ));

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path).map_err(StartupError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(error) =
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
        {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(StartupError::Io(error));
        }
    }
    if let Err(error) = file.write_all(&*key).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StartupError::Io(error));
    }
    drop(file);

    let link_result = std::fs::hard_link(&tmp_path, path);
    let _ = std::fs::remove_file(&tmp_path);
    match link_result {
        Ok(()) => Ok(DigestKey(key)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => read_key(path),
        Err(error) => Err(StartupError::Io(error)),
    }
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn split_host_authority(value: &str) -> Option<(&str, Option<&str>)> {
    if value.is_empty()
        || value.bytes().any(|byte| {
            matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\')
                || byte.is_ascii_whitespace()
                || byte.is_ascii_control()
        })
    {
        return None;
    }
    if let Some(after_bracket) = value.strip_prefix('[') {
        let (host, rest) = after_bracket.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if rest.is_empty() {
            return Some((&value[..host.len() + 2], None));
        }
        let port = rest.strip_prefix(':')?;
        if !is_valid_port(port) {
            return None;
        }
        return Some((&value[..host.len() + 2], Some(port)));
    }
    match value.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() || host.contains(':') || !is_valid_port(port) {
                None
            } else {
                Some((host, Some(port)))
            }
        }
        None => Some((value, None)),
    }
}

/// Whether an untrusted HTTP `Host` header value matches `allowed` (host case-insensitive, exact port).
#[must_use]
pub fn host_matches(allowed: &str, host: &str) -> bool {
    let Some((allowed_name, allowed_port)) = split_host_authority(allowed) else {
        return false;
    };
    let Some((host_name, host_port)) = split_host_authority(host) else {
        return false;
    };
    allowed_name.eq_ignore_ascii_case(host_name) && allowed_port == host_port
}

async fn host_allowlist(
    State(allowed_hosts): State<Arc<[String]>>,
    request: Request,
    next: Next,
) -> Response {
    let mut host_headers = request.headers().get_all(header::HOST).iter();
    let header_host = match (host_headers.next(), host_headers.next()) {
        (Some(value), None) => match value.to_str() {
            Ok(host) => Some(host),
            Err(_) => return fail(StatusCode::BAD_REQUEST, "host"),
        },
        (Some(_), Some(_)) => return fail(StatusCode::BAD_REQUEST, "host"),
        (None, _) => None,
    };
    let uri_authority = request
        .uri()
        .authority()
        .map(axum::http::uri::Authority::as_str);

    let presented = match (header_host, uri_authority) {
        (Some(host), Some(authority)) if !host.eq_ignore_ascii_case(authority) => {
            return fail(StatusCode::BAD_REQUEST, "host");
        }
        (Some(host), _) | (None, Some(host)) => host,
        (None, None) => return fail(StatusCode::BAD_REQUEST, "host"),
    };

    if allowed_hosts
        .iter()
        .any(|allowed| host_matches(allowed, presented))
    {
        next.run(request).await
    } else {
        fail(StatusCode::MISDIRECTED_REQUEST, "host")
    }
}

/// Apply strict HTTP security headers to every response and `Cache-Control: no-store` on
/// API, auth, and health responses.
pub(crate) async fn security_headers(request: Request, next: Next) -> Response {
    let is_static_asset = request.uri().path().starts_with("/_app/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !is_static_asset {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// A password from a request body, wiped when it drops and never printed.
#[derive(Deserialize)]
#[serde(from = "String")]
struct Password(Zeroizing<String>);

impl From<String> for Password {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Password([redacted])")
    }
}

impl Password {
    /// The bytes to hash, wiped when they drop.
    fn into_bytes(mut self) -> Zeroizing<Vec<u8>> {
        let value = std::mem::take(&mut *self.0);
        Zeroizing::new(value.into_bytes())
    }
}

/// A new account behind `POST /sign-up`.
#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: Password,
}

/// The body the role, permission, and group routes accept.
#[derive(Deserialize)]
struct NameBody {
    name: String,
}

/// The body `POST /memberships` accepts.
#[derive(Deserialize)]
struct MembershipBody {
    user_id: String,
    #[serde(default)]
    status: Option<String>,
}

/// Build a JSON error body without echoing the input.
fn fail(status: StatusCode, message: &'static str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Map an auth error to a status and a fixed message.
fn auth_error(error: AuthError) -> Response {
    let (status, message) = match error {
        AuthError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthError::NotFound => (StatusCode::NOT_FOUND, "not found"),
        AuthError::Invalid => (StatusCode::BAD_REQUEST, "invalid input"),
        AuthError::Conflict => (StatusCode::CONFLICT, "conflict"),
        AuthError::Store => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        AuthError::Unsupported => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
    };
    fail(status, message)
}

/// The presented session bearer, when the request carries one.
fn session_token(request: &Request, name: &str) -> Option<Zeroizing<String>> {
    cookie(request, name).map(|value| Zeroizing::new(value.to_owned()))
}

/// Refuse a request whose session token is absent, invalid, or expired without extending it.
async fn require_session<S: AuthStore + 'static>(
    state: &AuthState<S>,
    token: Option<&str>,
) -> Result<neotales_x_auth_core::Session, Response> {
    let Some(token) = token else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    state
        .auth()
        .resolve_session_readonly(token, Timestamp::now_utc())
        .await
        .map_err(auth_error)
}

/// Refuse a request unless the caller holds a live session, an active membership in the
/// router's tenant, and the `admin` or `owner` role. Session renewal runs only after
/// authorization passes so a `403` denial never extends session lifetime.
async fn require_admin<S: AuthStore + 'static>(
    state: &AuthState<S>,
    call: &neotales_x_auth::Call<'_, S>,
    token: Option<Zeroizing<String>>,
) -> Result<neotales_x_auth_core::Session, Response> {
    let Some(token) = token else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let mut session = require_session(state, Some(&token)).await?;
    if session.tenant_id != state.tenant() {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    match state
        .auth()
        .require_active_membership(state.tenant(), session.user_id)
        .await
    {
        Ok(_) => {}
        Err(AuthError::Unauthorized) => return Err(fail(StatusCode::FORBIDDEN, "forbidden")),
        Err(error) => return Err(auth_error(error)),
    }
    let roles = state
        .auth()
        .user_roles(state.tenant(), session.user_id)
        .await
        .map_err(auth_error)?;
    if !roles.iter().any(|role| role == "admin" || role == "owner") {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    let _ = call
        .extend_session_if_sliding(&token, &mut session, Timestamp::now_utc())
        .await
        .map_err(auth_error)?;
    Ok(session)
}

/// Read a JSON body, answering `400` when it does not parse.
async fn json_body<T, S>(request: Request, state: &AuthState<S>) -> Result<T, Response>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    match Json::<T>::from_request(request, state).await {
        Ok(Json(value)) => Ok(value),
        Err(_) => Err(fail(StatusCode::BAD_REQUEST, "invalid request")),
    }
}

/// Hash a request password away from the async worker.
async fn hash_on_blocking(password: Zeroizing<Vec<u8>>) -> Result<String, Response> {
    match tokio::task::spawn_blocking(move || hash_password(&password)).await {
        Ok(Ok(hash)) => Ok(hash),
        Ok(Err(error)) => Err(auth_error(error)),
        Err(_) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
    }
}

/// `POST /sign-up` behind an admin session.
async fn create_user<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    let session = match require_admin(&state, &call, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let call = call.actor(session.user_id);
    let body: Credentials = match json_body(request, &state).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let hash = match hash_on_blocking(body.password.into_bytes()).await {
        Ok(hash) => hash,
        Err(response) => return response,
    };
    match call
        .sign_up(state.tenant(), &body.email, &hash, Timestamp::now_utc())
        .await
    {
        Ok(user) => (
            StatusCode::CREATED,
            Json(json!({ "user": { "id": user.id.to_string(), "email": user.email } })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /roles` behind an admin session.
async fn create_role<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    let session = match require_admin(&state, &call, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let call = call.actor(session.user_id);
    let body: NameBody = match json_body(request, &state).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match call.create_role(state.tenant(), &body.name).await {
        Ok(id) => (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /permissions` behind an admin session.
async fn create_permission<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    let session = match require_admin(&state, &call, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let call = call.actor(session.user_id);
    let body: NameBody = match json_body(request, &state).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match call.create_permission(state.tenant(), &body.name).await {
        Ok(id) => (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /groups` behind an admin session.
async fn create_group<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    let session = match require_admin(&state, &call, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let call = call.actor(session.user_id);
    let body: NameBody = match json_body(request, &state).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match call
        .create_group(state.tenant(), &body.name, Timestamp::now_utc())
        .await
    {
        Ok(id) => (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /memberships` behind an admin session.
async fn create_membership<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    let session = match require_admin(&state, &call, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let call = call.actor(session.user_id);
    let body: MembershipBody = match json_body(request, &state).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Ok(user) = Id::parse_str(&body.user_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let status = match body.status.as_deref() {
        None => MembershipStatus::Active,
        Some(value) => match MembershipStatus::parse(value) {
            Ok(status) => status,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid status"),
        },
    };
    match call
        .create_membership(state.tenant(), user, status, Timestamp::now_utc())
        .await
    {
        Ok(membership) => (
            StatusCode::CREATED,
            Json(json!({
                "id": membership.id.to_string(),
                "user_id": membership.user_id.to_string(),
                "status": membership.status.as_str(),
            })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /sign-out` behind a live session.
async fn sign_out<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    neotales_x_auth_axum::default::sign_out::<S>(State(state), request).await
}

/// `POST /invitations/accept` behind a live session.
async fn accept_invitation<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    neotales_x_auth_axum::default::accept_invitation::<S>(State(state), request).await
}

/// `POST /email/verify` behind a live session.
async fn email_verify<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    neotales_x_auth_axum::default::email_verify::<S>(State(state), request).await
}

/// `POST /password/reset` behind a live session.
async fn password_reset<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    request: Request,
) -> Response {
    if let Err(response) = guard(&state, &request) {
        return response;
    }
    let token = session_token(&request, state.session_cookie());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    neotales_x_auth_axum::default::password_reset::<S>(State(state), request).await
}

/// A stored identifier as a SQLite parameter.
fn id_parameter(value: Id) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(value.as_bytes().to_vec()))
        .expect("matching bytes parameter")
}

/// A text parameter for SQLite queries.
fn text_parameter(value: &str) -> Parameter {
    Parameter::new(DbType::Text, Value::Text(value.to_owned())).expect("matching text parameter")
}

/// Read a 16-byte identifier column.
fn read_id(row: &Row) -> Result<Id, AuthError> {
    let raw: Vec<u8> = row.read("id").map_err(|_| AuthError::Store)?;
    Id::from_slice(&raw).map_err(|_| AuthError::Store)
}

/// Fetch the rows for one tenant-scoped, identifier-and-name-only query on a
/// PRAGMA-verified SQLite connection.
async fn tenant_rows(state: &AuthState<SqliteStore>, sql: &str) -> Result<Vec<Row>, AuthError> {
    let mut conn = acquire_configured_sqlite(state.store())
        .await
        .map_err(|_| AuthError::Store)?;
    conn.fetch_all_async(sql, QueryOptions::new().bind(id_parameter(state.tenant())))
        .await
        .map_err(|_| AuthError::Store)
}

/// `GET /users`: each account's identifier and email, behind an admin session.
async fn list_users(State(state): State<AuthState<SqliteStore>>, request: Request) -> Response {
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    if let Err(response) = require_admin(&state, &call, token).await {
        return response;
    }
    let rows = match tenant_rows(
        &state,
        "SELECT id,email FROM auth_user WHERE tenant_id=? AND deleted_at IS NULL ORDER BY created_at",
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => return auth_error(error),
    };
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        let id = match read_id(&row) {
            Ok(id) => id,
            Err(error) => return auth_error(error),
        };
        let email: String = match row.read("email") {
            Ok(email) => email,
            Err(_) => return auth_error(AuthError::Store),
        };
        users.push(json!({ "id": id.to_string(), "email": email }));
    }
    (StatusCode::OK, Json(json!({ "users": users }))).into_response()
}

/// `GET /groups`: each group's identifier and name, behind an admin session.
async fn list_groups(State(state): State<AuthState<SqliteStore>>, request: Request) -> Response {
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    if let Err(response) = require_admin(&state, &call, token).await {
        return response;
    }
    let rows = match tenant_rows(
        &state,
        "SELECT id,name FROM auth_group WHERE tenant_id=? ORDER BY name",
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => return auth_error(error),
    };
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        let id = match read_id(&row) {
            Ok(id) => id,
            Err(error) => return auth_error(error),
        };
        let name: String = match row.read("name") {
            Ok(name) => name,
            Err(_) => return auth_error(AuthError::Store),
        };
        groups.push(json!({ "id": id.to_string(), "name": name }));
    }
    (StatusCode::OK, Json(json!({ "groups": groups }))).into_response()
}

/// `GET /permissions`: each permission's identifier and name, behind an admin session.
async fn list_permissions(
    State(state): State<AuthState<SqliteStore>>,
    request: Request,
) -> Response {
    let token = session_token(&request, state.session_cookie());
    let call = call_for(&state, &request);
    if let Err(response) = require_admin(&state, &call, token).await {
        return response;
    }
    let rows = match tenant_rows(
        &state,
        "SELECT id,name FROM auth_permission WHERE tenant_id=? ORDER BY name",
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => return auth_error(error),
    };
    let mut permissions = Vec::with_capacity(rows.len());
    for row in rows {
        let id = match read_id(&row) {
            Ok(id) => id,
            Err(error) => return auth_error(error),
        };
        let name: String = match row.read("name") {
            Ok(name) => name,
            Err(_) => return auth_error(AuthError::Store),
        };
        permissions.push(json!({ "id": id.to_string(), "name": name }));
    }
    (StatusCode::OK, Json(json!({ "permissions": permissions }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::{
        KEY_LEN, Settings, StartupError, app_with, decode_hex, host_matches, load_or_create_key,
    };

    #[test]
    fn a_sixty_four_character_hex_key_decodes() {
        let key = decode_hex(&"ab".repeat(32)).expect("valid hex");
        assert_eq!(*key.as_bytes(), [0xab; KEY_LEN]);
        assert_eq!(format!("{key:?}"), "DigestKey([redacted])");
        assert_eq!(
            *decode_hex(&"AB".repeat(32)).expect("uppercase").as_bytes(),
            [0xab; 32]
        );
    }

    #[test]
    fn a_key_that_is_not_sixty_four_hex_characters_is_refused() {
        assert!(decode_hex(&"ab".repeat(31)).is_none());
        assert!(decode_hex(&"ab".repeat(33)).is_none());
        assert!(decode_hex(&"zz".repeat(32)).is_none());
        assert!(decode_hex(&format!("+a{}", "00".repeat(31))).is_none());
        assert!(decode_hex("").is_none());
    }

    #[test]
    fn settings_debug_redacts_key_and_admin() {
        let settings = Settings::new("vaelsguard.sqlite")
            .with_key([0xab; KEY_LEN])
            .with_admin("secret-admin@example.test", "secret-passphrase");
        let debug = format!("{settings:?}");
        assert!(!debug.contains("secret-admin@example.test"));
        assert!(!debug.contains("secret-passphrase"));
        assert!(!debug.contains("171"));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn the_key_file_is_created_once_and_reused() {
        let directory = tempfile::tempdir().expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .expect("0700 dir");
        }
        let database = directory.path().join("vaelsguard.sqlite");
        let first = load_or_create_key(&database).expect("created key");
        let second = load_or_create_key(&database).expect("reused key");
        assert_eq!(first.as_bytes(), second.as_bytes());
        let stored = std::fs::read(directory.path().join("auth.key")).expect("key file");
        assert_eq!(stored.len(), KEY_LEN);
    }

    #[cfg(unix)]
    #[test]
    fn auth_key_refuses_symlinks_and_group_or_world_permissions() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("0700 dir");
        let db = directory.path().join("vaelsguard.sqlite");
        let key_path = directory.path().join("auth.key");
        let target = directory.path().join("other.key");
        std::fs::write(&target, [0x55u8; KEY_LEN]).expect("target");
        symlink(&target, &key_path).expect("symlink");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));
        std::fs::remove_file(&key_path).expect("remove symlink");

        std::fs::write(&key_path, [0x44u8; KEY_LEN]).expect("write key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("0644");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
        assert_eq!(
            *load_or_create_key(&db).expect("0600 allowed").as_bytes(),
            [0x44u8; KEY_LEN]
        );

        // Permissive parent directory (0755) must be refused on both read and create.
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755))
            .expect("0755 dir");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));
        std::fs::remove_file(&key_path).expect("remove key");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restore 0700");
    }

    #[test]
    fn host_matches_rejects_ports_paths_and_userinfo() {
        assert!(host_matches("127.0.0.1:8787", "127.0.0.1:8787"));
        assert!(host_matches("localhost:8787", "LOCALHOST:8787"));
        assert!(host_matches("[::1]:8787", "[::1]:8787"));
        for bad in [
            "127.0.0.1",
            "127.0.0.1:3000",
            "127.0.0.1:0",
            "127.0.0.1:0008787",
            "127.0.0.1:8787/path",
            "127.0.0.1:8787?q=1",
            "127.0.0.1:8787@evil.test",
            "[not-ipv6]:8787",
            "[::1::2]:8787",
            "evil.test:8787",
            "",
        ] {
            assert!(!host_matches("127.0.0.1:8787", bad), "{bad}");
        }
        assert!(!host_matches("[not-ipv6]:8787", "[not-ipv6]:8787"));
    }

    #[tokio::test]
    async fn security_headers_overwrites_existing_cache_control_on_non_static_routes() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{HeaderValue, Request, StatusCode, header};
        use axum::middleware;
        use axum::response::IntoResponse;
        use axum::routing::get;
        use tower::ServiceExt as _;

        let app = Router::new()
            .route(
                "/health",
                get(|| async {
                    let mut resp = StatusCode::OK.into_response();
                    resp.headers_mut().insert(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=3600"),
                    );
                    resp
                }),
            )
            .route(
                "/_app/chunk.js",
                get(|| async {
                    let mut resp = StatusCode::OK.into_response();
                    resp.headers_mut().insert(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=31536000, immutable"),
                    );
                    resp
                }),
            )
            .layer(middleware::from_fn(super::security_headers));

        let api_resp = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(api_resp.headers()[header::CACHE_CONTROL], "no-store");

        let static_resp = app
            .oneshot(Request::get("/_app/chunk.js").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            static_resp.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
    }

    #[tokio::test]
    async fn anonymous_state_changing_routes_are_unauthorized_and_proof_routes_are_absent() {
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode, header};
        use neotales_x_auth_core::Id;
        use tower::ServiceExt as _;

        let directory = tempfile::tempdir().expect("temp dir");
        let app = app_with(
            Settings::new(directory.path().join("vaelsguard.sqlite"))
                .with_key([0x11; KEY_LEN])
                .with_admin("admin@example.test", "correct horse battery staple"),
        )
        .await
        .expect("app");

        let response = app
            .clone()
            .oneshot(
                Request::get("/session")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let csrf = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|text| text.strip_prefix("neotales.csrf="))
            .and_then(|rest| rest.split(';').next())
            .expect("csrf cookie")
            .to_owned();
        assert_ne!(csrf, "");

        let group = Id::now_v7();
        let membership = Id::now_v7();
        let mounted_routes = [
            (Method::POST, format!("/groups/{group}/members")),
            (
                Method::DELETE,
                format!("/groups/{group}/members/{membership}"),
            ),
            (Method::POST, "/password/reset".to_owned()),
            (Method::POST, "/email/verify".to_owned()),
            (Method::POST, "/invitations/accept".to_owned()),
            (Method::POST, "/sign-out".to_owned()),
        ];
        for (method, path) in mounted_routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(&path)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("neotales.csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from("{}"))
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path} needs a session"
            );
        }

        // Without a real proof-delivery sink, token-issuing routes are unregistered (404).
        for path in [
            "/password/reset/request",
            "/email/verify/request",
            "/invitations",
        ] {
            let request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("neotales.csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from("{}"))
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path} is absent");
        }
    }
}
