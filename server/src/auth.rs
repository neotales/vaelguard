//! The authenticated application: SQLite-backed identity via `vaelx-auth` and
//! `vaelx-laravel-auth`, bootstrap administrator, hardened root auth routes on Laravel's
//! router, and Laravel [`DbModel`] list routes.
//!
//! By default on loopback HTTP (`cookie_secure = false`), the session cookie, CSRF cookie,
//! and CSRF header keep the Vael Auth defaults (`neotales.session`, `neotales.csrf`,
//! `x-csrf-token`); when `cookie_secure = true`, cookies use `__Host-` prefixes.
//!
//! The accounts, groups, and permissions the routes create are not secrets. The lists project
//! identifiers and names only: no password hash, session token digest, API-key secret digest,
//! or TOTP column is ever read, and the digest key is never logged or returned.

#![allow(clippy::result_large_err)]

use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use laravel::container::Inject;
use laravel::routing::Router as LaravelRouter;
use neotales_dbapi::{
    DbError, DbType, ErrorKind, ImmediateTransaction, Parameter, Pool as DbPool, QueryOptions, Row,
    SqlitePool, Transaction as DbTransaction, TxOptions, Value,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use vaelguard_core::api::VaultHealthDto;
use vaelguard_core::{KeyBytes, format_rfc3339_micros};
use vaelguard_store_dbapi::{SqlDialect, rewrite_sql};
use vaelguard_store_postgres::OpenError as PostgresVaultOpenError;
use vaelguard_store_sqlite::OpenError as VaultOpenError;
use vaelx_auth::{
    FinishedSignIn, IntoFinishedSignIn, Policy, SignInOutcome, hash_password, token_digest,
    verify_password,
};
use vaelx_auth_core::{
    AuditEvent, AuthError, AuthStore, Id, MembershipStatus, SEEDED_ROLES, Timestamp,
};
use vaelx_auth_store_sqlite::OpenError;
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_auth::models::{VaelGroupModel, VaelUserModel, id_query_value};
use vaelx_laravel_dbapi::{DbModel as _, DbapiManager};
use zeroize::Zeroizing;

use crate::config::{AlertsSettings, RateLimitSettings, ServerConfig};
use crate::models::VaelPermissionModel;
use crate::vault_state::VaultServerState;

pub use crate::app::app_with;

/// Database file the process opens when no other path is given.
pub const DEFAULT_DATABASE: &str = "vaelguard.sqlite";

/// File beside the database that holds the 32-byte digest key when
/// `VAELGUARD_AUTH_KEY` is not set.
pub const KEY_FILE: &str = "auth.key";

/// Length in bytes of the session and proof digest key.
pub const KEY_LEN: usize = 32;

/// Maximum JSON request body accepted by root auth endpoints (`256 KiB`).
const MAX_AUTH_BODY_BYTES: usize = 256 * 1024;

/// Environment variable holding the digest key as 64 hexadecimal characters.
pub(crate) const KEY_VARIABLE: &str = "VAELGUARD_AUTH_KEY";
/// Environment variable holding the first administrator's email.
const ADMIN_EMAIL_VARIABLE: &str = "VAELGUARD_ADMIN_EMAIL";
/// Environment variable holding the first administrator's password.
const ADMIN_PASSWORD_VARIABLE: &str = "VAELGUARD_ADMIN_PASSWORD";
/// Optional environment toggle (`1`/`true`) to include Vite's loopback dev origins.
const VITE_DEV_ORIGIN_VARIABLE: &str = "VAELGUARD_VITE_DEV_ORIGIN";
/// Environment variable specifying an optional PostgreSQL (or SQL) connection URL for `auth_*` (and default `vault_*`).
pub(crate) const DATABASE_URL_VARIABLE: &str = "VAELGUARD_DATABASE_URL";
/// Environment variable specifying an optional separate PostgreSQL connection URL for `vault_*` tables.
pub(crate) const VAULT_DATABASE_URL_VARIABLE: &str = "VAELGUARD_VAULT_DATABASE_URL";
/// Environment variable specifying an optional separate SQLite file for `vault_*` tables.
pub(crate) const VAULT_DB_VARIABLE: &str = "VAELGUARD_VAULT_DB";
/// Environment variable enabling Litestream WAL management (`1`/`true`).
const LITESTREAM_VARIABLE: &str = "VAELGUARD_LITESTREAM";
/// Environment variable holding an optional initial 64-hex server KEK (boots locked if unset).
pub(crate) const VAULT_KEK_VARIABLE: &str = "VAELGUARD_VAULT_KEK";
/// Default `Host` header values accepted by the loopback listener.
const DEFAULT_ALLOWED_HOSTS: [&str; 3] = ["127.0.0.1:8787", "localhost:8787", "[::1]:8787"];
/// Default exact `Origin` values accepted on state-changing requests.
const DEFAULT_ALLOWED_ORIGINS: [&str; 3] = [
    "http://127.0.0.1:8787",
    "http://localhost:8787",
    "http://[::1]:8787",
];
/// Vite development origins enabled when `with_vite_dev_origin(true)` or `VAELGUARD_VITE_DEV_ORIGIN` is set.
const VITE_DEV_ORIGINS: [&str; 3] = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://[::1]:5173",
];
/// Tenant name used when the store has no tenant yet. Not a secret.
const TENANT_NAME: &str = "vaelguard";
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

/// How [`app`], [`app_with`], and [`crate::build_laravel_app`] find the database, the digest key,
/// the first administrator, and HTTP transport security policies.
///
/// A key or administrator supplied here wins over the environment. The
/// environment is read only for what is missing, and the administrator
/// variables are read only when the store has no user yet (or during single-user
/// recovery verification).
pub struct Settings {
    database: PathBuf,
    database_url: Option<Zeroizing<String>>,
    vault_database: Option<PathBuf>,
    vault_database_url: Option<Zeroizing<String>>,
    litestream_managed: bool,
    initial_vault_kek: Option<KeyBytes>,
    key: Option<DigestKey>,
    admin: Option<Admin>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    cookie_secure: bool,
    trusted_proxies: Vec<String>,
    rate_limits: RateLimitSettings,
    alerts: AlertsSettings,
    auto_lock_secs: u64,
}

impl fmt::Debug for Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Settings")
            .field("database", &self.database)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[redacted]"),
            )
            .field("vault_database", &self.vault_database)
            .field(
                "vault_database_url",
                &self.vault_database_url.as_ref().map(|_| "[redacted]"),
            )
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
            .field("trusted_proxies", &self.trusted_proxies)
            .field("rate_limits", &self.rate_limits)
            .field("alerts", &self.alerts)
            .field("auto_lock_secs", &self.auto_lock_secs)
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
            database_url: None,
            vault_database: None,
            vault_database_url: None,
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
            trusted_proxies: Vec::new(),
            rate_limits: RateLimitSettings {
                enabled: true,
                auth_per_minute: 60,
                api_per_minute: 600,
            },
            alerts: AlertsSettings::default(),
            auto_lock_secs: 0,
        }
    }

    /// Apply non-secret configuration loaded via `neotales-config` ([`ServerConfig`]).
    #[must_use]
    pub fn with_server_config(mut self, cfg: ServerConfig) -> Self {
        self.allowed_hosts = cfg.allowed_hosts;
        self.allowed_origins = cfg.allowed_origins;
        self.cookie_secure = cfg.cookie_secure || cfg.tls.enabled;
        self.litestream_managed = cfg.litestream_managed;
        self.trusted_proxies = cfg.trusted_proxies;
        self.rate_limits = cfg.rate_limits;
        self.alerts = cfg.alerts;
        self.auto_lock_secs = cfg.auto_lock_secs;
        self
    }

    /// Override GCRA HTTP rate-limit settings.
    #[must_use]
    pub const fn with_rate_limits(mut self, rate_limits: RateLimitSettings) -> Self {
        self.rate_limits = rate_limits;
        self
    }

    /// Configure trusted reverse-proxy CIDRs for `Forwarded` / `X-Forwarded-For` resolution.
    #[must_use]
    pub fn with_trusted_proxies<I, S>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.trusted_proxies = proxies.into_iter().map(Into::into).collect();
        self
    }

    /// Configure multi-sink alert routing (`LogSink` + optional `WebhookSink`s).
    #[must_use]
    pub fn with_alerts(mut self, alerts: AlertsSettings) -> Self {
        self.alerts = alerts;
        self
    }

    /// Configure idle auto-lock timeout in seconds (`0` = disabled).
    #[must_use]
    pub const fn with_auto_lock_secs(mut self, secs: u64) -> Self {
        self.auto_lock_secs = secs;
        self
    }

    /// Connect to a PostgreSQL (or URL-addressed) database for `auth_*` (and default `vault_*`).
    #[must_use]
    pub fn with_database_url(mut self, url: impl Into<String>) -> Self {
        self.database_url = Some(Zeroizing::new(url.into()));
        self
    }

    /// Use a separate SQLite file for `vault_*` tables (`VAELGUARD_VAULT_DB`).
    #[must_use]
    pub fn with_vault_database(mut self, path: impl Into<PathBuf>) -> Self {
        self.vault_database = Some(path.into());
        self
    }

    /// Use a separate PostgreSQL URL for `vault_*` tables (`VAELGUARD_VAULT_DATABASE_URL`).
    #[must_use]
    pub fn with_vault_database_url(mut self, url: impl Into<String>) -> Self {
        self.vault_database_url = Some(Zeroizing::new(url.into()));
        self
    }

    /// Enable or disable Litestream-managed WAL checkpoints (`VAELGUARD_LITESTREAM`).
    #[must_use]
    pub fn with_litestream_managed(mut self, enabled: bool) -> Self {
        self.litestream_managed = enabled;
        self
    }

    /// Provide an initial 32-byte server vault KEK so the server boots unlocked.
    #[must_use]
    pub fn with_initial_vault_kek(mut self, kek: KeyBytes) -> Self {
        self.initial_vault_kek = Some(kek);
        self
    }

    /// Use `key` as the digest key instead of `VAELGUARD_AUTH_KEY` or `auth.key`.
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

    pub(crate) fn database_url(&self) -> Option<&str> {
        self.database_url.as_deref().map(String::as_str)
    }

    pub(crate) fn vault_database(&self) -> Option<&Path> {
        self.vault_database.as_deref()
    }

    pub(crate) fn vault_database_url(&self) -> Option<&str> {
        self.vault_database_url.as_deref().map(String::as_str)
    }

    pub(crate) const fn litestream_managed(&self) -> bool {
        self.litestream_managed
    }

    pub(crate) const fn initial_vault_kek(&self) -> Option<&KeyBytes> {
        self.initial_vault_kek.as_ref()
    }

    pub(crate) const fn key(&self) -> Option<&DigestKey> {
        self.key.as_ref()
    }

    pub(crate) fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    pub(crate) fn allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    pub(crate) const fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }

    pub(crate) fn trusted_proxies(&self) -> &[String] {
        &self.trusted_proxies
    }

    pub(crate) const fn rate_limits(&self) -> &RateLimitSettings {
        &self.rate_limits
    }

    pub(crate) const fn alerts(&self) -> &AlertsSettings {
        &self.alerts
    }

    /// Configured idle auto-lock timeout in seconds (`0` disables auto-lock).
    #[must_use]
    pub const fn auto_lock_secs(&self) -> u64 {
        self.auto_lock_secs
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
    /// The PostgreSQL vault store could not be opened or migrated.
    PostgresVaultStore(PostgresVaultOpenError),
    /// An auth workflow failed while bootstrapping the tenant or administrator.
    Auth(AuthError),
    /// The digest key was missing, malformed, or unreadable.
    Key(&'static str),
    /// The store is empty and neither the settings nor the environment supplied
    /// both administrator variables.
    MissingAdmin,
    /// A bootstrap or startup query failed.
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
            Self::VaultStore(_) | Self::PostgresVaultStore(_) => {
                "the vault store could not be opened"
            }
            Self::Auth(_) => "an auth workflow failed during startup",
            Self::Key(message) => message,
            Self::MissingAdmin => {
                "VAELGUARD_ADMIN_EMAIL and VAELGUARD_ADMIN_PASSWORD are required before the first user exists"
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

impl From<PostgresVaultOpenError> for StartupError {
    fn from(error: PostgresVaultOpenError) -> Self {
        Self::PostgresVaultStore(error)
    }
}

impl From<AuthError> for StartupError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

/// Build the application: open the store at `DEFAULT_DATABASE`, bootstrap the tenant and
/// administrator, and mount the health, auth, list, and `/api/v1/**` routes via Laravel Rust.
///
/// # Errors
/// Returns [`StartupError`] when the store cannot be opened, the key is
/// malformed, or a new store has no administrator variables.
pub async fn app() -> Result<Router, StartupError> {
    app_with(Settings::new(DEFAULT_DATABASE)).await
}

/// Mount `/health` and `vaelguard`'s hardened root auth and list routes onto Laravel's router.
///
/// Proof-issuing routes (`POST /invitations`, `POST /email/verify/request`,
/// `POST /password/reset/request`) are intentionally not registered until a real delivery sink
/// exists, so they answer `404`.
pub(crate) fn mount_hardened_auth_routes(route: &mut LaravelRouter) {
    route.get("/health", vault_health);
    route.get("/session", get_session);
    route.post("/sign-in", sign_in);
    route.post("/sign-out", sign_out);
    route.post("/sign-up", create_user);
    route.post("/roles", create_role);
    route.post("/permissions", create_permission);
    route.post("/groups", create_group);
    route.post("/groups/{id}/members", add_group_member);
    route.delete("/groups/{id}/members/{membership_id}", remove_group_member);
    route.post("/memberships", create_membership);
    route.post("/invitations/accept", accept_invitation);
    route.post("/email/verify", email_verify);
    route.post("/password/reset", password_reset);
    route.get("/users", list_users);
    route.get("/groups", list_groups);
    route.get("/permissions", list_permissions);
}

async fn vault_health(state: Inject<VaultServerState>) -> Json<VaultHealthDto> {
    let locked = state.is_locked().await;
    Json(VaultHealthDto {
        status: "ok".to_owned(),
        vault: true,
        locked: Some(locked),
    })
}

/// Constant-time byte slice equality check.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Normalize and validate an email address (trimmed, lowercased, single `@`, max 254 bytes).
///
/// # Errors
/// Returns [`AuthError::Invalid`] if the email is empty, over-long, contains whitespace or
/// control characters, or lacks a valid `local@domain` structure.
pub fn normalized_email(raw: &str) -> Result<String, AuthError> {
    let normalized = raw.trim().to_lowercase();
    if normalized.is_empty()
        || normalized.len() > 254
        || normalized
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AuthError::Invalid);
    }
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(AuthError::Invalid);
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(AuthError::Invalid);
    }
    Ok(normalized)
}

const fn is_cookie_octet(byte: u8) -> bool {
    byte.is_ascii_graphic() && !matches!(byte, b'"' | b',' | b';' | b'\\')
}

/// Extract a named cookie value from a request across one or more `Cookie` headers.
///
/// Rejects malformed pairs, non-UTF-8 headers, duplicate cookie names, and invalid cookie octets.
#[must_use]
pub fn cookie<'a, B>(request: &'a axum::http::Request<B>, name: &str) -> Option<&'a str> {
    let mut found = None;
    for header_value in request.headers().get_all(header::COOKIE) {
        let text = header_value.to_str().ok()?;
        for pair in text.split(';') {
            if pair.trim().is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            if key == name {
                if value.is_empty() || !value.bytes().all(is_cookie_octet) || found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

/// Extract a presented API key from `Authorization: Bearer <token>` or `x-api-key: <token>`.
///
/// Returns `None` if neither is present, both headers are present simultaneously, duplicates
/// exist, or the token contains whitespace or control characters.
#[must_use]
pub fn presented_key<B>(request: &axum::http::Request<B>) -> Option<Zeroizing<String>> {
    let mut x_api_keys = request.headers().get_all("x-api-key").iter();
    let x_api_key = match (x_api_keys.next(), x_api_keys.next()) {
        (Some(v), None) => {
            let text = v.to_str().ok()?;
            if text.is_empty()
                || text
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return None;
            }
            Some(text)
        }
        (Some(_), Some(_)) => return None,
        (None, _) => None,
    };

    let mut auth_headers = request.headers().get_all(header::AUTHORIZATION).iter();
    let bearer = match (auth_headers.next(), auth_headers.next()) {
        (Some(v), None) => {
            let text = v.to_str().ok()?;
            let token = text
                .strip_prefix("Bearer ")
                .or_else(|| text.strip_prefix("bearer "))?;
            if token.is_empty()
                || token
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return None;
            }
            Some(token)
        }
        (Some(_), Some(_)) => return None,
        (None, _) => None,
    };

    match (x_api_key, bearer) {
        (Some(_), Some(_)) | (None, None) => None,
        (Some(k), None) | (None, Some(k)) => Some(Zeroizing::new(k.to_owned())),
    }
}

fn split_origin(value: &str) -> Option<(&str, &str, Option<&str>)> {
    let (scheme, rest) = if let Some(r) = value.strip_prefix("http://") {
        ("http", r)
    } else {
        ("https", value.strip_prefix("https://")?)
    };
    let (host, port) = split_host_authority(rest)?;
    Some((scheme, host, port))
}

/// Whether an untrusted HTTP `Origin` header strictly matches `allowed` (scheme + host + port).
#[must_use]
pub fn origin_matches(allowed: &str, origin: &str) -> bool {
    let Some((allowed_scheme, allowed_host, allowed_port)) = split_origin(allowed) else {
        return false;
    };
    let Some((origin_scheme, origin_host, origin_port)) = split_origin(origin) else {
        return false;
    };
    allowed_scheme == origin_scheme
        && allowed_host.eq_ignore_ascii_case(origin_host)
        && allowed_port == origin_port
}

/// Resolve a session token read-only (without sliding renewal) and enforce the policy's
/// absolute `session_max_lifetime` hard deadline.
pub(crate) async fn resolve_session_readonly(
    store: &dyn AuthStore,
    digest_key: &[u8; 32],
    policy: &Policy,
    token: &str,
    now: Timestamp,
) -> Result<vaelx_auth_core::Session, AuthError> {
    let (raw_digest, _) = token_digest(digest_key, "session", token);
    let mut versioned_digest = Vec::with_capacity(raw_digest.len() + 1);
    versioned_digest.push(1);
    versioned_digest.extend_from_slice(&raw_digest);

    let session = store
        .find_session(&versioned_digest, now)
        .await
        .map_err(|err| match err {
            AuthError::NotFound => AuthError::Unauthorized,
            other => other,
        })?;
    if let Some(max_lifetime) = policy.session_max_lifetime
        && let Some(ts) = session.id.get_timestamp()
    {
        let (secs, nanos) = ts.to_unix();
        let issued_ns = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        if let Ok(issued_at) = Timestamp::from_unix_timestamp_nanos(issued_ns)
            && now >= issued_at + max_lifetime
        {
            return Err(AuthError::Unauthorized);
        }
    }
    Ok(session)
}

/// Extend `session` when sliding renewal is enabled and remaining TTL is under half `session_ttl`,
/// recording request `ip` and `user_agent` metadata on the `auth.session.extended` audit row.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn extend_session_if_sliding(
    store: &dyn AuthStore,
    digest_key: &[u8; 32],
    policy: &Policy,
    token: &str,
    session: &mut vaelx_auth_core::Session,
    ip: Option<&str>,
    user_agent: Option<&str>,
    now: Timestamp,
) -> Result<bool, AuthError> {
    if !policy.session_sliding
        || !policy.session_ttl.is_positive()
        || session.expires_at - now >= policy.session_ttl / 2
    {
        return Ok(false);
    }
    let proposed = now + policy.session_ttl;
    let expires_at = if let Some(max_lifetime) = policy.session_max_lifetime
        && let Some(ts) = session.id.get_timestamp()
    {
        let (secs, nanos) = ts.to_unix();
        let issued_ns = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        if let Ok(issued_at) = Timestamp::from_unix_timestamp_nanos(issued_ns) {
            proposed.min(issued_at + max_lifetime)
        } else {
            proposed
        }
    } else {
        proposed
    };
    if expires_at <= session.expires_at {
        return Ok(false);
    }
    let (raw_digest, _) = token_digest(digest_key, "session", token);
    let mut versioned_digest = Vec::with_capacity(raw_digest.len() + 1);
    versioned_digest.push(1);
    versioned_digest.extend_from_slice(&raw_digest);

    let mut fields = Vec::new();
    if let Some(ip) = ip {
        fields.push(("ip".to_owned(), ip.to_owned()));
    }
    if let Some(ua) = user_agent {
        fields.push(("user_agent".to_owned(), ua.to_owned()));
    }
    let audit = AuditEvent {
        id: Id::now_v7(),
        tenant_id: Some(session.tenant_id),
        actor_id: Some(session.user_id),
        action: "auth.session.extended".to_owned(),
        outcome: "ok".to_owned(),
        fields,
    };
    store
        .extend_session(&versioned_digest, expires_at, Some(audit), now)
        .await?;
    session.expires_at = expires_at;
    Ok(true)
}

/// Acquire a SQLite connection and enforce `PRAGMA foreign_keys = ON` and `PRAGMA secure_delete = ON`.
async fn acquire_configured_sqlite(
    pool: &dyn SqlitePool,
) -> Result<Box<dyn ImmediateTransaction>, DbError> {
    let mut conn = pool.acquire_sqlite_async().await?;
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

/// Ensure the SQLite store has a tenant and, once, a bootstrapped administrator inside a
/// single `BEGIN IMMEDIATE` transaction over `vg_system_bootstrap`.
pub(crate) async fn bootstrap_sqlite(
    pool: &dyn SqlitePool,
    settings: &Settings,
) -> Result<Id, StartupError> {
    let mut conn = acquire_configured_sqlite(pool)
        .await
        .map_err(|_| StartupError::Query)?;
    let mut tx = conn
        .begin_immediate_async()
        .await
        .map_err(|_| StartupError::Query)?;

    match bootstrap_tx(&mut *tx, SqlDialect::Sqlite, settings).await {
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

/// Ensure the PostgreSQL store has a tenant and, once, a bootstrapped administrator inside a
/// single advisory-locked transaction over `vg_system_bootstrap`.
pub(crate) async fn bootstrap_postgres(
    pool: &dyn DbPool,
    settings: &Settings,
) -> Result<Id, StartupError> {
    let mut conn = pool
        .acquire_async()
        .await
        .map_err(|_| StartupError::Query)?;
    let mut tx = conn
        .begin_async(TxOptions::default())
        .await
        .map_err(|_| StartupError::Query)?;

    // Fixed domain lock key serializing bootstrap across concurrent server starts.
    let lock_param = Parameter::new(DbType::I64, Value::I64(0x5647_424F_4F54_0001_i64))
        .expect("i64 lock parameter");
    let _ = tx
        .fetch_first_async(
            "SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock($1)) AS _l",
            QueryOptions::new().bind(lock_param),
        )
        .await
        .map_err(|_| StartupError::Query)?;

    match bootstrap_tx(&mut *tx, SqlDialect::Postgres, settings).await {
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

fn auth_now_param(dialect: SqlDialect, now: Timestamp) -> Result<Parameter, StartupError> {
    match dialect {
        SqlDialect::Sqlite => {
            let s = format_rfc3339_micros(now).map_err(|_| StartupError::Query)?;
            Ok(text_parameter(&s))
        }
        SqlDialect::Postgres => {
            let micros = i64::try_from(now.unix_timestamp_nanos() / 1_000)
                .map_err(|_| StartupError::Query)?;
            Ok(Parameter::new(DbType::I64, Value::I64(micros)).expect("i64 timestamp parameter"))
        }
    }
}

async fn bootstrap_tx(
    conn: &mut dyn DbTransaction<'_>,
    dialect: SqlDialect,
    settings: &Settings,
) -> Result<Id, StartupError> {
    let tenant = tenant_for_tx(conn, dialect).await?;

    if bootstrap_row_tx(conn, dialect).await?.is_some() {
        return Ok(tenant);
    }

    if count_users_tx(conn, dialect, tenant).await? == 0 {
        create_administrator_tx(conn, dialect, settings, tenant).await?;
        return Ok(tenant);
    }

    if adopt_existing_administrator_tx(conn, dialect, tenant).await? {
        return Ok(tenant);
    }

    if recover_single_user_tx(conn, dialect, settings, tenant).await? {
        return Ok(tenant);
    }

    Err(StartupError::Auth(AuthError::Unauthorized))
}

async fn bootstrap_row_tx(
    conn: &mut dyn DbTransaction<'_>,
    dialect: SqlDialect,
) -> Result<Option<Id>, StartupError> {
    let sql = rewrite_sql(
        dialect,
        "SELECT user_id FROM vg_system_bootstrap WHERE singleton=1",
    );
    conn.fetch_first_async(&sql, QueryOptions::new())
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
    dialect: SqlDialect,
    user: Id,
) -> Result<(), StartupError> {
    let now_str = format_rfc3339_micros(Timestamp::now_utc()).map_err(|_| StartupError::Query)?;
    let sql = rewrite_sql(
        dialect,
        "INSERT INTO vg_system_bootstrap(singleton,user_id,completed_at) \
         SELECT 1,?,? \
         WHERE NOT EXISTS (SELECT 1 FROM vg_system_bootstrap WHERE singleton=1)",
    );
    conn.execute_async(
        &sql,
        QueryOptions::new()
            .bind(id_parameter(user))
            .bind(text_parameter(&now_str)),
    )
    .await
    .map_err(|_| StartupError::Query)?;
    Ok(())
}

async fn tenant_for_tx(
    conn: &mut dyn DbTransaction<'_>,
    dialect: SqlDialect,
) -> Result<Id, StartupError> {
    let q_sel = rewrite_sql(
        dialect,
        "SELECT id FROM auth_tenant ORDER BY created_at LIMIT 1",
    );
    let existing = conn
        .fetch_first_async(&q_sel, QueryOptions::new())
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| read_id(&row).map_err(|_| StartupError::Query))
        .transpose()?;
    let tenant = if let Some(tenant) = existing {
        tenant
    } else {
        let tenant = Id::now_v7();
        let now_p = auth_now_param(dialect, Timestamp::now_utc())?;
        let q_ins = rewrite_sql(
            dialect,
            "INSERT INTO auth_tenant(id,name,status,created_at,updated_at) \
             VALUES(?,?,'active',?,?)",
        );
        conn.execute_async(
            &q_ins,
            QueryOptions::new()
                .bind(id_parameter(tenant))
                .bind(text_parameter(TENANT_NAME))
                .bind(now_p.clone())
                .bind(now_p),
        )
        .await
        .map_err(|_| StartupError::Query)?;
        tenant
    };
    let q_role = rewrite_sql(
        dialect,
        "INSERT INTO auth_role(id,tenant_id,name) \
         SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM auth_role WHERE tenant_id=? AND name=?)",
    );
    for role in SEEDED_ROLES {
        conn.execute_async(
            &q_role,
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

async fn count_users_tx(
    conn: &mut dyn DbTransaction<'_>,
    dialect: SqlDialect,
    tenant: Id,
) -> Result<i64, StartupError> {
    let sql = rewrite_sql(
        dialect,
        "SELECT COUNT(*) AS n FROM auth_user WHERE tenant_id=?",
    );
    conn.fetch_first_async(&sql, QueryOptions::new().bind(id_parameter(tenant)))
        .await
        .map_err(|_| StartupError::Query)?
        .ok_or(StartupError::Query)?
        .read::<i64>("n")
        .map_err(|_| StartupError::Query)
}

async fn first_live_user_tx(
    conn: &mut dyn DbTransaction<'_>,
    dialect: SqlDialect,
    tenant: Id,
) -> Result<Option<(Id, String)>, StartupError> {
    let sql = rewrite_sql(
        dialect,
        "SELECT id,email FROM auth_user WHERE tenant_id=? AND deleted_at IS NULL AND status='active' ORDER BY created_at LIMIT 1",
    );
    conn.fetch_first_async(&sql, QueryOptions::new().bind(id_parameter(tenant)))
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
    dialect: SqlDialect,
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
    let now_p = auth_now_param(dialect, Timestamp::now_utc())?;
    let q_user = rewrite_sql(
        dialect,
        "INSERT INTO auth_user(id,tenant_id,email,status,created_at,updated_at) \
         VALUES(?,?,?,'active',?,?)",
    );
    conn.execute_async(
        &q_user,
        QueryOptions::new()
            .bind(id_parameter(user_id))
            .bind(id_parameter(tenant))
            .bind(text_parameter(&email))
            .bind(now_p.clone())
            .bind(now_p.clone()),
    )
    .await
    .map_err(|_| StartupError::Query)?;
    let q_pw = rewrite_sql(
        dialect,
        "INSERT INTO auth_password(user_id,password_hash,algorithm,parameters,password_changed_at) \
         VALUES(?,?,'argon2id',?,?)",
    );
    conn.execute_async(
        &q_pw,
        QueryOptions::new()
            .bind(id_parameter(user_id))
            .bind(text_parameter(&hash))
            .bind(text_parameter(&password_profile(&hash)))
            .bind(now_p),
    )
    .await
    .map_err(|_| StartupError::Query)?;
    complete_administrator_access_tx(conn, dialect, tenant, user_id).await?;
    write_bootstrap_row_tx(conn, dialect, user_id).await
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
    dialect: SqlDialect,
    settings: &Settings,
    tenant: Id,
) -> Result<bool, StartupError> {
    if count_users_tx(conn, dialect, tenant).await? != 1 {
        return Ok(false);
    }
    let Some((user_id, user_email)) = first_live_user_tx(conn, dialect, tenant).await? else {
        return Ok(false);
    };
    let Some(expected_email) = configured_admin_email(settings)? else {
        return Err(StartupError::MissingAdmin);
    };
    if user_email != expected_email {
        return Err(StartupError::Auth(AuthError::Unauthorized));
    }
    complete_administrator_access_tx(conn, dialect, tenant, user_id).await?;
    write_bootstrap_row_tx(conn, dialect, user_id).await?;
    Ok(true)
}

async fn adopt_existing_administrator_tx(
    conn: &mut dyn DbTransaction<'_>,
    dialect: SqlDialect,
    tenant: Id,
) -> Result<bool, StartupError> {
    let sql = rewrite_sql(
        dialect,
        "SELECT u.id FROM auth_user u \
         JOIN auth_membership m ON m.user_id=u.id AND m.tenant_id=u.tenant_id \
         JOIN auth_membership_role mr ON mr.membership_id=m.id \
         JOIN auth_role r ON r.id=mr.role_id AND r.tenant_id=u.tenant_id \
         WHERE u.tenant_id=? AND u.deleted_at IS NULL AND u.status='active' AND m.status='active' AND r.name='admin' \
         ORDER BY u.created_at LIMIT 1",
    );
    let user = conn
        .fetch_first_async(&sql, QueryOptions::new().bind(id_parameter(tenant)))
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| read_id(&row).map_err(|_| StartupError::Query))
        .transpose()?;
    let Some(user) = user else {
        return Ok(false);
    };
    write_bootstrap_row_tx(conn, dialect, user).await?;
    Ok(true)
}

#[allow(clippy::too_many_lines)]
async fn complete_administrator_access_tx(
    conn: &mut dyn DbTransaction<'_>,
    dialect: SqlDialect,
    tenant: Id,
    user: Id,
) -> Result<(), StartupError> {
    let q_active = rewrite_sql(
        dialect,
        "SELECT 1 FROM auth_user WHERE id=? AND tenant_id=? AND deleted_at IS NULL AND status='active'",
    );
    let user_active = conn
        .fetch_first_async(
            &q_active,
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
    let q_mem = rewrite_sql(
        dialect,
        "SELECT id,status FROM auth_membership WHERE tenant_id=? AND user_id=?",
    );
    let existing = conn
        .fetch_first_async(
            &q_mem,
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
            let q_upd = rewrite_sql(
                dialect,
                "UPDATE auth_membership SET status=? WHERE id=? AND tenant_id=?",
            );
            conn.execute_async(
                &q_upd,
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
            let q_ins = rewrite_sql(
                dialect,
                "INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,?)",
            );
            conn.execute_async(
                &q_ins,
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
    let q_role = rewrite_sql(
        dialect,
        "SELECT id FROM auth_role WHERE tenant_id=? AND name=?",
    );
    let q_mr = rewrite_sql(
        dialect,
        "INSERT INTO auth_membership_role(membership_id,role_id) \
         VALUES(?,?) ON CONFLICT(membership_id,role_id) DO NOTHING",
    );
    for role_name in ["owner", "admin"] {
        let role_id = conn
            .fetch_first_async(
                &q_role,
                QueryOptions::new()
                    .bind(id_parameter(tenant))
                    .bind(text_parameter(role_name)),
            )
            .await
            .map_err(|_| StartupError::Query)?
            .ok_or(StartupError::Query)
            .and_then(|row| read_id(&row).map_err(|_| StartupError::Query))?;
        conn.execute_async(
            &q_mr,
            QueryOptions::new()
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
pub(crate) fn load_or_create_key(database: &Path) -> Result<DigestKey, StartupError> {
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

pub(crate) async fn host_allowlist(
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

// ---------------------------------------------------------------------------
// Hardened Root Auth Routes (mounted on Laravel Rust Router)
// ---------------------------------------------------------------------------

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
    fn into_bytes(mut self) -> Zeroizing<Vec<u8>> {
        let value = std::mem::take(&mut *self.0);
        Zeroizing::new(value.into_bytes())
    }
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: Password,
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

#[derive(Deserialize)]
struct GroupMemberBody {
    membership_id: String,
}

#[derive(Deserialize)]
struct MembershipBody {
    user_id: String,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

#[derive(Deserialize)]
struct PasswordResetBody {
    token: String,
    password: Password,
}

fn fail(status: StatusCode, message: &'static str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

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

fn random_csrf_token() -> Result<String, Response> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    let mut hex = String::with_capacity(32);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn format_cookie(name: &str, value: &str, http_only: bool, secure: bool, clear: bool) -> String {
    let mut out = format!("{name}={value}; Path=/; SameSite=Lax");
    if http_only {
        out.push_str("; HttpOnly");
    }
    if secure {
        out.push_str("; Secure");
    }
    if clear {
        out.push_str("; Max-Age=0");
    }
    out
}

fn append_set_cookie(response: &mut Response, value: &str) {
    if let Ok(hdr) = HeaderValue::from_str(value) {
        response.headers_mut().append(header::SET_COOKIE, hdr);
    }
}

fn append_rotated_csrf_cookie(
    state: &VaultServerState,
    response: &mut Response,
) -> Result<(), Response> {
    let token = random_csrf_token()?;
    let hdr = format_cookie(
        state.csrf_cookie_name(),
        &token,
        false,
        state.cookie_secure,
        false,
    );
    append_set_cookie(response, &hdr);
    Ok(())
}

fn verify_root_guard(state: &VaultServerState, request: &Request) -> Result<(), Response> {
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    let origin = match (origins.next(), origins.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail(StatusCode::FORBIDDEN, "origin"))?,
        _ => return Err(fail(StatusCode::FORBIDDEN, "origin")),
    };
    if !state
        .allowed_origins
        .iter()
        .any(|allowed| origin_matches(allowed, origin) && allowed == origin)
    {
        return Err(fail(StatusCode::FORBIDDEN, "origin"));
    }

    let cookie_csrf = cookie(request, state.csrf_cookie_name())
        .ok_or_else(|| fail(StatusCode::FORBIDDEN, "csrf"))?;
    let mut csrf_headers = request.headers().get_all("x-csrf-token").iter();
    let header_csrf = match (csrf_headers.next(), csrf_headers.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail(StatusCode::FORBIDDEN, "csrf"))?,
        _ => return Err(fail(StatusCode::FORBIDDEN, "csrf")),
    };
    if cookie_csrf.is_empty() || !constant_time_eq(cookie_csrf.as_bytes(), header_csrf.as_bytes()) {
        return Err(fail(StatusCode::FORBIDDEN, "csrf"));
    }
    Ok(())
}

fn sanitize_header(raw: &str, max_bytes: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.len() <= max_bytes {
        return Some(cleaned);
    }
    let mut end = max_bytes;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    (!cleaned[..end].is_empty()).then(|| cleaned[..end].to_owned())
}

struct RequestMeta {
    ip: Option<String>,
    user_agent: Option<String>,
    traceparent: Option<String>,
    tracestate: Option<String>,
}

fn extract_request_meta(request: &Request) -> RequestMeta {
    let ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .and_then(|ConnectInfo(addr)| sanitize_header(&addr.ip().to_string(), 64));
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| sanitize_header(s, 512));
    let traceparent = request
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let tracestate = request
        .headers()
        .get("tracestate")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    RequestMeta {
        ip,
        user_agent,
        traceparent,
        tracestate,
    }
}

fn build_call<'a>(
    engine: &'a vaelx_auth::Auth<'a, vaelx_laravel_auth::SharedAuthStore>,
    meta: &'a RequestMeta,
) -> vaelx_auth::Call<'a, vaelx_laravel_auth::SharedAuthStore> {
    let mut call = engine.call();
    if let Some(ip) = meta.ip.as_deref() {
        call = call.ip(ip);
    }
    if let Some(ua) = meta.user_agent.as_deref() {
        call = call.user_agent(ua);
    }
    if let Some(tp) = meta.traceparent.as_deref() {
        call = call.traceparent(tp);
    }
    if let Some(ts) = meta.tracestate.as_deref() {
        call = call.tracestate(ts);
    }
    call
}

fn session_token(request: &Request, name: &str) -> Option<Zeroizing<String>> {
    cookie(request, name).map(|value| Zeroizing::new(value.to_owned()))
}

async fn json_body<T: DeserializeOwned>(request: Request) -> Result<T, Response> {
    let bytes = to_bytes(request.into_body(), MAX_AUTH_BODY_BYTES)
        .await
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid request"))?;
    serde_json::from_slice(&bytes).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid request"))
}

async fn hash_on_blocking(password: Zeroizing<Vec<u8>>) -> Result<String, Response> {
    match tokio::task::spawn_blocking(move || hash_password(&password)).await {
        Ok(Ok(hash)) => Ok(hash),
        Ok(Err(error)) => Err(auth_error(error)),
        Err(_) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
    }
}

/// Refuse a request whose session token is absent, invalid, or expired without extending it.
async fn require_session(
    state: &VaultServerState,
    token: Option<&str>,
) -> Result<vaelx_auth_core::Session, Response> {
    let Some(token) = token else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    resolve_session_readonly(
        &state.auth_store,
        state.digest_key.as_bytes(),
        &Policy::default(),
        token,
        Timestamp::now_utc(),
    )
    .await
    .map_err(auth_error)
}

/// Refuse a request unless the caller holds a live session, an active membership in the
/// tenant, and the `admin` or `owner` role. Session renewal runs only after authorization passes
/// so a `403` denial never extends session lifetime.
async fn require_admin(
    state: &VaultServerState,
    vael_auth: &VaelAuth,
    meta: &RequestMeta,
    token: Option<Zeroizing<String>>,
) -> Result<vaelx_auth_core::Session, Response> {
    let Some(token) = token else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let mut session = require_session(state, Some(&token)).await?;
    if session.tenant_id != state.tenant_id {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    let engine = vael_auth.engine();
    match engine.membership(state.tenant_id, session.user_id).await {
        Ok(m) if m.status == MembershipStatus::Active => {}
        Ok(m) if m.status == MembershipStatus::Suspended => {
            return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        Ok(_) | Err(AuthError::NotFound | AuthError::Unauthorized) => {
            return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
        }
        Err(error) => return Err(auth_error(error)),
    }
    let access = engine
        .effective_access(state.tenant_id, session.user_id)
        .await
        .map_err(auth_error)?;
    if !access
        .roles
        .iter()
        .any(|role| role == "admin" || role == "owner")
    {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    let _ = extend_session_if_sliding(
        &state.auth_store,
        state.digest_key.as_bytes(),
        &Policy::default(),
        &token,
        &mut session,
        meta.ip.as_deref(),
        meta.user_agent.as_deref(),
        Timestamp::now_utc(),
    )
    .await
    .map_err(auth_error)?;
    Ok(session)
}

/// Insert a management audit row into `auth_audit` with `actor_id`, `subject_kind`, `subject_id`,
/// `ip`, and `user_agent`, and emit a matching secondary `vaelx-audit` event.
async fn record_management_audit(
    state: &VaultServerState,
    actor_id: Id,
    action: &str,
    subject_kind: &str,
    subject_id: Id,
    meta: &RequestMeta,
) -> Result<(), Response> {
    let now = Timestamp::now_utc();
    let created_param = auth_now_param(state.auth_dialect, now)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    let audit_id = Id::now_v7();

    let ip_param = match meta.ip.as_deref() {
        Some(v) => text_parameter(v),
        None => Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("null ip"),
    };
    let ua_param = match meta.user_agent.as_deref() {
        Some(v) => text_parameter(v),
        None => Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("null ua"),
    };
    state
        .auth_execute(
            "INSERT INTO auth_audit(id,tenant_id,actor_id,action,subject_kind,subject_id,outcome,ip,user_agent,created_at) \
             VALUES(?,?,?,?,?,?,'ok',?,?,?)",
            QueryOptions::new()
                .bind(id_parameter(audit_id))
                .bind(id_parameter(state.tenant_id))
                .bind(id_parameter(actor_id))
                .bind(text_parameter(action))
                .bind(text_parameter(subject_kind))
                .bind(id_parameter(subject_id))
                .bind(ip_param)
                .bind(ua_param)
                .bind(created_param),
        )
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;

    let mut record = vaelx_audit_core::AuditRecord::new(action.to_owned())
        .with_id(audit_id)
        .with_timestamp(now)
        .with_outcome(vaelx_audit_core::AuditOutcome::Ok)
        .with_tenant_id(state.tenant_id.to_string())
        .with_user_id(actor_id.to_string());
    if let Some(ip) = meta.ip.as_deref() {
        record = record.with_ip(ip);
    }
    if let Some(ua) = meta.user_agent.as_deref() {
        record = record.with_user_agent(ua);
    }
    let _ = state.audit_pipeline.emit(record).await;
    Ok(())
}

/// `GET /session`: return the active session JSON or `401`, ensuring a CSRF cookie is present.
async fn get_session(state: Inject<VaultServerState>, request: Request) -> Response {
    let had_csrf = cookie(&request, state.csrf_cookie_name()).is_some();
    let token = session_token(&request, state.session_cookie_name());
    let meta = extract_request_meta(&request);

    let mut response = match token {
        Some(token) => match require_session(&state, Some(&token)).await {
            Ok(mut session) if session.tenant_id == state.tenant_id => {
                let _ = extend_session_if_sliding(
                    &state.auth_store,
                    state.digest_key.as_bytes(),
                    &Policy::default(),
                    &token,
                    &mut session,
                    meta.ip.as_deref(),
                    meta.user_agent.as_deref(),
                    Timestamp::now_utc(),
                )
                .await;
                (
                    StatusCode::OK,
                    Json(json!({
                        "user_id": session.user_id.to_string(),
                        "tenant_id": session.tenant_id.to_string(),
                        "expires_at": session.expires_at.unix_timestamp(),
                    })),
                )
                    .into_response()
            }
            Ok(_) => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
            Err(resp) => resp,
        },
        None => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
    };

    if !had_csrf && let Err(resp) = append_rotated_csrf_cookie(&state, &mut response) {
        return resp;
    }
    response
}

/// `POST /sign-in`: authenticate via `vaelx-auth`, set session cookie, and rotate CSRF cookie.
async fn sign_in(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let body: Credentials = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };

    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    let now = Timestamp::now_utc();
    let attempt = match call.begin_sign_in(state.tenant_id, &body.email, now).await {
        Ok(attempt) => attempt,
        Err(error) => return auth_error(error),
    };
    let stored = attempt.password_hash().to_owned();
    let rehash = attempt.needs_rehash();
    let password = body.password.into_bytes();
    let checked =
        tokio::task::spawn_blocking(move || -> Result<(bool, Option<String>), AuthError> {
            if !verify_password(&password, &stored).unwrap_or(false) {
                return Ok((false, None));
            }
            let replacement = if rehash {
                Some(hash_password(&password)?)
            } else {
                None
            };
            Ok((true, replacement))
        })
        .await;
    let (verified, replacement) = match checked {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) => return auth_error(error),
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    let outcome = if verified {
        SignInOutcome::Verified {
            replacement_hash: replacement.as_deref(),
        }
    } else {
        SignInOutcome::Failed
    };
    match call
        .finish_sign_in(attempt, outcome, Timestamp::now_utc())
        .await
        .map(IntoFinishedSignIn::into_finished_sign_in)
    {
        Ok(FinishedSignIn::Session(issued)) => {
            let token = issued.token().expose();
            let mut response = match engine.resolve_session(token, Timestamp::now_utc()).await {
                Ok(session) => (
                    StatusCode::OK,
                    Json(json!({
                        "user_id": session.user_id.to_string(),
                        "tenant_id": session.tenant_id.to_string(),
                        "expires_at": session.expires_at.unix_timestamp(),
                    })),
                )
                    .into_response(),
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
            };
            let session_hdr = format_cookie(
                state.session_cookie_name(),
                token,
                true,
                state.cookie_secure,
                false,
            );
            append_set_cookie(&mut response, &session_hdr);
            if let Err(resp) = append_rotated_csrf_cookie(&state, &mut response) {
                return resp;
            }
            response
        }
        Ok(FinishedSignIn::PendingToken(token)) => (
            StatusCode::ACCEPTED,
            Json(json!({ "mfa_required": true, "token": token.expose() })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /sign-out` behind a live session; clears session cookie and rotates CSRF cookie.
async fn sign_out(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let Some(token) = token else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if let Err(response) = require_session(&state, Some(&token)).await {
        return response;
    }
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    if let Err(error) = call.sign_out(&token, Timestamp::now_utc()).await {
        return auth_error(error);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    let cleared = format_cookie(
        state.session_cookie_name(),
        "",
        true,
        state.cookie_secure,
        true,
    );
    append_set_cookie(&mut response, &cleared);
    if let Err(resp) = append_rotated_csrf_cookie(&state, &mut response) {
        return resp;
    }
    response
}

/// `POST /sign-up` behind an admin session.
async fn create_user(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let _session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: Credentials = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let hash = match hash_on_blocking(body.password.into_bytes()).await {
        Ok(hash) => hash,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .sign_up(state.tenant_id, &body.email, &hash, Timestamp::now_utc())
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
async fn create_role(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: NameBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .create_role(state.tenant_id, &body.name)
        .await
    {
        Ok(id) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.role.created",
                "role",
                id,
                &meta,
            )
            .await
            {
                return resp;
            }
            (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /permissions` behind an admin session.
async fn create_permission(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: NameBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .create_permission(state.tenant_id, &body.name)
        .await
    {
        Ok(id) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.permission.created",
                "permission",
                id,
                &meta,
            )
            .await
            {
                return resp;
            }
            (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /groups` behind an admin session.
async fn create_group(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: NameBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .create_group(state.tenant_id, &body.name, Timestamp::now_utc())
        .await
    {
        Ok(id) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.group.created",
                "group",
                id,
                &meta,
            )
            .await
            {
                return resp;
            }
            (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /groups/{id}/members` behind an admin session.
async fn add_group_member(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    AxumPath(group_id): AxumPath<Id>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: GroupMemberBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Ok(membership_id) = Id::parse_str(&body.membership_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    match vael_auth
        .engine()
        .add_group_member(state.tenant_id, group_id, membership_id)
        .await
    {
        Ok(()) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.group.member_added",
                "group",
                group_id,
                &meta,
            )
            .await
            {
                return resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `DELETE /groups/{id}/members/{membership_id}` behind an admin session.
async fn remove_group_member(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    AxumPath((group_id, membership_id)): AxumPath<(Id, Id)>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .remove_group_member(state.tenant_id, group_id, membership_id)
        .await
    {
        Ok(()) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.group.member_removed",
                "group",
                group_id,
                &meta,
            )
            .await
            {
                return resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /memberships` behind an admin session.
async fn create_membership(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    let _session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: MembershipBody = match json_body(request).await {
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
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .create_membership(state.tenant_id, user, status, Timestamp::now_utc())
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

/// `POST /invitations/accept` behind a live session.
async fn accept_invitation(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    let body: TokenBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .accept_invitation(&body.token, Timestamp::now_utc())
        .await
    {
        Ok(membership) => (
            StatusCode::OK,
            Json(json!({
                "id": membership.id.to_string(),
                "tenant_id": membership.tenant_id.to_string(),
                "user_id": membership.user_id.to_string(),
                "status": membership.status.as_str(),
            })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /email/verify` behind a live session.
async fn email_verify(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    let body: TokenBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call.verify_email(&body.token, Timestamp::now_utc()).await {
        Ok(user) => (StatusCode::OK, Json(json!({ "user_id": user.to_string() }))).into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /password/reset` behind a live session.
async fn password_reset(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    let body: PasswordResetBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let hash = match hash_on_blocking(body.password.into_bytes()).await {
        Ok(hash) => hash,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .reset_password(&body.token, &hash, Timestamp::now_utc())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => auth_error(error),
    }
}

/// `GET /users`: each active account's identifier and email via Laravel [`VaelUserModel`].
async fn list_users(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_admin(&state, &vael_auth, &meta, token).await {
        return response;
    }
    let Ok(pool) = dbapi.pool(None) else {
        return auth_error(AuthError::Store);
    };
    let Ok(models) = VaelUserModel::for_tenant(pool.as_ref(), state.tenant_id)
        .order_asc("created_at")
        .get()
        .await
    else {
        return auth_error(AuthError::Store);
    };
    let users: Vec<_> = models
        .into_iter()
        .map(|u| json!({ "id": u.id.to_string(), "email": u.email }))
        .collect();
    (StatusCode::OK, Json(json!({ "users": users }))).into_response()
}

/// `GET /groups`: each group's identifier and name via Laravel [`VaelGroupModel`].
async fn list_groups(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_admin(&state, &vael_auth, &meta, token).await {
        return response;
    }
    let Ok(pool) = dbapi.pool(None) else {
        return auth_error(AuthError::Store);
    };
    let Ok(models) = VaelGroupModel::query(pool.as_ref())
        .where_eq("tenant_id", id_query_value(pool.as_ref(), state.tenant_id))
        .order_asc("name")
        .get()
        .await
    else {
        return auth_error(AuthError::Store);
    };
    let groups: Vec<_> = models
        .into_iter()
        .map(|g| json!({ "id": g.id.to_string(), "name": g.name }))
        .collect();
    (StatusCode::OK, Json(json!({ "groups": groups }))).into_response()
}

/// `GET /permissions`: each permission's identifier and name via Laravel [`VaelPermissionModel`].
async fn list_permissions(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let meta = extract_request_meta(&request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_admin(&state, &vael_auth, &meta, token).await {
        return response;
    }
    let Ok(pool) = dbapi.pool(None) else {
        return auth_error(AuthError::Store);
    };
    let Ok(models) = VaelPermissionModel::list_for_tenant(pool.as_ref(), state.tenant_id).await
    else {
        return auth_error(AuthError::Store);
    };
    let permissions: Vec<_> = models
        .into_iter()
        .map(|p| json!({ "id": p.id.to_string(), "name": p.name }))
        .collect();
    (StatusCode::OK, Json(json!({ "permissions": permissions }))).into_response()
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
        let settings = Settings::new("vaelguard.sqlite")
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
        let database = directory.path().join("vaelguard.sqlite");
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
        let db = directory.path().join("vaelguard.sqlite");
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
        use tower::ServiceExt as _;
        use vaelx_auth_core::Id;

        let directory = tempfile::tempdir().expect("temp dir");
        let app = app_with(
            Settings::new(directory.path().join("vaelguard.sqlite"))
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
