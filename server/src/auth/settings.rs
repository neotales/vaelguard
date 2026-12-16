//! Server auth configuration, digest key management, and startup error types.

#![allow(unused_imports)]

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
use vaelguard_core::{InstanceFlavor, KeyBytes, format_rfc3339_micros};
use vaelguard_store::SqlDialect;
use vaelguard_store::postgres::OpenError as PostgresVaultOpenError;
use vaelguard_store::sqlite::OpenError as VaultOpenError;
use vaelx_auth::{
    FinishedSignIn, Policy, SignInOutcome, hash_password, token_digest, verify_password,
};
use vaelx_auth_core::{
    AuditEvent, AuthError, AuthStore, Id, MembershipStatus, SEEDED_ROLES, Timestamp,
};
use vaelx_auth_store_sqlite::OpenError;
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_auth::models::{VaelGroupModel, VaelUserModel, id_query_value};
use vaelx_laravel_dbapi::{DbModel as _, DbapiManager};
use zeroize::Zeroizing;

use crate::backends::ExternalSecretBackend;
use crate::config::{
    AgentProxySettings, AlertsSettings, ExternalBackendSettings, RateLimitSettings, ServerConfig,
};
use crate::mfa_passkey::{ProofDelivery, SharedProofDelivery};
use crate::models::VaelPermissionModel;
use crate::vault_state::VaultServerState;

use super::{
    ADMIN_EMAIL_VARIABLE, ADMIN_PASSWORD_VARIABLE, DEFAULT_ALLOWED_HOSTS, DEFAULT_ALLOWED_ORIGINS,
    KEY_FILE, KEY_LEN, LITESTREAM_VARIABLE, VITE_DEV_ORIGIN_VARIABLE, VITE_DEV_ORIGINS,
};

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

/// How `app`, `app_with`, and [`crate::build_laravel_app`] find the database, the digest key,
/// the first administrator, and HTTP transport security policies.
///
/// A key or administrator supplied here wins over the environment. The
/// environment is read only for what is missing, and the administrator
/// variables are read only when the store has no user yet (or during single-user
/// recovery verification).
#[allow(clippy::struct_excessive_bools)]
pub struct Settings {
    auth: crate::config::AuthSettings,
    vaelspire_client_secret: Option<Zeroizing<String>>,
    vaelspire_client_secret_invalid: bool,
    database: PathBuf,
    database_url: Option<Zeroizing<String>>,
    vault_database: Option<PathBuf>,
    vault_database_url: Option<Zeroizing<String>>,
    litestream_managed: bool,
    initial_vault_kek: Option<KeyBytes>,
    key: Option<DigestKey>,
    pub(super) admin: Option<Admin>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    cookie_secure: bool,
    trusted_proxies: Vec<String>,
    rate_limits: RateLimitSettings,
    alerts: AlertsSettings,
    auto_lock_secs: u64,
    backends: Vec<ExternalBackendSettings>,
    extra_backends: Vec<Arc<dyn ExternalSecretBackend>>,
    agent_proxy: AgentProxySettings,
    proof_delivery: Option<SharedProofDelivery>,
    instance_flavor: InstanceFlavor,
    instance_flavor_explicit: bool,
    cert_key_ui_enabled: Option<bool>,
    instance_flavor_env_invalid: bool,
    cert_key_ui_env_invalid: bool,
}

impl fmt::Debug for Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Settings")
            .field("auth_mode", &self.auth.mode)
            .field(
                "vaelspire_client_secret",
                &self.vaelspire_client_secret.as_ref().map(|_| "[redacted]"),
            )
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
            .field("backends", &self.backends)
            .field("extra_backends_count", &self.extra_backends.len())
            .field("agent_proxy", &self.agent_proxy)
            .field("proof_delivery", &self.proof_delivery)
            .field("instance_flavor", &self.instance_flavor)
            .field("instance_flavor_explicit", &self.instance_flavor_explicit)
            .field("cert_key_ui_enabled", &self.cert_key_ui_enabled)
            .finish_non_exhaustive()
    }
}

/// The first administrator's credentials, held only long enough to hash them.
pub(super) struct Admin {
    pub(super) email: String,
    pub(super) password: Zeroizing<String>,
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
        let (vaelspire_client_secret, vaelspire_client_secret_invalid) =
            match std::env::var_os("VAELGUARD_VAELSPIRE_CLIENT_SECRET") {
                None => (None, false),
                Some(value) => match value.into_string() {
                    Err(_) => (None, true),
                    Ok(value) if value.is_empty() => (None, false),
                    Ok(value) => (Some(Zeroizing::new(value)), false),
                },
            };
        let mut settings = Self {
            auth: crate::config::AuthSettings::default(),
            vaelspire_client_secret,
            vaelspire_client_secret_invalid,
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
            backends: Vec::new(),
            extra_backends: Vec::new(),
            agent_proxy: AgentProxySettings::default(),
            proof_delivery: None,
            instance_flavor: InstanceFlavor::Business,
            instance_flavor_explicit: false,
            cert_key_ui_enabled: None,
            instance_flavor_env_invalid: false,
            cert_key_ui_env_invalid: false,
        };
        settings.apply_flavor_env();
        settings
    }

    fn apply_flavor_env(&mut self) {
        // Fail closed on invalid values (tracked and surfaced as
        // `StartupError::Key` at startup) instead of silently falling back.
        match std::env::var("VAELGUARD_INSTANCE_FLAVOR") {
            Ok(val) if !val.trim().is_empty() => match InstanceFlavor::parse(val.trim()) {
                Ok(flavor) => {
                    self.instance_flavor = flavor;
                    self.instance_flavor_explicit = true;
                }
                Err(_) => self.instance_flavor_env_invalid = true,
            },
            Ok(_) | Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                self.instance_flavor_env_invalid = true;
            }
        }
        match std::env::var("VAELGUARD_CERT_KEY_UI_ENABLED") {
            Ok(val) if !val.trim().is_empty() => match val.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => self.cert_key_ui_enabled = Some(true),
                "false" | "0" => self.cert_key_ui_enabled = Some(false),
                _ => self.cert_key_ui_env_invalid = true,
            },
            Ok(_) | Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                self.cert_key_ui_env_invalid = true;
            }
        }
    }

    /// Whether `VAELGUARD_INSTANCE_FLAVOR` was present but invalid.
    #[must_use]
    pub(crate) const fn instance_flavor_env_invalid(&self) -> bool {
        self.instance_flavor_env_invalid
    }

    /// Whether `VAELGUARD_CERT_KEY_UI_ENABLED` was present but invalid.
    #[must_use]
    pub(crate) const fn cert_key_ui_env_invalid(&self) -> bool {
        self.cert_key_ui_env_invalid
    }

    /// Apply non-secret configuration loaded via `neotales-config` ([`ServerConfig`]).
    #[must_use]
    pub fn with_server_config(mut self, cfg: ServerConfig) -> Self {
        self.auth = cfg.auth;
        self.allowed_hosts = cfg.allowed_hosts;
        self.allowed_origins = cfg.allowed_origins;
        self.cookie_secure = cfg.cookie_secure || cfg.tls.enabled;
        self.litestream_managed = cfg.litestream_managed;
        self.trusted_proxies = cfg.trusted_proxies;
        self.rate_limits = cfg.rate_limits;
        self.alerts = cfg.alerts;
        self.auto_lock_secs = cfg.auto_lock_secs;
        self.backends = cfg.backends;
        self.agent_proxy = cfg.agent_proxy;
        self.instance_flavor = cfg.instance_flavor;
        self.instance_flavor_explicit = cfg.instance_flavor_explicit
            || !matches!(cfg.instance_flavor, InstanceFlavor::Business);
        self.cert_key_ui_enabled = cfg.cert_key_ui_enabled;
        self
    }

    /// Set the single-instance flavor explicitly (conflicts with a persisted scope fail closed).
    #[must_use]
    pub const fn with_instance_flavor(mut self, flavor: InstanceFlavor) -> Self {
        self.instance_flavor = flavor;
        self.instance_flavor_explicit = true;
        self.instance_flavor_env_invalid = false;
        self
    }

    /// Set Certs/Keys UI visibility explicitly.
    #[must_use]
    pub const fn with_cert_key_ui_enabled(mut self, enabled: bool) -> Self {
        self.cert_key_ui_enabled = Some(enabled);
        self.cert_key_ui_env_invalid = false;
        self
    }

    /// Configured single-instance flavor (default `Business`).
    #[must_use]
    pub const fn instance_flavor(&self) -> InstanceFlavor {
        self.instance_flavor
    }

    /// Whether the flavor was explicitly configured (vs adoptable from the persisted scope).
    #[must_use]
    pub const fn instance_flavor_explicit(&self) -> bool {
        self.instance_flavor_explicit
    }

    /// Effective Certs/Keys UI visibility for `flavor` (explicit setting wins; else Business on).
    #[must_use]
    pub const fn cert_key_ui_enabled_for(&self, flavor: InstanceFlavor) -> bool {
        match self.cert_key_ui_enabled {
            Some(v) => v,
            None => matches!(flavor, InstanceFlavor::Business),
        }
    }

    /// Effective Certs/Keys UI visibility for the configured flavor.
    #[must_use]
    pub fn cert_key_ui_enabled(&self) -> bool {
        self.cert_key_ui_enabled_for(self.instance_flavor)
    }

    /// Configure accepted authentication providers.
    #[must_use]
    pub fn with_auth(mut self, auth: crate::config::AuthSettings) -> Self {
        self.auth = auth;
        self
    }

    /// Supply the confidential OAuth client secret; it is never part of non-secret config.
    /// An empty string is normalized to `None` (public-client mode).
    #[must_use]
    pub fn with_vaelspire_client_secret(mut self, secret: Zeroizing<String>) -> Self {
        self.vaelspire_client_secret = (!secret.is_empty()).then_some(secret);
        self.vaelspire_client_secret_invalid = false;
        self
    }

    pub(crate) const fn auth(&self) -> &crate::config::AuthSettings {
        &self.auth
    }

    pub(crate) fn vaelspire_client_secret(&self) -> Option<&Zeroizing<String>> {
        self.vaelspire_client_secret.as_ref()
    }

    pub(crate) const fn vaelspire_client_secret_invalid(&self) -> bool {
        self.vaelspire_client_secret_invalid
    }

    /// Configure outbound agent credential-injection HTTP proxy settings.
    #[must_use]
    pub fn with_agent_proxy(mut self, proxy: AgentProxySettings) -> Self {
        self.agent_proxy = proxy;
        self
    }

    /// Register an in-process external `vg://` secret backend adapter.
    #[must_use]
    pub fn with_external_backend(mut self, backend: Arc<dyn ExternalSecretBackend>) -> Self {
        self.extra_backends.push(backend);
        self
    }

    /// Configure an optional outbound proof/email delivery hook.
    #[must_use]
    pub fn with_proof_delivery(mut self, delivery: Arc<dyn ProofDelivery>) -> Self {
        self.proof_delivery = Some(SharedProofDelivery(delivery));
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

    /// Connect to PostgreSQL, MySQL, or MSSQL for `auth_*` (and default `vault_*`).
    #[must_use]
    pub fn with_database_url(mut self, url: impl Into<String>) -> Self {
        self.database_url = Some(Zeroizing::new(url.into()));
        self
    }

    /// Use a separate SQLite file for `vault_*` tables with SQLite auth (`VAELGUARD_VAULT_DB`).
    #[must_use]
    pub fn with_vault_database(mut self, path: impl Into<PathBuf>) -> Self {
        self.vault_database = Some(path.into());
        self
    }

    /// Use a separate PostgreSQL, MySQL, MariaDB, MSSQL, or libSQL vault URL.
    ///
    /// Corresponds to `VAELGUARD_VAULT_DATABASE_URL` and takes precedence over a SQLite
    /// vault path. D1 URLs are validated but require a Workers runtime, not this server.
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

    pub(crate) fn backends(&self) -> &[ExternalBackendSettings] {
        &self.backends
    }

    pub(crate) fn extra_backends(&self) -> &[Arc<dyn ExternalSecretBackend>] {
        &self.extra_backends
    }

    pub(crate) const fn agent_proxy(&self) -> &AgentProxySettings {
        &self.agent_proxy
    }

    /// Optional configured proof/email delivery sink.
    #[must_use]
    pub fn proof_delivery(&self) -> Option<&SharedProofDelivery> {
        self.proof_delivery.as_ref()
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

/// Read the bootstrap administrator from the environment.
pub(super) fn admin_from_env() -> Result<Admin, StartupError> {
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
pub(super) fn key_path(database: &Path) -> PathBuf {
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
