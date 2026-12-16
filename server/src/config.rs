//! Non-secret layered server configuration powered by `neotales-config`.
//!
//! Loads defaults -> optional TOML file (`VAELGUARD_CONFIG`) -> non-secret environment overlays,
//! validates the merged configuration fail-closed before binding, and NEVER stores secrets
//! (`VAELGUARD_AUTH_KEY`, `VAELGUARD_VAULT_KEK`, `VAELGUARD_ADMIN_PASSWORD`, database URLs with
//! credentials, or webhook signing secrets) inside `neotales-config` snapshots.

use std::net::SocketAddr;
use std::path::PathBuf;

use neotales_config::{Builder as ConfigBuilder, TomlFile};
use serde::{Deserialize, Serialize};

use vaelguard_core::InstanceFlavor;

use crate::proxy::TrustedProxySet;

/// Environment variable pointing to an optional non-secret TOML server configuration file.
pub const CONFIG_FILE_VARIABLE: &str = "VAELGUARD_CONFIG";

/// Environment variable optionally overriding the bind address (defaults to `127.0.0.1:8787`).
pub const LISTEN_ADDR_VARIABLE: &str = "VAELGUARD_LISTEN";

/// Identity providers accepted by the server.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// Builtin password, session and API-key authentication only.
    #[default]
    Standalone,
    /// Vaelspire bearer authentication only.
    Vaelspire,
    /// Both providers, with strictly separate credential channels.
    Hybrid,
}

impl AuthMode {
    /// Whether builtin identity routes and credentials are enabled.
    #[must_use]
    pub const fn standalone_enabled(self) -> bool {
        !matches!(self, Self::Vaelspire)
    }

    /// Whether external bearer credentials are enabled.
    #[must_use]
    pub const fn vaelspire_enabled(self) -> bool {
        !matches!(self, Self::Standalone)
    }
}

/// Non-secret external identity configuration. No client secret is needed by a resource server.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AuthSettings {
    /// Accepted identity providers (standalone by default).
    pub mode: AuthMode,
    /// Public Vaelspire base URL.
    pub vaelspire_url: Option<String>,
    /// Exact expected JWT issuer.
    pub vaelspire_issuer: Option<String>,
    /// Exact expected access-token audience.
    pub vaelspire_audience: Option<String>,
    /// Public OAuth client identifier advertised to clients.
    pub vaelspire_client_id: Option<String>,
    /// Optional browser OAuth callback URL.
    pub vaelspire_redirect_uri: Option<String>,
    /// Optional OAuth token endpoint override.
    pub vaelspire_token_url: Option<String>,
    /// Optional OAuth revocation endpoint override.
    pub vaelspire_revoke_url: Option<String>,
    /// Optional space-separated OAuth scopes (must include `openid`; defaults to `"openid email profile"`).
    pub vaelspire_scopes: Option<String>,
    /// Optional app scope; only global and `slug:role` roles are imported.
    pub vaelspire_app_slug: Option<String>,
    /// Override for `/.well-known/jwks.json`.
    pub vaelspire_jwks_url: Option<String>,
    /// Override for `/oauth2/userinfo`.
    pub vaelspire_userinfo_url: Option<String>,
    /// Optional `/forward-auth` endpoint, used for opaque/session bearer credentials.
    pub vaelspire_forward_auth_url: Option<String>,
    /// JWKS freshness lifetime, in seconds (1..=86400).
    pub vaelspire_jwks_cache_secs: u64,
    /// Explicit development opt-in for numeric loopback HTTP.
    pub vaelspire_allow_loopback_http: bool,
    /// Additional trusted HTTPS endpoint networks, empty by default.
    pub vaelspire_trusted_cidrs: Vec<String>,
    /// Exact external roles granting local administrator access (empty by default).
    pub vaelspire_admin_roles: Vec<String>,
    /// Exact external groups granting local administrator access (empty by default).
    pub vaelspire_admin_groups: Vec<String>,
    /// Trusted external tenant/org for administrator mappings. Unset disables admin mappings.
    pub vaelspire_admin_org: Option<String>,
}

impl std::fmt::Debug for AuthSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Even invalid operator input may contain credentials before validation runs.
        f.debug_struct("AuthSettings")
            .field("mode", &self.mode)
            .field("provider_configured", &self.vaelspire_url.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            mode: AuthMode::Standalone,
            vaelspire_url: None,
            vaelspire_issuer: None,
            vaelspire_audience: None,
            vaelspire_client_id: None,
            vaelspire_redirect_uri: None,
            vaelspire_token_url: None,
            vaelspire_revoke_url: None,
            vaelspire_scopes: None,
            vaelspire_app_slug: None,
            vaelspire_jwks_url: None,
            vaelspire_userinfo_url: None,
            vaelspire_forward_auth_url: None,
            vaelspire_jwks_cache_secs: 300,
            vaelspire_allow_loopback_http: false,
            vaelspire_trusted_cidrs: Vec::new(),
            vaelspire_admin_roles: Vec::new(),
            vaelspire_admin_groups: Vec::new(),
            vaelspire_admin_org: None,
        }
    }
}

impl AuthSettings {
    fn apply_env(&mut self) -> Result<(), String> {
        let mut value = serde_json::to_value(&*self).map_err(|_| "invalid auth settings")?;
        for (field, slot) in value.as_object_mut().ok_or("invalid auth settings")? {
            let name = if field == "mode" {
                "VAELGUARD_AUTH_MODE".to_owned()
            } else {
                format!("VAELGUARD_{}", field.to_ascii_uppercase())
            };
            let raw = match std::env::var(&name) {
                Ok(raw) => raw,
                Err(std::env::VarError::NotPresent) => continue,
                Err(_) => return Err(format!("{name} must be valid text")),
            };
            *slot = match field.as_str() {
                "vaelspire_trusted_cidrs" => {
                    if raw.trim_start().starts_with('[') {
                        serde_json::from_str(&raw).map_err(|_| format!("invalid {name}"))?
                    } else {
                        serde_json::to_value(
                            raw.split(',')
                                .map(str::trim)
                                .map(str::to_owned)
                                .collect::<Vec<_>>(),
                        )
                        .map_err(|_| format!("invalid {name}"))?
                    }
                }
                "vaelspire_jwks_cache_secs"
                | "vaelspire_allow_loopback_http"
                | "vaelspire_admin_roles"
                | "vaelspire_admin_groups" => {
                    serde_json::from_str(&raw).map_err(|_| format!("invalid {name}"))?
                }
                _ => serde_json::Value::String(raw),
            };
        }
        *self = serde_json::from_value(value).map_err(|_| "invalid auth environment settings")?;
        Ok(())
    }
}

/// GCRA HTTP rate-limit settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RateLimitSettings {
    /// Enable HTTP GCRA rate limiting (`true` by default).
    pub enabled: bool,
    /// Maximum requests per minute per client IP on auth/unlock endpoints (`30` default).
    pub auth_per_minute: u32,
    /// Maximum requests per minute per client IP on `/api/v1/**` (`300` default).
    pub api_per_minute: u32,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            auth_per_minute: 30,
            api_per_minute: 300,
        }
    }
}

/// Non-secret configuration for one outbound webhook alert sink.
///
/// The optional HMAC-SHA256 signing secret is referenced ONLY by environment variable name
/// (`signing_secret_env`) so secret material never enters `neotales-config` or config files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookSinkSettings {
    /// Logical sink name (e.g. `"siem-webhook"`).
    pub name: String,
    /// Target `https://` URL (or loopback `http://127.0.0.1:...` / `http://[::1]:...` for tests).
    pub url: String,
    /// Minimum alert severity (`"info"`, `"warn"`, `"error"`, `"critical"`).
    #[serde(default = "default_warn")]
    pub min_severity: String,
    /// Optional environment variable name holding the HMAC-SHA256 signing secret.
    #[serde(default)]
    pub signing_secret_env: Option<String>,
    /// Optional HTTP request timeout in seconds (`10` default).
    #[serde(default = "default_webhook_timeout")]
    pub timeout_secs: u64,
}

fn default_warn() -> String {
    "warn".to_owned()
}

const fn default_webhook_timeout() -> u64 {
    10
}

/// Multi-sink security alert routing settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AlertsSettings {
    /// Burst deduplication window in seconds (`60` default).
    pub dedupe_window_secs: u64,
    /// Minimum severity emitted to the built-in structured log sink (`"warn"` default).
    pub min_log_severity: String,
    /// Optional configured outbound webhook alert sinks.
    pub webhooks: Vec<WebhookSinkSettings>,
}

impl Default for AlertsSettings {
    fn default() -> Self {
        Self {
            dedupe_window_secs: 60,
            min_log_severity: "warn".to_owned(),
            webhooks: Vec::new(),
        }
    }
}

/// Optional native `rustls` TLS listener settings (pure Rust, zero OpenSSL).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TlsSettings {
    /// Enable native TLS on the listener (`false` by default).
    pub enabled: bool,
    /// Path to PEM certificate chain file (required when `enabled = true`).
    pub cert_path: Option<PathBuf>,
    /// Path to PEM private key file (required when `enabled = true`).
    pub key_path: Option<PathBuf>,
}

/// Structured logging settings (`tracing-subscriber`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LoggingSettings {
    /// Log format: `"pretty"` or `"json"`.
    pub format: String,
    /// Filter level directive (e.g. `"info"`, `"vaelguard_server=debug,warn"`).
    pub level: String,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            format: "pretty".to_owned(),
            level: "info".to_owned(),
        }
    }
}

/// Explicitly configured external secret backend behind `vg://` proxy/sync.
///
/// Only configured backends are reachable; requests can NEVER specify arbitrary network URLs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ExternalBackendSettings {
    /// Logical backend name referenced by vault mount/slug (`1..=64` `[a-z0-9-]`).
    pub name: String,
    /// Adapter kind (`"memory"` for testing, `"http_json"` for read-only/sync HTTPS secret APIs).
    pub kind: String,
    /// Optional base `https://` endpoint URL (loopback `http://` permitted only for tests).
    #[serde(default)]
    pub endpoint_url: Option<String>,
    /// Optional environment variable name carrying a bearer credential for this backend.
    #[serde(default)]
    pub auth_token_env: Option<String>,
    /// Whether write-through mutations are permitted (`false` = read-only by default).
    #[serde(default)]
    pub allow_writes: bool,
    /// Optional object provider (`memory`, `http_bearer`, or `s3`).
    pub provider: Option<String>,
    /// Vault KV mount or object key.
    pub mount: Option<String>,
    /// AWS region.
    pub region: Option<String>,
    /// GCP or Infisical project.
    pub project: Option<String>,
    /// Vault namespace or Infisical environment.
    pub namespace: Option<String>,
    /// Infisical path.
    pub secret_path: Option<String>,
    /// Configured object endpoint.
    pub object_url: Option<String>,
    /// Local KDBX file.
    pub kdbx_path: Option<PathBuf>,
    /// Password or provider bearer environment name.
    pub credential_env: Option<String>,
    /// Optional key-file bytes environment name.
    pub keyfile_env: Option<String>,
    /// Object bearer environment name, separate from KDBX password.
    pub object_credential_env: Option<String>,
    /// S3 access-key environment name.
    pub access_key_env: Option<String>,
    /// S3 secret-key environment name.
    pub secret_key_env: Option<String>,
    /// S3 temporary session-token environment name.
    pub session_token_env: Option<String>,
    /// Explicit numeric-loopback plaintext test flag; never deserialized.
    #[serde(skip)]
    pub allow_http_loopback: bool,
}

/// Outbound agent credential-injection HTTP proxy configuration (`POST /api/v1/agent/proxy`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AgentProxySettings {
    /// Whether the outbound credential-injection proxy is enabled (`false` by default).
    pub enabled: bool,
    /// Explicit allowlist of upstream target hostnames (lowercase DNS names, e.g. `"api.github.com"`).
    /// Fails closed when empty.
    pub allowed_hosts: Vec<String>,
    /// Per-request upstream timeout in seconds (`1..=60`).
    pub timeout_secs: u64,
    /// Maximum upstream response body bytes returned (`1..=4_194_304`).
    pub max_response_bytes: usize,
    /// Test-only escape hatch permitting loopback HTTP targets (MUST stay `false` in production).
    #[serde(skip)]
    pub allow_loopback_http_for_test: bool,
}

impl Default for AgentProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_hosts: Vec::new(),
            timeout_secs: 15,
            max_response_bytes: 1024 * 1024,
            allow_loopback_http_for_test: false,
        }
    }
}

const fn default_business_flavor() -> InstanceFlavor {
    InstanceFlavor::Business
}

/// Typed probe for detecting an explicitly configured `instance_flavor`
/// during TOML deserialization (no raw text scanning).
#[derive(Debug, Deserialize, Default)]
struct InstanceFlavorProbe {
    #[serde(default)]
    instance_flavor: Option<InstanceFlavor>,
}

/// Validated non-secret server configuration loaded from `neotales-config`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServerConfig {
    /// Authentication mode and external identity settings.
    pub auth: AuthSettings,
    /// Socket address to bind (`"127.0.0.1:8787"` safe loopback default).
    pub listen_addr: String,
    /// Accepted `Host` header values (host:port).
    pub allowed_hosts: Vec<String>,
    /// Exact accepted `Origin` header values for browser requests.
    pub allowed_origins: Vec<String>,
    /// Trusted reverse-proxy IP/CIDR blocks (`[]` by default — proxy headers ignored).
    pub trusted_proxies: Vec<String>,
    /// Enforce `Secure` + `__Host-` cookie attributes (`false` for loopback HTTP, `true` behind TLS).
    pub cookie_secure: bool,
    /// Enable Litestream-managed SQLite WAL checkpoints.
    pub litestream_managed: bool,
    /// Idle auto-lock timeout in seconds (`0` = disabled).
    pub auto_lock_secs: u64,
    /// GCRA rate-limiting configuration.
    pub rate_limits: RateLimitSettings,
    /// Alert routing configuration.
    pub alerts: AlertsSettings,
    /// Native `rustls` TLS listener settings.
    pub tls: TlsSettings,
    /// Structured logging settings.
    pub logging: LoggingSettings,
    /// Explicitly allowlisted external secret backends behind `vg://`.
    pub backends: Vec<ExternalBackendSettings>,
    /// Outbound agent credential-injection HTTP proxy configuration.
    pub agent_proxy: AgentProxySettings,
    /// Single-instance scope flavor (`user`, `family`, or `business`; default `business`).
    #[serde(default = "default_business_flavor")]
    pub instance_flavor: InstanceFlavor,
    /// Whether `instance_flavor` was explicitly configured (TOML/env/manual).
    #[serde(default, skip)]
    pub instance_flavor_explicit: bool,
    /// Certs/Keys UI visibility override (`None` = flavor default: business on, others off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_key_ui_enabled: Option<bool>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            auth: AuthSettings::default(),
            listen_addr: "127.0.0.1:8787".to_owned(),
            allowed_hosts: vec![
                "127.0.0.1:8787".to_owned(),
                "localhost:8787".to_owned(),
                "[::1]:8787".to_owned(),
            ],
            allowed_origins: vec![
                "http://127.0.0.1:8787".to_owned(),
                "http://localhost:8787".to_owned(),
                "http://[::1]:8787".to_owned(),
            ],
            trusted_proxies: Vec::new(),
            cookie_secure: false,
            litestream_managed: false,
            auto_lock_secs: 0,
            rate_limits: RateLimitSettings::default(),
            alerts: AlertsSettings::default(),
            tls: TlsSettings::default(),
            logging: LoggingSettings::default(),
            backends: Vec::new(),
            agent_proxy: AgentProxySettings::default(),
            instance_flavor: InstanceFlavor::Business,
            instance_flavor_explicit: false,
            cert_key_ui_enabled: None,
        }
    }
}

impl ServerConfig {
    /// Effective Certs/Keys UI visibility for this config's flavor.
    #[must_use]
    pub const fn cert_key_ui_enabled_effective(&self) -> bool {
        match self.cert_key_ui_enabled {
            Some(v) => v,
            None => matches!(self.instance_flavor, InstanceFlavor::Business),
        }
    }

    /// Load non-secret configuration from optional TOML (`VAELGUARD_CONFIG` or `path`) via
    /// `neotales-config`, applying safe non-secret environment overlays and validating fail-closed.
    ///
    /// # Errors
    /// Returns an error string if the TOML file cannot be parsed or validation fails.
    pub fn load(config_path: Option<&str>) -> Result<Self, String> {
        let mut builder = ConfigBuilder::new();
        let file_path = config_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var(CONFIG_FILE_VARIABLE)
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            });

        let mut cfg = if let Some(path) = file_path {
            builder = builder.toml_file("vaelguard-toml", TomlFile::new(path));
            let snapshot = builder
                .build()
                .map_err(|e| format!("failed to load VAELGUARD_CONFIG: {e}"))?;
            // Typed explicit-flavor detection mirroring the load below:
            // nested `[vaelguard]` table wins when present, else top level.
            let flavor_explicit_toml = match snapshot.get::<InstanceFlavorProbe>("vaelguard") {
                Ok(probe) => probe.instance_flavor.is_some(),
                Err(_) => snapshot
                    .load::<InstanceFlavorProbe>()
                    .is_ok_and(|probe| probe.instance_flavor.is_some()),
            };
            // Support either top-level keys or nested `[vaelguard]` table.
            let mut loaded = if let Ok(nested) = snapshot.get::<Self>("vaelguard") {
                nested
            } else {
                snapshot
                    .load::<Self>()
                    .map_err(|e| format!("invalid VAELGUARD_CONFIG schema: {e}"))?
            };
            if flavor_explicit_toml {
                loaded.instance_flavor_explicit = true;
            }
            loaded
        } else {
            Self::default()
        };

        // Non-secret env overlays
        if let Ok(listen) = std::env::var(LISTEN_ADDR_VARIABLE) {
            let trimmed = listen.trim();
            if !trimmed.is_empty() {
                trimmed.clone_into(&mut cfg.listen_addr);
            }
        }
        if let Ok(val) = std::env::var("VAELGUARD_AUTO_LOCK_SECS")
            && !val.trim().is_empty()
        {
            cfg.auto_lock_secs = val
                .trim()
                .parse::<u64>()
                .map_err(|_| "VAELGUARD_AUTO_LOCK_SECS must be an unsigned integer".to_owned())?;
        }

        if let Ok(val) = std::env::var("VAELGUARD_INSTANCE_FLAVOR")
            && !val.trim().is_empty()
        {
            cfg.instance_flavor = InstanceFlavor::parse(val.trim()).map_err(|_| {
                "VAELGUARD_INSTANCE_FLAVOR must be 'user', 'family', or 'business'".to_owned()
            })?;
            cfg.instance_flavor_explicit = true;
        }
        if let Ok(val) = std::env::var("VAELGUARD_CERT_KEY_UI_ENABLED")
            && !val.trim().is_empty()
        {
            cfg.cert_key_ui_enabled = Some(parse_bool_env(&val)?);
        }
        cfg.auth.apply_env()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse `listen_addr` into a [`SocketAddr`].
    ///
    /// # Errors
    /// Returns an error string if `listen_addr` is not a valid `ip:port` socket address.
    pub fn parsed_listen_addr(&self) -> Result<SocketAddr, String> {
        self.listen_addr
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid listen_addr '{}'", self.listen_addr))
    }

    /// Parse `trusted_proxies` into a validated [`TrustedProxySet`].
    ///
    /// # Errors
    /// Returns an error string if any CIDR entry is malformed.
    pub fn parsed_trusted_proxies(&self) -> Result<TrustedProxySet, String> {
        TrustedProxySet::parse_list(&self.trusted_proxies).map_err(ToOwned::to_owned)
    }

    /// Fail-closed validation of the complete merged configuration before binding or booting.
    ///
    /// # Errors
    /// Returns a static/sanitized error description (never leaking secrets) on invalid settings.
    pub fn validate(&self) -> Result<(), String> {
        crate::auth::vaelspire::validate_settings(&self.auth).map_err(str::to_owned)?;
        let _ = self.parsed_listen_addr()?;
        let _ = self.parsed_trusted_proxies()?;

        if self.rate_limits.enabled
            && (self.rate_limits.auth_per_minute == 0 || self.rate_limits.api_per_minute == 0)
        {
            return Err("rate_limits per-minute values must be > 0 when enabled".to_owned());
        }

        if self.tls.enabled {
            let cert =
                self.tls.cert_path.as_ref().ok_or_else(|| {
                    "tls.cert_path is required when tls.enabled = true".to_owned()
                })?;
            let key = self
                .tls
                .key_path
                .as_ref()
                .ok_or_else(|| "tls.key_path is required when tls.enabled = true".to_owned())?;
            if !cert.is_file() {
                return Err("tls.cert_path does not exist or is not a regular file".to_owned());
            }
            if !key.is_file() {
                return Err("tls.key_path does not exist or is not a regular file".to_owned());
            }
        }

        if !matches!(self.logging.format.as_str(), "pretty" | "json") {
            return Err("logging.format must be 'pretty' or 'json'".to_owned());
        }

        for wh in &self.alerts.webhooks {
            validate_outbound_url(&wh.url, "webhook url")?;
            if let Some(env_name) = &wh.signing_secret_env
                && !valid_env_var_name(env_name)
            {
                return Err("webhook signing_secret_env must be a valid env var name".to_owned());
            }
        }

        for backend in &self.backends {
            if vaelguard_core::VaultSlug::parse(&backend.name).is_err() {
                return Err("external backend name must be a valid lowercase slug".to_owned());
            }
            if !matches!(
                backend.kind.as_str(),
                "memory"
                    | "http_json"
                    | "vault"
                    | "aws"
                    | "azure"
                    | "gcp"
                    | "infisical"
                    | "kdbx_disk"
                    | "kdbx_db"
                    | "kdbx_object"
            ) {
                return Err("invalid external backend kind".to_owned());
            }
            for url in [&backend.endpoint_url, &backend.object_url]
                .into_iter()
                .flatten()
            {
                validate_outbound_url(url, "backend endpoint")?;
                vaelguard_remote::object_store::validate_url(url, backend.allow_http_loopback)
                    .map_err(|_| "invalid backend endpoint")?;
            }
            for name in [
                &backend.auth_token_env,
                &backend.credential_env,
                &backend.keyfile_env,
                &backend.object_credential_env,
                &backend.access_key_env,
                &backend.secret_key_env,
                &backend.session_token_env,
            ]
            .into_iter()
            .flatten()
            {
                if !valid_env_var_name(name) {
                    return Err("invalid backend credential environment name".into());
                }
            }
        }

        Ok(())
    }
}

fn parse_bool_env(val: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err("VAELGUARD_CERT_KEY_UI_ENABLED must be 'true' or 'false'".to_owned()),
    }
}

/// Validate an outbound HTTPS URL (allowing plaintext `http://` ONLY on loopback for local testing).
///
/// # Errors
/// Returns an error description if the URL scheme, host, or credentials are disallowed.
pub fn validate_outbound_url(raw: &str, label: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed).map_err(|_| format!("invalid {label}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{label} must not embed userinfo credentials"));
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_none() {
                return Err(format!("{label} missing host"));
            }
            Ok(())
        }
        "http" => {
            let is_loopback = matches!(
                parsed.host_str(),
                Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
            );
            if !is_loopback {
                return Err(format!("{label} must use https:// for non-loopback hosts"));
            }
            Ok(())
        }
        _ => Err(format!("{label} must use https://")),
    }
}

fn valid_env_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

#[cfg(test)]
mod tests {

    fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
        #[cfg(target_os = "macos")]
        {
            tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
        }
        #[cfg(not(target_os = "macos"))]
        {
            tempfile::tempdir()
        }
    }

    use super::*;

    #[test]
    fn default_server_config_validates() {
        let cfg = ServerConfig::default();
        cfg.validate().expect("default config valid");
        assert_eq!(
            cfg.parsed_listen_addr().expect("listen addr"),
            "127.0.0.1:8787".parse::<SocketAddr>().expect("addr")
        );
    }

    #[test]
    fn loads_toml_config_and_rejects_bad_urls_or_missing_tls() {
        let dir = canonical_tempdir().expect("tempdir");
        let path = dir.path().join("vaelguard.toml");
        std::fs::write(
            &path,
            r#"
listen_addr = "127.0.0.1:9999"
trusted_proxies = ["127.0.0.1/32", "10.0.0.0/8"]
auto_lock_secs = 300

[rate_limits]
enabled = true
auth_per_minute = 20
api_per_minute = 200

[logging]
format = "json"
level = "info"
"#,
        )
        .expect("write toml");

        let cfg = ServerConfig::load(Some(path.to_str().expect("utf8"))).expect("load toml");
        assert_eq!(cfg.listen_addr, "127.0.0.1:9999");
        assert_eq!(cfg.auto_lock_secs, 300);
        assert_eq!(cfg.rate_limits.auth_per_minute, 20);
        assert_eq!(cfg.logging.format, "json");

        let mut bad_tls = cfg.clone();
        bad_tls.tls.enabled = true;
        assert!(bad_tls.validate().is_err());

        assert!(validate_outbound_url("http://example.com/hook", "webhook").is_err());
        assert!(validate_outbound_url("https://user:pass@example.com/hook", "webhook").is_err());
        assert!(validate_outbound_url("https://hooks.example.com/alert", "webhook").is_ok());
        assert!(validate_outbound_url("http://127.0.0.1:8080/alert", "webhook").is_ok());
    }
}
