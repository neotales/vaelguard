//! Explicit server-side `vg://` external secret backend adapter trait, registry, and
//! anti-confused-deputy resolver (`GET /api/v1/backends`, `POST /api/v1/vg/resolve`).
//!
//! Security invariants:
//! - Backends are configured ONLY from server-side [`crate::config::ExternalBackendSettings`] —
//!   clients can NEVER supply arbitrary upstream URLs or backend credentials.
//! - Canonical `vg://` URI parsing (`vaelguard_core::VgUri::parse`) and RBAC/scope
//!   authorization (`vault:reveal` + admin/vault grant check) run BEFORE any backend dispatch.
//! - [`HttpJsonBackend`] enforces HTTPS-only non-loopback validation, zero redirects, bounded
//!   response size, and holds bearer tokens inside [`Zeroizing`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use vaelguard_core::VaultSlug;
use zeroize::Zeroizing;

use crate::config::{ExternalBackendSettings, validate_outbound_url};

/// Errors produced by external secret backend resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    /// Requested secret path or field does not exist in the backend.
    NotFound,
    /// Backend is misconfigured or unreachable.
    Unavailable,
    /// Invalid secret path or backend name.
    Invalid,
}

/// Non-secret summary of a configured external backend returned by `GET /api/v1/backends`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendSummaryDto {
    /// Logical backend slug mounted under `vg://<name>/<path>`.
    pub name: String,
    /// Adapter kind (`"memory"`, `"http_json"`, or `"neotales_vaults"`).
    pub kind: String,
    /// Whether write-through mutations are enabled (`false` by default).
    pub allow_writes: bool,
}

/// Pluggable external secret backend mounted behind `vg://<backend_name>/<secret_path>`.
#[async_trait]
pub trait ExternalSecretBackend: Send + Sync {
    /// Canonical lowercase backend slug.
    fn name(&self) -> &str;
    /// Adapter kind identifier.
    fn kind(&self) -> &str;
    /// Whether write-through mutations are permitted.
    fn allow_writes(&self) -> bool {
        false
    }
    /// Resolve one secret (or specific field) from the external backend into [`Zeroizing`].
    async fn resolve(
        &self,
        path: &str,
        field: Option<&str>,
    ) -> Result<Zeroizing<String>, BackendError>;
}

/// In-memory [`ExternalSecretBackend`] for deterministic testing and local adapters.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    name: String,
    entries: BTreeMap<String, Zeroizing<String>>,
}

impl MemoryBackend {
    /// Create a new memory backend with logical `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            entries: BTreeMap::new(),
        }
    }

    /// Insert a secret value keyed by `"path"` or `"path#field"`.
    #[must_use]
    pub fn with_secret(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries
            .insert(key.into(), Zeroizing::new(value.into()));
        self
    }
}

#[async_trait]
impl ExternalSecretBackend for MemoryBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "memory"
    }

    async fn resolve(
        &self,
        path: &str,
        field: Option<&str>,
    ) -> Result<Zeroizing<String>, BackendError> {
        let lookup = match field {
            Some(f) => format!("{path}#{f}"),
            None => path.to_owned(),
        };
        self.entries
            .get(&lookup)
            .or_else(|| self.entries.get(path))
            .map(|v| Zeroizing::new(v.as_str().to_owned()))
            .ok_or(BackendError::NotFound)
    }
}

/// SSRF-hardened read-only HTTPS JSON adapter (`GET <endpoint>/<path>[?field=<f>]`).
pub struct HttpJsonBackend {
    name: String,
    endpoint_base: String,
    auth_token: Option<Zeroizing<String>>,
    client: reqwest::Client,
}

impl std::fmt::Debug for HttpJsonBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpJsonBackend")
            .field("name", &self.name)
            .field("endpoint_base", &self.endpoint_base)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[redacted]"),
            )
            .finish_non_exhaustive()
    }
}

impl HttpJsonBackend {
    /// Construct from validated [`ExternalBackendSettings`].
    ///
    /// # Errors
    /// Returns an error string if the endpoint URL or referenced bearer token env var is invalid.
    pub fn from_settings(cfg: &ExternalBackendSettings) -> Result<Self, String> {
        let raw_url = cfg
            .endpoint_url
            .as_deref()
            .ok_or_else(|| format!("backend '{}' requires endpoint_url", cfg.name))?;
        validate_outbound_url(raw_url, "backend endpoint_url")?;
        let auth_token = if let Some(env_name) = &cfg.auth_token_env {
            let val = Zeroizing::new(
                std::env::var(env_name)
                    .map_err(|_| format!("missing backend auth_token_env '{env_name}'"))?,
            );
            if val.is_empty() {
                return Err(format!("backend auth_token_env '{env_name}' is empty"));
            }
            Some(val)
        } else {
            None
        };
        // Workspace intentionally standardizes on the `ring` rustls provider (no OpenSSL / aws-lc-rs).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "failed to construct backend HTTP client".to_owned())?;
        Ok(Self {
            name: cfg.name.clone(),
            endpoint_base: raw_url.trim_end_matches('/').to_owned(),
            auth_token,
            client,
        })
    }
}

#[async_trait]
impl ExternalSecretBackend for HttpJsonBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "http_json"
    }

    async fn resolve(
        &self,
        path: &str,
        field: Option<&str>,
    ) -> Result<Zeroizing<String>, BackendError> {
        if path.is_empty() || path.contains("..") || path.contains('?') || path.contains('#') {
            return Err(BackendError::Invalid);
        }
        let mut target = format!("{}/{}", self.endpoint_base, path.trim_start_matches('/'));
        if let Some(f) = field {
            if f.is_empty()
                || f.chars()
                    .any(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            {
                return Err(BackendError::Invalid);
            }
            target.push_str("?field=");
            target.push_str(f);
        }
        let mut req = self.client.get(&target);
        if let Some(tok) = &self.auth_token {
            req = req.bearer_auth(tok.as_str());
        }
        let resp = req.send().await.map_err(|_| BackendError::Unavailable)?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(BackendError::NotFound);
        }
        if !resp.status().is_success() {
            return Err(BackendError::Unavailable);
        }
        let bytes = resp.bytes().await.map_err(|_| BackendError::Unavailable)?;
        if bytes.len() > 256 * 1024 {
            return Err(BackendError::Unavailable);
        }
        let parsed: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| BackendError::Unavailable)?;
        let value = parsed
            .get("value")
            .and_then(serde_json::Value::as_str)
            .ok_or(BackendError::NotFound)?;
        Ok(Zeroizing::new(value.to_owned()))
    }
}

/// Standalone adapter bridging any [`neotales_vaults::Client`] / [`neotales_vaults::Driver`]
/// into `vaelguard`'s server-side `vg://<name>/<path>` external backend registry.
///
/// Synchronous `neotales-vaults` reads execute on Tokio's blocking pool with a 10 s ceiling
/// and a 256 KiB payload bound, and provider errors are normalized into [`BackendError`] so
/// upstream diagnostics never leak to clients.
pub struct NeotalesVaultsBackend {
    name: String,
    vault_name: String,
    client: neotales_vaults::Client,
}

impl std::fmt::Debug for NeotalesVaultsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NeotalesVaultsBackend")
            .field("name", &self.name)
            .field("vault_name", &self.vault_name)
            .finish_non_exhaustive()
    }
}

impl NeotalesVaultsBackend {
    /// Wrap an existing [`neotales_vaults::Client`] under canonical `vg://<name>/...` slug.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        vault_name: impl Into<String>,
        client: neotales_vaults::Client,
    ) -> Self {
        Self {
            name: name.into(),
            vault_name: vault_name.into(),
            client,
        }
    }

    /// Wrap any [`neotales_vaults::Driver`] with default client settings.
    #[must_use]
    pub fn from_driver(
        name: impl Into<String>,
        vault_name: impl Into<String>,
        driver: impl neotales_vaults::Driver + 'static,
    ) -> Self {
        Self::new(name, vault_name, neotales_vaults::Client::new(driver))
    }

    /// Wrap a shared [`neotales_vaults::Driver`] with default client settings.
    #[must_use]
    pub fn from_shared_driver(
        name: impl Into<String>,
        vault_name: impl Into<String>,
        driver: Arc<dyn neotales_vaults::Driver>,
    ) -> Self {
        Self::new(
            name,
            vault_name,
            neotales_vaults::Client::from_shared(driver),
        )
    }
}

#[async_trait]
impl ExternalSecretBackend for NeotalesVaultsBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "neotales_vaults"
    }

    async fn resolve(
        &self,
        path: &str,
        field: Option<&str>,
    ) -> Result<Zeroizing<String>, BackendError> {
        if path.is_empty()
            || path.len() > 256
            || path.starts_with('/')
            || path.ends_with('/')
            || path.contains("..")
            || path.contains('?')
            || path.contains('#')
            || path.contains('\0')
        {
            return Err(BackendError::Invalid);
        }
        if let Some(f) = field
            && (f.is_empty()
                || f.len() > 128
                || f.chars()
                    .any(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.'))
        {
            return Err(BackendError::Invalid);
        }

        let client = self.client.clone();
        let vault_name = self.vault_name.clone();
        let owned_path = path.to_owned();
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || client.get(&vault_name, &owned_path)),
        )
        .await
        .map_err(|_| BackendError::Unavailable)?
        .map_err(|_| BackendError::Unavailable)?
        .map_err(|err| match err.kind {
            neotales_vaults::ErrorKind::NotFound => BackendError::NotFound,
            neotales_vaults::ErrorKind::InvalidInput => BackendError::Invalid,
            _ => BackendError::Unavailable,
        })?;

        let raw_bytes = response.value.expose();
        if raw_bytes.len() > 256 * 1024 {
            return Err(BackendError::Unavailable);
        }
        let raw_text = std::str::from_utf8(raw_bytes)
            .map(|s| Zeroizing::new(s.to_owned()))
            .map_err(|_| BackendError::Invalid)?;

        if let Some(f) = field {
            let parsed: serde_json::Value =
                serde_json::from_str(raw_text.as_str()).map_err(|_| BackendError::NotFound)?;
            let selected = parsed
                .as_object()
                .and_then(|obj| obj.get(f))
                .and_then(serde_json::Value::as_str)
                .ok_or(BackendError::NotFound)?;
            Ok(Zeroizing::new(selected.to_owned()))
        } else {
            Ok(raw_text)
        }
    }
}

/// Explicit server-side allowlist of external secret backends behind `vg://`.
#[derive(Clone, Default)]
pub struct BackendRegistry {
    backends: BTreeMap<String, Arc<dyn ExternalSecretBackend>>,
}

impl std::fmt::Debug for BackendRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.backends.keys().map(String::as_str).collect();
        f.debug_struct("BackendRegistry")
            .field("backends", &names)
            .finish()
    }
}

impl BackendRegistry {
    /// Construct a registry strictly from validated [`ExternalBackendSettings`].
    ///
    /// # Errors
    /// Returns an error string on duplicate names, invalid slugs, or invalid backend config.
    pub fn from_settings(configs: &[ExternalBackendSettings]) -> Result<Self, String> {
        let mut reg = Self::default();
        for cfg in configs {
            if VaultSlug::parse(&cfg.name).is_err() {
                return Err(format!("invalid backend slug '{}'", cfg.name));
            }
            if reg.backends.contains_key(&cfg.name) {
                return Err(format!("duplicate external backend '{}'", cfg.name));
            }
            let backend: Arc<dyn ExternalSecretBackend> = match cfg.kind.as_str() {
                "memory" => Arc::new(MemoryBackend::new(&cfg.name)),
                "http_json" => Arc::new(HttpJsonBackend::from_settings(cfg)?),
                other => return Err(format!("unsupported external backend kind '{other}'")),
            };
            reg.backends.insert(cfg.name.clone(), backend);
        }
        Ok(reg)
    }

    /// Register an in-process backend instance (e.g. [`MemoryBackend`] or [`NeotalesVaultsBackend`]).
    pub fn register(&mut self, backend: Arc<dyn ExternalSecretBackend>) {
        self.backends.insert(backend.name().to_owned(), backend);
    }

    /// Mount every vault registered in a [`neotales_vaults::Registry`] into this backend registry.
    ///
    /// Rejects invalid slugs or duplicate backend names so an external registry cannot silently
    /// shadow an already-configured backend.
    ///
    /// # Errors
    /// Returns an error string if any vault name is not a valid [`VaultSlug`] or collides with an
    /// existing backend.
    pub fn register_neotales_vaults(
        &mut self,
        registry: &neotales_vaults::Registry,
    ) -> Result<usize, String> {
        let names = registry.vault_names();
        for name in &names {
            if VaultSlug::parse(name).is_err() {
                return Err(format!("invalid neotales-vaults slug '{name}'"));
            }
            if self.backends.contains_key(*name) {
                return Err(format!("duplicate external backend '{name}'"));
            }
        }
        let mut count = 0usize;
        for name in names {
            let client = registry
                .client(name)
                .map_err(|_| format!("missing neotales-vaults client '{name}'"))?
                .clone();
            self.backends.insert(
                name.to_owned(),
                Arc::new(NeotalesVaultsBackend::new(name, name, client)),
            );
            count += 1;
        }
        Ok(count)
    }

    /// Look up an explicitly configured backend by canonical slug.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn ExternalSecretBackend>> {
        self.backends.get(name).cloned()
    }

    /// Return non-secret metadata for all configured external backends.
    #[must_use]
    pub fn summaries(&self) -> Vec<BackendSummaryDto> {
        self.backends
            .values()
            .map(|b| BackendSummaryDto {
                name: b.name().to_owned(),
                kind: b.kind().to_owned(),
                allow_writes: b.allow_writes(),
            })
            .collect()
    }
}
