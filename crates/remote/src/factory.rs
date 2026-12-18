//! Provider construction using environment credentials at dispatch time.
//!
//! The server's Mark 2 `vk://~<mount>/<key>[#<selector>]` mount address is
//! translated to the nv resource tuple `(vault, ResourceKind, name)` through
//! the typed Client methods below. Selectors other than the primary value
//! fail closed as unsupported for these flat external adapters.
//! Do not reparse a nested path as a textual `nv://` URI: upstream interprets
//! its fourth URI component as a version, not as another name segment.
use crate::{
    Id, ItemMeta, MAX_VALUE_BYTES, MountSlug, ROOT_UUID, RemoteError, RemoteKind,
    RemoteSelectorCapabilities, RemoteStore, path_matches_prefix, validate_path,
};
use async_trait::async_trait;
use neotales_vaults::{Client, GetOptions, RemoveOptions, SecretValue};
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// Non-secret provider configuration. Credentials are environment names only.
#[derive(Debug, Clone, Default)]
pub struct ProviderSettings {
    /// Configured vk mount, also the internal nv vault name.
    pub name: String,
    /// vault, aws, azure, gcp, or infisical.
    pub provider: String,
    /// Operator-controlled endpoint.
    pub endpoint: String,
    /// Token environment variable.
    pub credential_env: Option<String>,
    /// KV mount.
    pub mount: Option<String>,
    /// Namespace or Infisical environment.
    pub namespace: Option<String>,
    /// AWS region.
    pub region: Option<String>,
    /// GCP project or Infisical project id.
    pub project: Option<String>,
    /// Infisical path.
    pub secret_path: Option<String>,
    /// Explicit numeric-loopback HTTP test opt-in.
    pub allow_http_loopback: bool,
    /// Owning Mark 2 `scope_id` for this mount. `None` is legacy unscoped
    /// configuration; `Some(ROOT_UUID)` is rejected when a client is built.
    pub scope_id: Option<Id>,
}

pub(crate) fn env_secret(name: &str) -> Result<Zeroizing<String>, RemoteError> {
    let value = Zeroizing::new(std::env::var(name).map_err(|_| RemoteError::Unavailable)?);
    if value.is_empty() || value.len() > MAX_VALUE_BYTES {
        return Err(RemoteError::Unavailable);
    }
    Ok(value)
}

fn provider_error(e: neotales_vaults::Error) -> RemoteError {
    let kind = e.kind();
    drop(e);
    match kind {
        neotales_vaults::ErrorKind::NotFound => RemoteError::NotFound,
        neotales_vaults::ErrorKind::InvalidInput => RemoteError::Invalid,
        _ => RemoteError::Unavailable,
    }
}

impl ProviderSettings {
    /// This mount's Mark 2 slug (the `~<mount>` authority component).
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::Invalid`] when `name` is not a valid mount slug.
    pub fn mount_slug(&self) -> Result<MountSlug, RemoteError> {
        MountSlug::parse(&self.name).map_err(|_| RemoteError::Invalid)
    }

    fn client(&self) -> Result<Client, RemoteError> {
        if self.scope_id == Some(ROOT_UUID) {
            return Err(RemoteError::Invalid);
        }
        let token = || -> Result<SecretValue, RemoteError> {
            Ok(SecretValue::new(
                env_secret(
                    self.credential_env
                        .as_deref()
                        .ok_or(RemoteError::Unavailable)?,
                )?
                .as_bytes(),
            ))
        };
        let driver: Arc<dyn neotales_vaults::Driver> = match self.provider.as_str() {
            "vault" => Arc::new(
                neotales_vaults::vault::VaultDriver::new(neotales_vaults::vault::Config {
                    vault: self.name.clone(),
                    address: self.endpoint.clone(),
                    mount: self.mount.clone().unwrap_or_else(|| "secret".into()),
                    token: token()?,
                    namespace: self.namespace.clone(),
                    allow_http_loopback: self.allow_http_loopback,
                })
                .map_err(provider_error)?,
            ),
            "aws" => {
                // Environment credentials are resolved for each call, never stored in ServerConfig.
                let mut cfg = neotales_vaults::aws::Config::default_chain(
                    &self.name,
                    self.region.as_deref().ok_or(RemoteError::Invalid)?,
                );
                cfg.endpoint = (!self.endpoint.is_empty()).then(|| self.endpoint.clone());
                cfg.allow_http_loopback = self.allow_http_loopback;
                Arc::new(neotales_vaults::aws::AwsDriver::new(cfg).map_err(provider_error)?)
            }
            "azure" => {
                let mut cfg = neotales_vaults::azure::Config::with_token(
                    &self.name,
                    &self.endpoint,
                    token()?,
                    self.allow_http_loopback,
                );
                cfg.allow_http_loopback = self.allow_http_loopback;
                Arc::new(neotales_vaults::azure::AzureDriver::new(cfg).map_err(provider_error)?)
            }
            "gcp" => {
                let config = neotales_vaults::gcp::Config::new(
                    self.name.clone(),
                    self.project.clone().ok_or(RemoteError::Invalid)?,
                    token()?,
                )
                .with_endpoint(self.endpoint.clone())
                .with_allow_http_loopback(self.allow_http_loopback);
                Arc::new(neotales_vaults::gcp::GcpDriver::new(config).map_err(provider_error)?)
            }
            "infisical" => Arc::new(
                neotales_vaults::infisical::InfisicalDriver::new(
                    neotales_vaults::infisical::Config {
                        vault: self.name.clone(),
                        address: self.endpoint.clone(),
                        project_id: self.project.clone().ok_or(RemoteError::Invalid)?,
                        environment: self.namespace.clone().ok_or(RemoteError::Invalid)?,
                        secret_path: self.secret_path.clone().unwrap_or_else(|| "/".into()),
                        token: token()?,
                        allow_http_loopback: self.allow_http_loopback,
                    },
                )
                .map_err(provider_error)?,
            ),
            _ => return Err(RemoteError::Invalid),
        };
        Ok(Client::from_shared(driver))
    }
}

/// Blocking-client adapter. Construction itself performs no credential lookup.
pub struct NeotalesVaultsRemote {
    name: String,
    provider: String,
    factory: Arc<dyn Fn() -> Result<Client, RemoteError> + Send + Sync>,
    permits: Arc<tokio::sync::Semaphore>,
}

impl NeotalesVaultsRemote {
    /// Credentials are loaded from the environment inside each blocking operation.
    #[must_use]
    pub fn from_settings(settings: ProviderSettings) -> Self {
        Self {
            name: settings.name.clone(),
            provider: settings.provider.clone(),
            factory: Arc::new(move || settings.client()),
            permits: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
    /// Wrap an injected client for deterministic adapters. The provider
    /// name is empty because the injected driver is opaque.
    #[must_use]
    pub fn new(name: String, client: Client) -> Self {
        Self {
            name,
            provider: String::new(),
            factory: Arc::new(move || Ok(client.clone())),
            permits: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
    /// Configured provider id (`vault`, `aws`, `azure`, `gcp`, `infisical`),
    /// or empty for an injected client.
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }
    /// This mount's Mark 2 slug (the `~<mount>` authority component).
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::Invalid`] when the mount name is not a valid slug.
    pub fn mount_slug(&self) -> Result<MountSlug, RemoteError> {
        MountSlug::parse(&self.name).map_err(|_| RemoteError::Invalid)
    }
    async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(Client, String) -> Result<T, RemoteError> + Send + 'static,
    ) -> Result<T, RemoteError> {
        let factory = self.factory.clone();
        let name = self.name.clone();
        // Keep the permit in the blocking closure even after timeout; abandoned calls
        // cannot create an unbounded blocking queue.
        let permits = self.permits.clone();
        tokio::time::timeout(Duration::from_secs(10), async move {
            let permit = permits
                .acquire_owned()
                .await
                .map_err(|_| RemoteError::Unavailable)?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                f(factory()?, name)
            })
            .await
            .map_err(|_| RemoteError::Unavailable)?
        })
        .await
        .map_err(|_| RemoteError::Unavailable)?
    }
}

#[async_trait]
impl RemoteStore for NeotalesVaultsRemote {
    // External flat-KV adapters (vault/aws/azure/gcp/infisical) store one
    // value per name: only the primary value resolves. Every `#field`
    // beyond `#value`/`#password` and every `#attachment:<key>` fails
    // closed as `RemoteError::Unsupported` in the default `reveal_selector`
    // before any provider call is made.
    fn selector_capabilities(&self) -> RemoteSelectorCapabilities {
        RemoteSelectorCapabilities::external_value_only()
    }

    async fn list_items(
        &self,
        kind: RemoteKind,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<ItemMeta>, RemoteError> {
        if !prefix.is_empty() {
            validate_path(prefix)?;
        }
        let prefix = prefix.to_owned();
        self.call(move |client, vault| {
            let names = match kind {
                RemoteKind::Secret => client.list_secrets(&vault),
                RemoteKind::Cert => client.list_certificates(&vault),
                RemoteKind::Key => client.list_keys(&vault),
            }
            .map_err(provider_error)?;
            if names.iter().map(String::len).sum::<usize>() > MAX_VALUE_BYTES {
                return Err(RemoteError::Unavailable);
            }
            Ok(names
                .into_iter()
                .filter(|p| validate_path(p).is_ok() && path_matches_prefix(p, &prefix))
                .take(limit.min(500))
                .map(|path| ItemMeta::new(path.clone(), path, kind))
                .collect())
        })
        .await
    }
    async fn get_meta(&self, kind: RemoteKind, path: &str) -> Result<ItemMeta, RemoteError> {
        validate_path(path)?;
        self.list_items(kind, path, 500)
            .await?
            .into_iter()
            .find(|m| m.path == path)
            .ok_or(RemoteError::NotFound)
    }
    async fn reveal(&self, kind: RemoteKind, path: &str) -> Result<Zeroizing<String>, RemoteError> {
        validate_path(path)?;
        let path = path.to_owned();
        self.call(move |c, v| {
            let bytes = match kind {
                RemoteKind::Secret => Zeroizing::new(
                    c.get(&v, &path)
                        .map_err(provider_error)?
                        .value
                        .expose()
                        .to_vec(),
                ),
                RemoteKind::Cert => Zeroizing::new(
                    c.get_certificate(&v, &path, &GetOptions::default())
                        .map_err(provider_error)?
                        .value
                        .data,
                ),
                RemoteKind::Key => Zeroizing::new(
                    c.get_key(&v, &path, &GetOptions::default())
                        .map_err(provider_error)?
                        .value
                        .private_key
                        .ok_or(RemoteError::NotFound)?
                        .expose()
                        .to_vec(),
                ),
            };
            if bytes.len() > MAX_VALUE_BYTES {
                return Err(RemoteError::Unavailable);
            }
            Ok(Zeroizing::new(
                std::str::from_utf8(&bytes)
                    .map_err(|_| RemoteError::Invalid)?
                    .to_owned(),
            ))
        })
        .await
    }
    async fn write(
        &self,
        kind: RemoteKind,
        path: &str,
        value: Zeroizing<String>,
    ) -> Result<(), RemoteError> {
        validate_path(path)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(RemoteError::Invalid);
        }
        let path = path.to_owned();
        self.call(move |c, v| {
            let value = SecretValue::new(value.as_bytes());
            match kind {
                RemoteKind::Secret => c.set_secret_with(
                    &v,
                    &path,
                    &value,
                    &neotales_vaults::SetSecretOptions::default(),
                ),
                RemoteKind::Cert => c.set_certificate(
                    &v,
                    &path,
                    &neotales_vaults::Certificate {
                        data: value.expose().to_vec(),
                        content_type: None,
                    },
                ),
                RemoteKind::Key => c.set_key(
                    &v,
                    &path,
                    &neotales_vaults::Key {
                        id: path.clone(),
                        public_key: None,
                        private_key: Some(value),
                    },
                ),
            }
            .map_err(provider_error)?;
            Ok(())
        })
        .await
    }
    async fn delete(&self, kind: RemoteKind, path: &str) -> Result<(), RemoteError> {
        validate_path(path)?;
        let path = path.to_owned();
        self.call(move |c, v| {
            match kind {
                RemoteKind::Secret => c.remove_secret(&v, &path, &RemoveOptions::default()),
                RemoteKind::Cert => c.remove_certificate(&v, &path, &RemoveOptions::default()),
                RemoteKind::Key => c.remove_key(&v, &path, &RemoveOptions::default()),
            }
            .map_err(provider_error)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_gcp_endpoint_is_rejected() {
        let settings = ProviderSettings {
            name: "test".into(),
            provider: "gcp".into(),
            endpoint: String::new(),
            project: Some("test-project".into()),
            credential_env: Some("CARGO_PKG_NAME".into()),
            ..ProviderSettings::default()
        };
        assert!(matches!(settings.client(), Err(RemoteError::Invalid)));
    }
}
