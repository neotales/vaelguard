//! Operator-controlled remote mount registry.
use crate::{backends::BackendSummaryDto, config::ExternalBackendSettings};
use std::{collections::BTreeMap, sync::Arc};
use vaelguard_remote::kdbx_store::{DiskKdbxStorage, ObjectKdbxStorage};
use vaelguard_remote::object_store::{
    HttpBearerObjectStore, MemoryObjectStore, ObjectStore, S3SigV4ObjectStore,
};
use vaelguard_remote::{
    KdbxRemoteStore, MemoryRemoteStore, NeotalesVaultsRemote, ProviderSettings, RemoteStore,
};

/// A configured mount. Database KDBX gets a scope/KEK-specific handle per request.
pub struct RemoteMount {
    /// Non-secret mount settings.
    pub settings: ExternalBackendSettings,
    /// Shared driver; absent only for DB-backed KDBX.
    pub store: Option<Arc<dyn RemoteStore>>,
}

/// Explicit remote allowlist. Never accepts an upstream endpoint from a request.
#[derive(Default)]
pub struct RemoteRegistry {
    mounts: BTreeMap<String, RemoteMount>,
}

impl RemoteRegistry {
    /// Construct mounts without reading secret environment values.
    ///
    /// # Errors
    /// Invalid configuration, duplicate mounts, unsupported object provider.
    #[allow(clippy::too_many_lines)]
    pub fn from_settings(
        settings: &[ExternalBackendSettings],
        scope_id: Option<vaelguard_core::Id>,
    ) -> Result<Self, &'static str> {
        let mut registry = Self::default();
        for cfg in settings {
            if vaelguard_core::VaultSlug::parse(&cfg.name).is_err()
                || registry.mounts.contains_key(&cfg.name)
            {
                return Err("invalid remote mount");
            }
            let required = |value: &Option<String>| {
                value
                    .clone()
                    .filter(|v| !v.is_empty())
                    .ok_or("missing remote setting")
            };
            for raw in [&cfg.endpoint_url, &cfg.object_url].into_iter().flatten() {
                vaelguard_remote::object_store::validate_url(raw, cfg.allow_http_loopback)
                    .map_err(|_| "invalid remote endpoint")?;
            }
            let store: Option<Arc<dyn RemoteStore>> = match cfg.kind.as_str() {
                "memory" => Some(Arc::new(MemoryRemoteStore::default())),
                "http_json" => continue, // Existing read-only resolver adapter.
                "vault" | "aws" | "azure" | "gcp" | "infisical" => {
                    let endpoint = if cfg.kind == "aws" {
                        cfg.endpoint_url.clone().unwrap_or_default()
                    } else {
                        required(&cfg.endpoint_url)?
                    };
                    if cfg.kind != "aws" {
                        required(&cfg.credential_env)?;
                    }
                    if cfg.kind == "aws" {
                        required(&cfg.region)?;
                    }
                    if matches!(cfg.kind.as_str(), "gcp" | "infisical") {
                        required(&cfg.project)?;
                    }
                    if cfg.kind == "infisical" {
                        required(&cfg.namespace)?;
                    }
                    Some(Arc::new(NeotalesVaultsRemote::from_settings(
                        ProviderSettings {
                            name: cfg.name.clone(),
                            provider: cfg.kind.clone(),
                            endpoint,
                            credential_env: cfg.credential_env.clone(),
                            mount: cfg.mount.clone(),
                            namespace: cfg.namespace.clone(),
                            region: cfg.region.clone(),
                            project: cfg.project.clone(),
                            secret_path: cfg.secret_path.clone(),
                            allow_http_loopback: cfg.allow_http_loopback,
                            scope_id,
                        },
                    )))
                }
                "kdbx_disk" => Some(Arc::new(KdbxRemoteStore::new(Arc::new(
                    DiskKdbxStorage::new(
                        cfg.kdbx_path.clone().ok_or("missing kdbx path")?,
                        required(&cfg.credential_env)?,
                        cfg.keyfile_env.clone(),
                    ),
                )))),
                "kdbx_db" => {
                    if cfg.kdbx_path.is_some() || cfg.object_url.is_some() {
                        return Err("DB mount cannot have a path");
                    }
                    None
                }
                "kdbx_object" => {
                    let object: Arc<dyn ObjectStore> =
                        match cfg.provider.as_deref().unwrap_or("http_bearer") {
                            "memory" => Arc::new(MemoryObjectStore::default()),
                            "http_bearer" => Arc::new(
                                HttpBearerObjectStore::new(
                                    &required(&cfg.object_url)?,
                                    cfg.object_credential_env.clone(),
                                    cfg.allow_http_loopback,
                                )
                                .map_err(|_| "invalid object store")?,
                            ),
                            "s3" => Arc::new(
                                S3SigV4ObjectStore::new(
                                    &required(&cfg.object_url)?,
                                    required(&cfg.region)?,
                                    required(&cfg.access_key_env)?,
                                    required(&cfg.secret_key_env)?,
                                    cfg.session_token_env.clone(),
                                    cfg.allow_http_loopback,
                                )
                                .map_err(|_| "invalid S3 store")?,
                            ),
                            _ => return Err("invalid object provider"),
                        };
                    Some(Arc::new(KdbxRemoteStore::new(Arc::new(
                        ObjectKdbxStorage::new(
                            object,
                            cfg.mount.clone().unwrap_or_else(|| "vault.kdbx".into()),
                            required(&cfg.credential_env)?,
                            cfg.keyfile_env.clone(),
                        ),
                    ))))
                }
                _ => return Err("invalid remote kind"),
            };
            registry.mounts.insert(
                cfg.name.clone(),
                RemoteMount {
                    settings: cfg.clone(),
                    store,
                },
            );
        }
        Ok(registry)
    }

    /// Lookup by the canonical configured slug.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&RemoteMount> {
        self.mounts.get(name)
    }

    /// Non-secret discovery metadata.
    #[must_use]
    pub fn summaries(&self) -> Vec<BackendSummaryDto> {
        self.mounts
            .values()
            .map(|m| BackendSummaryDto {
                name: m.settings.name.clone(),
                kind: m.settings.kind.clone(),
                allow_writes: m.settings.allow_writes,
                provider: m
                    .settings
                    .provider
                    .clone()
                    .or_else(|| Some(m.settings.kind.clone())),
                supports_kdbx_blob: m.settings.kind == "kdbx_db",
            })
            .collect()
    }
}
