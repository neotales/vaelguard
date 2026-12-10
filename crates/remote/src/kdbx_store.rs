//! KDBX entry operations over disk, database adapters, and opaque object transports.
use crate::{
    ItemMeta, KdbxBundle, KdbxCredentialsInput, KdbxEntry, KdbxImportError, MAX_OBJECT_BYTES,
    MAX_VALUE_BYTES, ObjectStore, RemoteError, RemoteKind, RemoteStore, SecretBytes, export_bytes,
    import_bytes, server_limits, validate_path,
};
use async_trait::async_trait;
use std::{path::PathBuf, sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// A storage snapshot and its credentials. Debug is deliberately unavailable.
pub struct KdbxSnapshot {
    /// KDBX ciphertext.
    pub bytes: Zeroizing<Vec<u8>>,
    /// Password and optional key file.
    pub credentials: KdbxCredentialsInput,
    /// Storage revision for compare-and-swap.
    pub version: u64,
    /// Optional process/file lock retained through the write.
    pub guard: Option<Box<dyn Send + Sync>>,
}

/// Persistence integration point. Database implementations supply an unlocked KEK.
#[async_trait]
pub trait KdbxStorage: Send + Sync {
    /// Load ciphertext and protected credentials.
    async fn load(&self) -> Result<KdbxSnapshot, RemoteError>;
    /// Save only the loaded revision.
    async fn save(
        &self,
        snapshot: KdbxSnapshot,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), RemoteError>;
}

fn error(e: KdbxImportError) -> RemoteError {
    match e {
        KdbxImportError::NotFound => RemoteError::NotFound,
        _ => RemoteError::Invalid,
    }
}

fn credentials(
    password_env: &str,
    keyfile_env: Option<&str>,
) -> Result<KdbxCredentialsInput, RemoteError> {
    let password = crate::factory::env_secret(password_env)?;
    let keyfile = keyfile_env.map(crate::factory::env_secret).transpose()?;
    Ok(KdbxCredentialsInput::new(
        Some(Zeroizing::new(password.as_bytes().to_vec())),
        keyfile.map(|s| Zeroizing::new(s.as_bytes().to_vec())),
    ))
}

/// Local file persistence using an adjacent lock file and atomic 0600 replacement.
pub struct DiskKdbxStorage {
    path: PathBuf,
    password_env: String,
    keyfile_env: Option<String>,
}
impl DiskKdbxStorage {
    /// Credentials are resolved only when opening the database.
    #[must_use]
    pub fn new(path: PathBuf, password_env: String, keyfile_env: Option<String>) -> Self {
        Self {
            path,
            password_env,
            keyfile_env,
        }
    }
}
#[async_trait]
impl KdbxStorage for DiskKdbxStorage {
    async fn load(&self) -> Result<KdbxSnapshot, RemoteError> {
        let path = self.path.clone();
        let creds = credentials(&self.password_env, self.keyfile_env.as_deref())?;
        tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let lock = options
                .open(path.with_extension("kdbx.lock"))
                .map_err(|_| RemoteError::Unavailable)?;
            lock.try_lock().map_err(|_| RemoteError::Conflict)?;
            let file = std::fs::File::open(&path).map_err(|_| RemoteError::NotFound)?;
            let mut bytes = Zeroizing::new(Vec::new());
            file.take(MAX_OBJECT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| RemoteError::Unavailable)?;
            if bytes.len() > MAX_OBJECT_BYTES {
                return Err(RemoteError::Invalid);
            }
            Ok(KdbxSnapshot {
                bytes,
                credentials: creds,
                version: 0,
                guard: Some(Box::new(lock)),
            })
        })
        .await
        .map_err(|_| RemoteError::Unavailable)?
    }
    async fn save(
        &self,
        snapshot: KdbxSnapshot,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), RemoteError> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(RemoteError::Invalid);
        }
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let _snapshot = snapshot; // Retain the OS lock through persist and directory sync.
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            let mut tmp =
                tempfile::NamedTempFile::new_in(parent).map_err(|_| RemoteError::Unavailable)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tmp.as_file()
                    .set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|_| RemoteError::Unavailable)?;
            }
            tmp.write_all(&bytes)
                .map_err(|_| RemoteError::Unavailable)?;
            tmp.as_file()
                .sync_all()
                .map_err(|_| RemoteError::Unavailable)?;
            tmp.persist(&path).map_err(|_| RemoteError::Unavailable)?;
            #[cfg(unix)]
            std::fs::File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(|_| RemoteError::Unavailable)?;
            Ok(())
        })
        .await
        .map_err(|_| RemoteError::Unavailable)?
    }
}

/// KDBX persistence on a configured opaque object.
pub struct ObjectKdbxStorage {
    store: Arc<dyn ObjectStore>,
    key: String,
    password_env: String,
    keyfile_env: Option<String>,
}
impl ObjectKdbxStorage {
    /// The key is server-side configuration, never an upstream URL from a request.
    #[must_use]
    pub fn new(
        store: Arc<dyn ObjectStore>,
        key: String,
        password_env: String,
        keyfile_env: Option<String>,
    ) -> Self {
        Self {
            store,
            key,
            password_env,
            keyfile_env,
        }
    }
}
#[async_trait]
impl KdbxStorage for ObjectKdbxStorage {
    async fn load(&self) -> Result<KdbxSnapshot, RemoteError> {
        Ok(KdbxSnapshot {
            bytes: self.store.get(&self.key).await?,
            credentials: credentials(&self.password_env, self.keyfile_env.as_deref())?,
            version: 0,
            guard: None,
        })
    }
    async fn save(
        &self,
        _snapshot: KdbxSnapshot,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), RemoteError> {
        self.store.put(&self.key, bytes).await
    }
}

/// One mounted KDBX document, without a second entry database.
pub struct KdbxRemoteStore {
    storage: Arc<dyn KdbxStorage>,
    gate: Arc<tokio::sync::Mutex<()>>,
}
impl KdbxRemoteStore {
    /// Wrap disk, object, or server-provided sealed database storage.
    #[must_use]
    pub fn new(storage: Arc<dyn KdbxStorage>) -> Self {
        Self {
            storage,
            gate: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    async fn operation<T: Send + 'static>(
        &self,
        write: bool,
        f: impl FnOnce(&mut KdbxBundle) -> Result<T, RemoteError> + Send + 'static,
    ) -> Result<T, RemoteError> {
        let gate = self.gate.clone();
        let storage = self.storage.clone();
        tokio::time::timeout(Duration::from_secs(30), async move {
            let guard = gate.lock_owned().await;
            let snapshot = storage.load().await?;
            let (snapshot, result, bytes, _guard) = tokio::task::spawn_blocking(move || {
                let mut bundle =
                    import_bytes(&snapshot.bytes, &snapshot.credentials, &server_limits())
                        .map_err(error)?;
                let result = f(&mut bundle)?;
                let bytes = if write {
                    Some(Zeroizing::new(
                        export_bytes(&bundle, &snapshot.credentials).map_err(error)?,
                    ))
                } else {
                    None
                };
                Ok::<_, RemoteError>((snapshot, result, bytes, guard))
            })
            .await
            .map_err(|_| RemoteError::Unavailable)??;
            if let Some(bytes) = bytes {
                storage.save(snapshot, bytes).await?;
            }
            Ok(result)
        })
        .await
        .map_err(|_| RemoteError::Unavailable)?
    }
}

// All KDBX entries are addressed as secret resources, independent of inferred
// login/note content: policy kinds cannot change as a side effect of a write.
fn secret_kind(kind: RemoteKind) -> Result<(), RemoteError> {
    if kind != RemoteKind::Secret {
        return Err(RemoteError::Invalid);
    }
    Ok(())
}

// Keep the old slot present until upsert. Removing first would make a
// duplicate-title UUID-suffixed canonical path impossible to address on write.
fn copy_entry(entry: &KdbxEntry) -> KdbxEntry {
    KdbxEntry {
        id: entry.id,
        title: entry.title.clone(),
        username: entry.username.clone(),
        password: entry
            .password
            .as_ref()
            .map(|p| SecretBytes::from_slice(p.expose())),
        url: entry.url.clone(),
        notes: entry
            .notes
            .as_ref()
            .map(|n| crate::SecretText::new(n.as_str())),
        otp: entry.otp.as_ref().map(|o| crate::KdbxOtp {
            kind: o.kind,
            algorithm: o.algorithm,
            digits: o.digits,
            period: o.period,
            counter: o.counter,
            account: o.account.clone(),
            issuer: o.issuer.clone(),
            uri: crate::SecretText::new(o.uri.as_str()),
        }),
        custom_fields: entry
            .custom_fields
            .iter()
            .map(|f| crate::KdbxCustomField {
                key: f.key.clone(),
                value: match &f.value {
                    crate::KdbxFieldValue::Text(t) => {
                        crate::KdbxFieldValue::Text(crate::SecretText::new(t.as_str()))
                    }
                    crate::KdbxFieldValue::Bytes(b) => {
                        crate::KdbxFieldValue::Bytes(SecretBytes::from_slice(b.expose()))
                    }
                },
            })
            .collect(),
        tags: entry.tags.clone(),
        expires_unix: entry.expires_unix,
        attachments: entry
            .attachments
            .iter()
            .map(|a| crate::KdbxAttachment {
                name: a.name.clone(),
                bytes: SecretBytes::from_slice(a.bytes.expose()),
            })
            .collect(),
    }
}
#[async_trait]
impl RemoteStore for KdbxRemoteStore {
    async fn list_items(
        &self,
        kind: RemoteKind,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<ItemMeta>, RemoteError> {
        secret_kind(kind)?;
        if !prefix.is_empty() {
            validate_path(prefix)?;
        }
        let prefix = prefix.to_owned();
        self.operation(false, move |b| {
            Ok(b.list()
                .into_iter()
                .filter(|m| m.path.starts_with(&prefix) && validate_path(&m.path).is_ok())
                .take(limit.min(500))
                .map(|m| ItemMeta {
                    id: m.path.clone(),
                    path: m.path,
                    kind,
                })
                .collect())
        })
        .await
    }
    async fn get_meta(&self, kind: RemoteKind, path: &str) -> Result<ItemMeta, RemoteError> {
        secret_kind(kind)?;
        validate_path(path)?;
        let path = path.to_owned();
        self.operation(false, move |b| {
            b.list()
                .into_iter()
                .find(|m| m.path == path)
                .ok_or(RemoteError::NotFound)?;
            Ok(ItemMeta {
                id: path.clone(),
                path,
                kind,
            })
        })
        .await
    }
    async fn reveal(&self, kind: RemoteKind, path: &str) -> Result<Zeroizing<String>, RemoteError> {
        secret_kind(kind)?;
        validate_path(path)?;
        let path = path.to_owned();
        self.operation(false, move |b| {
            let e = b.get(&path).map_err(error)?;
            let value = e
                .password_text()
                .or_else(|| e.notes.as_ref().map(crate::SecretText::as_str))
                .ok_or(RemoteError::NotFound)?;
            if value.len() > MAX_VALUE_BYTES {
                return Err(RemoteError::Invalid);
            }
            Ok(Zeroizing::new(value.to_owned()))
        })
        .await
    }
    async fn write(
        &self,
        kind: RemoteKind,
        path: &str,
        value: Zeroizing<String>,
    ) -> Result<(), RemoteError> {
        secret_kind(kind)?;
        validate_path(path)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(RemoteError::Invalid);
        }
        let path = path.to_owned();
        self.operation(true, move |b| {
            let mut entry = match b.get(&path) {
                Ok(e) => copy_entry(e),
                Err(KdbxImportError::NotFound) => {
                    let mut entry = KdbxEntry::new("entry");
                    entry.id = *vaelguard_core::Id::now_v7().as_bytes();
                    entry
                }
                Err(e) => return Err(error(e)),
            };
            entry.password = Some(SecretBytes::from_slice(value.as_bytes()));
            b.upsert(&path, entry).map_err(error)
        })
        .await
    }
    async fn delete(&self, kind: RemoteKind, path: &str) -> Result<(), RemoteError> {
        secret_kind(kind)?;
        validate_path(path)?;
        let path = path.to_owned();
        self.operation(true, move |b| b.remove(&path).map(|_| ()).map_err(error))
            .await
    }
}
