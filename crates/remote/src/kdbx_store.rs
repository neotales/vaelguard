//! KDBX entry operations over disk, database adapters, and opaque object transports.
use crate::{
    AttachmentKey, CanonicalSelector, Id, ItemMeta, KdbxBundle, KdbxCredentialsInput, KdbxEntry,
    KdbxImportError, KdbxOtpKind, MAX_OBJECT_BYTES, MAX_VALUE_BYTES, ObjectStore, RemoteError,
    RemoteKind, RemoteSelectorCapabilities, RemoteStore, SecretBytes, SecretKey, VgSelector,
    decoded_path, export_bytes, import_bytes, path_matches_prefix, server_limits,
    validate_mark2_key, validate_path,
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
        KdbxImportError::Unsupported => RemoteError::Unsupported,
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
                protected: f.protected,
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
/// Canonicalize a Mark 2 selector for a KDBX mount, before any entry is
/// decrypted.
///
/// `None` and `#value` canonicalize to [`CanonicalSelector::Value`];
/// `#username`, `#url`, and `#notes` to their reserved targets;
/// `#attachment:<key>` to [`CanonicalSelector::Attachment`]; and any other
/// field to [`CanonicalSelector::CustomField`]. Ambiguous
/// entry-type-dependent template aliases (`password`, `private_key`, `key`,
/// `number`, `account`, `csv`, `pass`, `user`) fail closed with
/// [`RemoteError::Unsupported`]: the entry type cannot be authorized
/// before decrypting the KDBX entry, so no alias remapping may happen
/// after decryption either.
///
/// # Errors
///
/// Returns [`RemoteError::Unsupported`] for an ambiguous alias.
fn canonicalize_kdbx_selector(
    selector: Option<&VgSelector>,
) -> Result<CanonicalSelector, RemoteError> {
    match selector {
        None => Ok(CanonicalSelector::Value),
        Some(VgSelector::Attachment(key)) => Ok(CanonicalSelector::Attachment(key.clone())),
        Some(VgSelector::Field(field)) => match field.as_str() {
            "value" => Ok(CanonicalSelector::Value),
            "username" => Ok(CanonicalSelector::Username),
            "url" => Ok(CanonicalSelector::Url),
            "notes" => Ok(CanonicalSelector::Notes),
            "password" | "private_key" | "key" | "number" | "account" | "csv" | "pass" | "user" => {
                Err(RemoteError::Unsupported)
            }
            _ => Ok(CanonicalSelector::CustomField(field.clone())),
        },
    }
}

/// Resolve a canonical selector against one already-decrypted KDBX entry.
///
/// Dispatch is strict on the canonical target with zero hidden post-auth
/// alias remapping: `Value` reads the primary value, `Username`/`Url`/
/// `Notes` read their entry columns, `CustomField("totp" | "hotp")` reads
/// the parsed OTP URI of the matching kind, `CustomField(k)` reads the
/// custom field by exact (then normalized) key, and `Attachment(k)` reads
/// the attachment by exact name. Missing or empty fields fail closed with
/// [`RemoteError::NotFound`]; there is never an empty-string or
/// primary-value fallback.
///
/// # Errors
///
/// Returns [`RemoteError::NotFound`] when the requested field or
/// attachment is absent or empty on the entry.
pub fn resolve_kdbx_canonical(
    entry: &KdbxEntry,
    canonical: &CanonicalSelector,
) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    match canonical {
        CanonicalSelector::Value => primary_value(entry),
        CanonicalSelector::Username => text_value(&entry.username),
        CanonicalSelector::Url => text_value(&entry.url),
        CanonicalSelector::Notes => entry
            .notes
            .as_ref()
            .map_or(Err(RemoteError::NotFound), |notes| {
                text_value(notes.as_str())
            }),
        CanonicalSelector::CustomField(field) => match field.as_str() {
            "totp" => otp_value(entry, KdbxOtpKind::Totp),
            "hotp" => otp_value(entry, KdbxOtpKind::Hotp),
            _ => custom_value(entry, field.as_str()),
        },
        CanonicalSelector::Attachment(attachment) => entry
            .attachments
            .iter()
            .find(|item| item.name == attachment.as_str())
            .filter(|item| !item.bytes.is_empty())
            .map(|item| Zeroizing::new(item.bytes.expose().to_vec()))
            .ok_or(RemoteError::NotFound),
    }
}

/// Resolve a Mark 2 selector against one KDBX entry.
///
/// Canonicalizes `selector` first (see `canonicalize_kdbx_selector`), so
/// ambiguous entry-type-dependent aliases fail closed with
/// [`RemoteError::Unsupported`] and no post-auth alias remapping occurs.
///
/// # Errors
///
/// Returns [`RemoteError::Unsupported`] for an ambiguous alias and
/// [`RemoteError::NotFound`] when the requested field or attachment is
/// absent or empty on the entry.
pub fn resolve_kdbx_selector(
    entry: &KdbxEntry,
    selector: Option<&VgSelector>,
) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    let canonical = canonicalize_kdbx_selector(selector)?;
    resolve_kdbx_canonical(entry, &canonical)
}

fn primary_value(entry: &KdbxEntry) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    entry
        .password
        .as_ref()
        .filter(|password| !password.is_empty())
        .map(|password| Zeroizing::new(password.expose().to_vec()))
        .ok_or(RemoteError::NotFound)
}

fn text_value(text: &str) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    if text.is_empty() {
        Err(RemoteError::NotFound)
    } else {
        Ok(Zeroizing::new(text.as_bytes().to_vec()))
    }
}

fn custom_value(entry: &KdbxEntry, field_key: &str) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    let found = entry
        .custom_fields
        .iter()
        .find(|field| field.key == field_key)
        .or_else(|| {
            entry
                .custom_fields
                .iter()
                .find(|field| normalized_custom_key(&field.key) == field_key)
        });
    match found {
        Some(field) if !field.value.is_empty() => {
            Ok(Zeroizing::new(field.value.as_bytes().to_vec()))
        }
        _ => Err(RemoteError::NotFound),
    }
}

fn normalized_custom_key(key: &str) -> String {
    key.trim()
        .chars()
        .map(|c| match c {
            '-' | ' ' => '_',
            _ => c.to_ascii_lowercase(),
        })
        .collect()
}

fn otp_value(entry: &KdbxEntry, kind: KdbxOtpKind) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    entry
        .otp
        .as_ref()
        .filter(|otp| otp.kind == kind)
        .map(|otp| Zeroizing::new(otp.uri.as_str().as_bytes().to_vec()))
        .ok_or(RemoteError::NotFound)
}

/// Whether a canonical KDBX listing path may be shown.
///
/// Canonical paths percent-encode spaces and non-ASCII bytes, so the
/// strict [`validate_path`] check is applied to the decoded spelling as
/// well: entries whose decoded form is a structurally sound path (no
/// empty, `.`, or `..` segments and no controls) are listed instead of
/// being silently dropped. Truly malformed paths stay hidden.
fn kdbx_list_path_ok(path: &str) -> bool {
    if validate_path(path).is_ok() {
        return true;
    }
    let Some(decoded) = decoded_path(path) else {
        return false;
    };
    !decoded.is_empty()
        && decoded.len() <= 4096
        && decoded
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && !decoded.chars().any(char::is_control)
}

/// Build public metadata for one KDBX listing row, including its Mark 2
/// secret type and strict `key=value` tags.
fn kdbx_item_meta(meta: &crate::KdbxItemMeta) -> ItemMeta {
    let mut item = ItemMeta::new(meta.path.clone(), meta.path.clone(), RemoteKind::Secret);
    item.secret_type = Some(meta.secret_type.as_str().to_owned());
    item.tags = meta
        .mark2_tags
        .iter()
        .map(crate::KdbxMark2Tag::as_pair)
        .collect();
    item
}

#[async_trait]
impl RemoteStore for KdbxRemoteStore {
    fn selector_capabilities(&self) -> RemoteSelectorCapabilities {
        RemoteSelectorCapabilities::kdbx_full()
    }

    fn canonicalize_selector(
        &self,
        selector: Option<&VgSelector>,
    ) -> Result<CanonicalSelector, RemoteError> {
        canonicalize_kdbx_selector(selector)
    }

    async fn reveal_selector(
        &self,
        kind: RemoteKind,
        scope_id: Id,
        key: &SecretKey,
        selector: Option<&VgSelector>,
    ) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        let canonical = self.canonicalize_selector(selector)?;
        secret_kind(kind)?;
        validate_mark2_key(scope_id, key)?;
        let key_path = key.as_str().to_owned();
        self.operation(false, move |bundle| {
            let entry = bundle.get(&key_path).map_err(error)?;
            resolve_kdbx_canonical(entry, &canonical)
        })
        .await
    }

    async fn reveal_attachment(
        &self,
        scope_id: Id,
        key: &SecretKey,
        attachment: &AttachmentKey,
    ) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        self.reveal_selector(
            RemoteKind::Secret,
            scope_id,
            key,
            Some(&VgSelector::Attachment(attachment.clone())),
        )
        .await
    }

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
                .filter(|m| path_matches_prefix(&m.path, &prefix) && kdbx_list_path_ok(&m.path))
                .take(limit.min(500))
                .map(|m| kdbx_item_meta(&m))
                .collect())
        })
        .await
    }
    async fn get_meta(&self, kind: RemoteKind, path: &str) -> Result<ItemMeta, RemoteError> {
        secret_kind(kind)?;
        validate_path(path)?;
        let path = path.to_owned();
        self.operation(false, move |b| {
            let meta = b
                .list()
                .into_iter()
                .find(|m| m.path == path)
                .ok_or(RemoteError::NotFound)?;
            Ok(kdbx_item_meta(&meta))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn selector(raw: &str) -> VgSelector {
        VgSelector::parse(raw).expect("selector")
    }

    fn custom(key: &str, value: &str) -> crate::KdbxCustomField {
        crate::KdbxCustomField::new(
            key.to_owned(),
            crate::KdbxFieldValue::Text(crate::SecretText::new(value)),
        )
    }

    fn login_entry() -> KdbxEntry {
        let mut entry = KdbxEntry::new("db");
        entry.username = "ada".to_owned();
        entry.url = "https://db.example".to_owned();
        entry.password = Some(SecretBytes::from_slice(b"fixture-password"));
        entry.notes = Some(crate::SecretText::new("fixture-notes"));
        entry.custom_fields.push(custom("token", "fixture-token"));
        entry
            .custom_fields
            .push(custom("API Key", "fixture-api-key"));
        entry.otp = Some(crate::KdbxOtp {
            kind: KdbxOtpKind::Totp,
            algorithm: crate::KdbxOtpAlgorithm::Sha1,
            digits: 6,
            period: Some(30),
            counter: None,
            account: "Example:ada".to_owned(),
            issuer: Some("Example".to_owned()),
            uri: crate::SecretText::new("otpauth://totp/Example:ada?secret=FIXTURE&digits=6"),
        });
        entry.attachments.push(crate::KdbxAttachment {
            name: "note.txt".to_owned(),
            bytes: SecretBytes::from_slice(b"fixture-attachment"),
        });
        entry
    }

    fn resolve(entry: &KdbxEntry, raw: Option<&str>) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        resolve_kdbx_selector(entry, raw.map(selector).as_ref())
    }

    #[test]
    fn kdbx_selector_resolution_covers_mark2_fields() {
        let entry = login_entry();
        assert_eq!(
            resolve(&entry, None).expect("value").as_slice(),
            b"fixture-password"
        );
        assert_eq!(
            resolve(&entry, Some("value")).expect("value").as_slice(),
            b"fixture-password"
        );
        // #password is an ambiguous KDBX alias: it fails closed before
        // any entry-type-dependent remapping.
        assert_eq!(
            resolve(&entry, Some("password")),
            Err(RemoteError::Unsupported)
        );
        assert_eq!(
            resolve(&entry, Some("username"))
                .expect("username")
                .as_slice(),
            b"ada"
        );
        assert_eq!(
            resolve(&entry, Some("url")).expect("url").as_slice(),
            b"https://db.example"
        );
        assert_eq!(
            resolve(&entry, Some("notes")).expect("notes").as_slice(),
            b"fixture-notes"
        );
        assert_eq!(
            resolve(&entry, Some("token")).expect("custom").as_slice(),
            b"fixture-token"
        );
        // Normalized custom-field lookup: "API Key" resolves as #api_key.
        assert_eq!(
            resolve(&entry, Some("api_key"))
                .expect("normalized")
                .as_slice(),
            b"fixture-api-key"
        );
        assert!(
            resolve(&entry, Some("totp"))
                .expect("otp")
                .as_slice()
                .starts_with(b"otpauth://totp/")
        );
        assert_eq!(
            resolve(&entry, Some("attachment:note.txt"))
                .expect("attachment")
                .as_slice(),
            b"fixture-attachment"
        );
    }

    #[test]
    fn kdbx_selector_resolution_fails_closed_without_fallback() {
        let entry = login_entry();
        // Missing fields are NotFound, never "" or the primary value.
        assert_eq!(resolve(&entry, Some("hotp")), Err(RemoteError::NotFound));
        assert_eq!(resolve(&entry, Some("missing")), Err(RemoteError::NotFound));
        assert_eq!(
            resolve(&entry, Some("attachment:absent.bin")),
            Err(RemoteError::NotFound)
        );
        let mut sparse = KdbxEntry::new("sparse");
        sparse.notes = Some(crate::SecretText::new("only-notes"));
        // No primary value: legacy reveal would fall back to notes, the
        // Mark 2 resolution must not.
        assert_eq!(resolve(&sparse, None), Err(RemoteError::NotFound));
        assert_eq!(
            resolve(&sparse, Some("password")),
            Err(RemoteError::Unsupported)
        );
        assert_eq!(
            resolve(&sparse, Some("username")),
            Err(RemoteError::NotFound)
        );
    }

    #[test]
    fn kdbx_selector_resolution_rejects_ambiguous_template_aliases() {
        // Ambiguous entry-type-dependent aliases fail closed with
        // Unsupported, regardless of the (already decrypted) entry type:
        // the entry type cannot be authorized before decryption.
        let mut ssh = KdbxEntry::new("deploy");
        ssh.password = Some(SecretBytes::from_slice(
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n",
        ));
        ssh.custom_fields
            .push(custom("passphrase", "fixture-passphrase"));
        for alias in ["password", "private_key", "key", "pass", "user"] {
            assert_eq!(
                resolve(&ssh, Some(alias)),
                Err(RemoteError::Unsupported),
                "{alias}"
            );
        }
        // The unambiguous custom field itself still resolves.
        assert_eq!(
            resolve(&ssh, Some("passphrase"))
                .expect("passphrase")
                .as_slice(),
            b"fixture-passphrase"
        );
        assert!(
            resolve(&ssh, Some("value"))
                .expect("value")
                .as_slice()
                .starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        );

        let mut card = KdbxEntry::new("card");
        card.tags = vec!["type=credit_card".to_owned()];
        card.password = Some(SecretBytes::from_slice(b"4111111111111111"));
        card.custom_fields.push(custom("cvv", "123"));
        card.custom_fields.push(custom("exp", "2030-01"));
        for alias in ["csv", "number", "account"] {
            assert_eq!(
                resolve(&card, Some(alias)),
                Err(RemoteError::Unsupported),
                "{alias}"
            );
        }
        // Canonical custom fields resolve directly, with no alias step.
        assert_eq!(resolve(&card, Some("cvv")).expect("cvv").as_slice(), b"123");
        assert_eq!(
            resolve(&card, Some("value")).expect("value").as_slice(),
            b"4111111111111111"
        );
    }

    #[test]
    fn kdbx_canonicalize_selector_is_deterministic_fail_closed() {
        assert_eq!(
            canonicalize_kdbx_selector(None).expect("none"),
            CanonicalSelector::Value
        );
        for (raw, expected) in [
            ("value", CanonicalSelector::Value),
            ("username", CanonicalSelector::Username),
            ("url", CanonicalSelector::Url),
            ("notes", CanonicalSelector::Notes),
        ] {
            assert_eq!(
                canonicalize_kdbx_selector(Some(&selector(raw))).expect(raw),
                expected,
                "{raw}"
            );
        }
        assert_eq!(
            canonicalize_kdbx_selector(Some(&selector("attachment:note.txt")))
                .expect("attachment")
                .to_string(),
            "attachment:note.txt"
        );
        assert_eq!(
            canonicalize_kdbx_selector(Some(&selector("token"))).expect("custom"),
            CanonicalSelector::CustomField(crate::FieldKey::parse("token").expect("field key"))
        );
        for alias in [
            "password",
            "private_key",
            "key",
            "number",
            "account",
            "csv",
            "pass",
            "user",
        ] {
            assert_eq!(
                canonicalize_kdbx_selector(Some(&selector(alias))),
                Err(RemoteError::Unsupported),
                "{alias}"
            );
        }
    }
}
