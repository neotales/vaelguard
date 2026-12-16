//! Bounded, metadata-only remote store interfaces (Mark 2).
//!
//! Remote mounts are addressed by Mark 2 `vg://~<mount>/<key>[#<selector>]`
//! URIs ([`VgUri`], [`MountSlug`], [`SecretKey`], [`VgSelector`]). Adapters
//! declare which selectors they can resolve via
//! [`RemoteSelectorCapabilities`] / [`RemoteStore::supports_selector`] and
//! fail closed with [`RemoteError::Unsupported`] (Mark 2
//! `StoreError::Unsupported`) for any `#field` or `#attachment:<key>`
//! selector they do not support. `KdbxRemoteStore` resolves the canonical
//! Mark 2 selector set against KDBX entries (ambiguous entry-type-dependent
//! aliases fail closed before decryption); flat external adapters (`vault`,
//! `aws`, `azure`, `gcp`, `infisical`) resolve only the primary value.
#![forbid(unsafe_code)]

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub mod factory;
pub mod kdbx_store;
pub mod object_store;
pub use factory::{NeotalesVaultsRemote, ProviderSettings};
pub use kdbx_store::KdbxRemoteStore;
pub use object_store::{HttpBearerObjectStore, MemoryObjectStore, ObjectStore, S3SigV4ObjectStore};

pub use vaelguard_core::{
    AttachmentKey, CanonicalSelector, FieldKey, Id, MountSlug, ROOT_UUID, SecretKey, StoreError,
    VaultSlug, VgAuthority, VgSelector, VgUri,
};
pub use vaelguard_import_kdbx::*;

/// Maximum size of an individual remote value.
pub const MAX_VALUE_BYTES: usize = 256 * 1024;
/// Maximum size of a stored object.
pub const MAX_OBJECT_BYTES: usize = 8 * 1024 * 1024;

/// Sanitized failure category; never contains provider diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteError {
    /// Missing resource.
    NotFound,
    /// Invalid request.
    Invalid,
    /// Provider unavailable or failed authentication.
    Unavailable,
    /// Concurrent update.
    Conflict,
    /// Server KEK is locked.
    Locked,
    /// The adapter does not support the requested Mark 2 selector
    /// (`StoreError::Unsupported`); raised before any provider call.
    Unsupported,
}

impl RemoteError {
    /// Map to the Mark 2 [`StoreError`] category for API-layer handling.
    #[must_use]
    pub const fn to_store_error(self) -> StoreError {
        match self {
            Self::NotFound => StoreError::NotFound,
            Self::Invalid => StoreError::Invalid,
            Self::Unavailable => StoreError::Store,
            Self::Conflict => StoreError::Conflict,
            Self::Locked => StoreError::Refused,
            Self::Unsupported => StoreError::Unsupported,
        }
    }

    /// Map a Mark 2 [`StoreError`] onto the closed remote categories.
    #[must_use]
    pub fn from_store_error(error: StoreError) -> Self {
        match error {
            StoreError::NotFound => Self::NotFound,
            StoreError::Conflict | StoreError::PreconditionFailed => Self::Conflict,
            StoreError::Invalid => Self::Invalid,
            StoreError::Unsupported | StoreError::UnsupportedSchemaVersion { .. } => {
                Self::Unsupported
            }
            StoreError::Refused
            | StoreError::Revoked
            | StoreError::Denied
            | StoreError::PolicyViolation
            | StoreError::RekeyRequired => Self::Locked,
            StoreError::Corrupt
            | StoreError::CorruptAcl
            | StoreError::CorruptSchema
            | StoreError::StoreModeMismatch
            | StoreError::Store => Self::Unavailable,
        }
    }
}

impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("remote resource not found"),
            Self::Invalid => f.write_str("invalid remote request"),
            Self::Unavailable => f.write_str("remote provider unavailable"),
            Self::Conflict => f.write_str("remote state conflict"),
            Self::Locked => f.write_str("remote provider locked"),
            Self::Unsupported => f.write_str("remote selector unsupported"),
        }
    }
}

impl std::error::Error for RemoteError {}

impl From<RemoteError> for StoreError {
    fn from(error: RemoteError) -> Self {
        error.to_store_error()
    }
}

impl From<StoreError> for RemoteError {
    fn from(error: StoreError) -> Self {
        Self::from_store_error(error)
    }
}

/// Which Mark 2 `vg://` selectors a remote adapter can resolve.
///
/// External flat KV adapters support only the primary value:
/// [`Self::external_value_only`]. `KdbxRemoteStore` supports the full set:
/// [`Self::kdbx_full`]. Any other selector fails closed with
/// [`RemoteError::Unsupported`] before a provider is contacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "six orthogonal selector capabilities, not a state machine"
)]
pub struct RemoteSelectorCapabilities {
    /// No selector, `#value`, and the `#password` primary-value alias.
    pub value: bool,
    /// `#username` (plaintext metadata on native/KDBX entries).
    pub username: bool,
    /// `#url` (plaintext metadata on native/KDBX entries).
    pub url: bool,
    /// `#notes` (sealed notes on KDBX entries).
    pub notes: bool,
    /// Template and user custom fields (`#totp`, `#cvv`, ...).
    pub custom_fields: bool,
    /// `#attachment:<key>` binary attachments.
    pub attachments: bool,
}

impl RemoteSelectorCapabilities {
    /// Flat external KV adapters (`vault`, `aws`, `azure`, `gcp`,
    /// `infisical`, in-memory): primary value only; every other selector
    /// fails closed as unsupported.
    #[must_use]
    pub const fn external_value_only() -> Self {
        Self {
            value: true,
            username: false,
            url: false,
            notes: false,
            custom_fields: false,
            attachments: false,
        }
    }

    /// KDBX mounts: primary value, common targets, custom fields, and
    /// attachments all resolve (see `kdbx_store::resolve_kdbx_selector`).
    #[must_use]
    pub const fn kdbx_full() -> Self {
        Self {
            value: true,
            username: true,
            url: true,
            notes: true,
            custom_fields: true,
            attachments: true,
        }
    }

    /// No selector support at all.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            value: false,
            username: false,
            url: false,
            notes: false,
            custom_fields: false,
            attachments: false,
        }
    }

    /// Whether `selector` (with `None` meaning the primary value) resolves
    /// on an adapter advertising these capabilities. `#password` counts as
    /// a primary-value alias here; template-precise alias resolution (for
    /// example SSH `#password` meaning the passphrase field) is handled by
    /// the KDBX store itself.
    #[must_use]
    pub fn supports(&self, selector: Option<&VgSelector>) -> bool {
        match selector {
            None => self.value,
            Some(VgSelector::Attachment(_)) => self.attachments,
            Some(VgSelector::Field(field)) => match field.as_str() {
                "value" | "password" => self.value,
                "username" => self.username,
                "url" => self.url,
                "notes" => self.notes,
                _ => self.custom_fields,
            },
        }
    }

    /// Fail closed unless `selector` is supported.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::Unsupported`] for an unsupported selector.
    pub fn check(&self, selector: Option<&VgSelector>) -> Result<(), RemoteError> {
        if self.supports(selector) {
            Ok(())
        } else {
            Err(RemoteError::Unsupported)
        }
    }
}

/// Validate a Mark 2 `scope_id` for a remote operation.
///
/// The reserved all-zero root identifier ([`ROOT_UUID`]) is never a real
/// scope and fails closed.
///
/// # Errors
///
/// Returns [`RemoteError::Invalid`] for the root scope identifier.
pub fn validate_scope_id(scope_id: Id) -> Result<(), RemoteError> {
    if scope_id == ROOT_UUID {
        Err(RemoteError::Invalid)
    } else {
        Ok(())
    }
}

/// Validate a Mark 2 remote address: a real `scope_id` plus an already
/// validated [`SecretKey`] (construction enforces the KV key grammar).
///
/// # Errors
///
/// Returns [`RemoteError::Invalid`] for the root scope identifier.
pub fn validate_mark2_key(scope_id: Id, _key: &SecretKey) -> Result<(), RemoteError> {
    validate_scope_id(scope_id)
}

/// Remote resource type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteKind {
    /// Secret.
    Secret,
    /// Certificate.
    Cert,
    /// Key.
    Key,
}

/// Public metadata only.
#[derive(Debug, Clone, Serialize)]
pub struct ItemMeta {
    /// Stable external identifier.
    pub id: String,
    /// Canonical relative path.
    pub path: String,
    /// Resource kind.
    pub kind: RemoteKind,
    /// Validated Mark 2 [`SecretKey`] when `path` parses as one; `None` for
    /// legacy paths outside the Mark 2 KV grammar.
    pub key: Option<SecretKey>,
    /// Mark 2 `secret_type` (`login`, `ssh`, ...) for KDBX-backed mounts;
    /// `None` for flat external adapters, which carry no template shape.
    pub secret_type: Option<String>,
    /// Strict Mark 2 `key=value` tags for KDBX-backed mounts; empty for
    /// flat external adapters.
    pub tags: Vec<String>,
}

impl ItemMeta {
    /// Build metadata from a legacy string path, deriving `key` when the
    /// path is a valid Mark 2 [`SecretKey`].
    #[must_use]
    pub fn new(id: String, path: String, kind: RemoteKind) -> Self {
        let key = SecretKey::parse(&path).ok();
        Self {
            id,
            path,
            kind,
            key,
            secret_type: None,
            tags: Vec::new(),
        }
    }
}

/// Percent-decode a `/`-separated path segment by segment.
///
/// Returns `None` for malformed percent escapes, invalid UTF-8, empty
/// segments, decoded `/`, `%`, `?`, `#`, `\`, or control bytes inside a
/// segment, and for paths far beyond any legitimate key length. Plain
/// (already-decoded) paths decode to themselves.
pub(crate) fn decoded_path(path: &str) -> Option<String> {
    if path.is_empty() || path.len() > 4096 {
        return None;
    }
    let mut decoded_segments: Vec<String> = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() {
            return None;
        }
        let bytes = segment.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut index = 0usize;
        while index < bytes.len() {
            let byte = bytes[index];
            let value = if byte == b'%' {
                let high = *bytes.get(index + 1)?;
                let low = *bytes.get(index + 2)?;
                let hex = |b: u8| -> Option<u8> {
                    match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        _ => None,
                    }
                };
                (hex(high)? << 4) | hex(low)?
            } else {
                byte
            };
            if value < 0x20 || value == 0x7F || matches!(value, b'/' | b'%' | b'?' | b'#' | b'\\') {
                return None;
            }
            out.push(value);
            index += if byte == b'%' { 3 } else { 1 };
        }
        decoded_segments.push(String::from_utf8(out).ok()?);
    }
    Some(decoded_segments.join("/"))
}

/// Exact or `/`-delimited prefix matching for remote listings.
///
/// `prefix = "prod"` matches `"prod"` and `"prod/db"` but never
/// `"production/db"`. An empty prefix matches every path. Percent-encoded
/// (KDBX canonical) and decoded spellings of the same path match
/// consistently.
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if path == prefix || path.starts_with(&format!("{prefix}/")) {
        return true;
    }
    if let (Some(decoded_path), Some(decoded_prefix)) = (decoded_path(path), decoded_path(prefix)) {
        return decoded_path == decoded_prefix
            || decoded_path.starts_with(&format!("{decoded_prefix}/"));
    }
    false
}

/// Validate a remote path before dispatch.
///
/// Mark 2 [`SecretKey`]-backed paths are allowed up to
/// [`vaelguard_core::MAX_SECRET_KEY_BYTES`] (1024) bytes, including their
/// canonical percent-encoded KDBX spellings; legacy non-`SecretKey` paths
/// keep the historical 256-byte bound.
///
/// # Errors
/// Returns a closed invalid category for unsafe or oversized paths.
pub fn validate_path(path: &str) -> Result<(), RemoteError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("..")
        || path.contains(['?', '#', '\\'])
        || path.chars().any(char::is_control)
        || path.split('/').any(str::is_empty)
    {
        return Err(RemoteError::Invalid);
    }
    if SecretKey::parse(path).is_ok() {
        return Ok(());
    }
    if path.contains('%') {
        if let Some(decoded) = decoded_path(path)
            && SecretKey::parse(&decoded).is_ok()
        {
            return Ok(());
        }
        return Err(RemoteError::Invalid);
    }
    if path.len() > 256 {
        return Err(RemoteError::Invalid);
    }
    Ok(())
}

/// Asynchronous provider abstraction. Listing and metadata never fetch values.
#[async_trait]
pub trait RemoteStore: Send + Sync {
    /// List names only.
    async fn list_items(
        &self,
        kind: RemoteKind,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<ItemMeta>, RemoteError>;
    /// Read metadata without revealing the value.
    async fn get_meta(&self, kind: RemoteKind, path: &str) -> Result<ItemMeta, RemoteError>;
    /// Reveal into a zeroizing buffer.
    async fn reveal(&self, kind: RemoteKind, path: &str) -> Result<Zeroizing<String>, RemoteError>;
    /// Write once; callers must not retry an indeterminate result.
    async fn write(
        &self,
        kind: RemoteKind,
        path: &str,
        value: Zeroizing<String>,
    ) -> Result<(), RemoteError>;
    /// Delete without provider purge.
    async fn delete(&self, kind: RemoteKind, path: &str) -> Result<(), RemoteError>;

    /// Mark 2 selector capabilities of this adapter. The default is the
    /// flat external-KV set (primary value only); `KdbxRemoteStore`
    /// overrides it with the full set.
    fn selector_capabilities(&self) -> RemoteSelectorCapabilities {
        RemoteSelectorCapabilities::external_value_only()
    }

    /// Whether this adapter resolves `selector` on a `vg://~<mount>` read.
    #[must_use]
    fn supports_selector(&self, selector: &VgSelector) -> bool {
        self.selector_capabilities().supports(Some(selector))
    }

    /// Canonicalize `selector` (`None` = primary value) before any provider
    /// call or decryption, failing closed with
    /// [`RemoteError::Unsupported`] for selectors this adapter cannot
    /// resolve deterministically.
    ///
    /// The default implementation derives the canonical target from
    /// [`Self::selector_capabilities`]: for primary-value-only stores
    /// (`MemoryRemoteStore`, `NeotalesVaultsRemote`) only `None`,
    /// `#value`, and `#password` canonicalize (to
    /// [`CanonicalSelector::Value`]); every other field or attachment is
    /// unsupported. Adapters with entry-type-dependent aliases (KDBX)
    /// override this to reject ambiguous aliases before decryption.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::Unsupported`] for an unsupported selector.
    fn canonicalize_selector(
        &self,
        selector: Option<&VgSelector>,
    ) -> Result<CanonicalSelector, RemoteError> {
        let caps = self.selector_capabilities();
        match selector {
            None => {
                if caps.value {
                    Ok(CanonicalSelector::Value)
                } else {
                    Err(RemoteError::Unsupported)
                }
            }
            Some(VgSelector::Attachment(key)) => {
                if caps.attachments {
                    Ok(CanonicalSelector::Attachment(key.clone()))
                } else {
                    Err(RemoteError::Unsupported)
                }
            }
            Some(VgSelector::Field(field)) => match field.as_str() {
                "value" | "password" if caps.value => Ok(CanonicalSelector::Value),
                "username" if caps.username => Ok(CanonicalSelector::Username),
                "url" if caps.url => Ok(CanonicalSelector::Url),
                "notes" if caps.notes => Ok(CanonicalSelector::Notes),
                _ if caps.custom_fields => Ok(CanonicalSelector::CustomField(field.clone())),
                _ => Err(RemoteError::Unsupported),
            },
        }
    }

    /// Mark 2 reveal: resolve `selector` (`None` = primary value) for the
    /// validated [`SecretKey`] under `scope_id`, into a zeroizing buffer.
    ///
    /// The default implementation fails closed with
    /// [`RemoteError::Unsupported`] for any selector outside
    /// [`Self::selector_capabilities`] — before any provider call — and
    /// otherwise delegates to the legacy flat [`Self::reveal`]. Adapters
    /// that genuinely resolve fields/attachments (KDBX) override this.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::Invalid`] for the root scope, [`RemoteError::Unsupported`]
    /// for an unsupported selector, and [`RemoteError::NotFound`] when the
    /// requested field is absent (never an empty-string fallback).
    async fn reveal_selector(
        &self,
        kind: RemoteKind,
        scope_id: Id,
        key: &SecretKey,
        selector: Option<&VgSelector>,
    ) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        validate_mark2_key(scope_id, key)?;
        let canonical = self.canonicalize_selector(selector)?;
        if canonical != CanonicalSelector::Value {
            // The default (flat) path resolves only the primary value;
            // adapters that genuinely resolve fields/attachments override
            // `reveal_selector` and dispatch on the canonical selector.
            return Err(RemoteError::Unsupported);
        }
        let value = self.reveal(kind, key.as_str()).await?;
        Ok(Zeroizing::new(value.as_bytes().to_vec()))
    }

    /// Mark 2 attachment reveal (`#attachment:<key>`), routed through
    /// [`Self::reveal_selector`] so unsupported adapters fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::Unsupported`] unless the adapter resolves
    /// attachments, and [`RemoteError::NotFound`] when absent.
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

    /// Mark 2 metadata lookup by validated [`SecretKey`] under `scope_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::Invalid`] for the root scope and
    /// [`RemoteError::NotFound`] when the item is absent.
    async fn get_meta_key(
        &self,
        kind: RemoteKind,
        scope_id: Id,
        key: &SecretKey,
    ) -> Result<ItemMeta, RemoteError> {
        validate_mark2_key(scope_id, key)?;
        self.get_meta(kind, key.as_str()).await
    }
}

/// Deterministic in-process remote backend.
#[derive(Default)]
pub struct MemoryRemoteStore {
    entries:
        tokio::sync::RwLock<std::collections::BTreeMap<(RemoteKind, String), Zeroizing<String>>>,
}

#[async_trait]
impl RemoteStore for MemoryRemoteStore {
    async fn list_items(
        &self,
        kind: RemoteKind,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<ItemMeta>, RemoteError> {
        if !prefix.is_empty() {
            validate_path(prefix)?;
        }
        Ok(self
            .entries
            .read()
            .await
            .keys()
            .filter(|(k, p)| *k == kind && path_matches_prefix(p, prefix))
            .take(limit.min(500))
            .map(|(_, p)| ItemMeta::new(p.clone(), p.clone(), kind))
            .collect())
    }
    async fn get_meta(&self, kind: RemoteKind, path: &str) -> Result<ItemMeta, RemoteError> {
        validate_path(path)?;
        if !self.entries.read().await.contains_key(&(kind, path.into())) {
            return Err(RemoteError::NotFound);
        }
        Ok(ItemMeta::new(path.into(), path.into(), kind))
    }
    async fn reveal(&self, kind: RemoteKind, path: &str) -> Result<Zeroizing<String>, RemoteError> {
        validate_path(path)?;
        self.entries
            .read()
            .await
            .get(&(kind, path.into()))
            .cloned()
            .ok_or(RemoteError::NotFound)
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
        self.entries
            .write()
            .await
            .insert((kind, path.into()), value);
        Ok(())
    }
    async fn delete(&self, kind: RemoteKind, path: &str) -> Result<(), RemoteError> {
        validate_path(path)?;
        self.entries
            .write()
            .await
            .remove(&(kind, path.into()))
            .ok_or(RemoteError::NotFound)?;
        Ok(())
    }
}
