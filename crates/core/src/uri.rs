//! Mark 2 canonical `vg://` addresses, KV key grammar, and plaintext URL origin derivation.
//!
//! Mark 2 replaces the pre-Mark-2 kind-prefixed `vg://<vault>/<kind>/<path>[#<field>]` grammar with
//! a flat KV address: `vg://<vault>|<~mount>/<key>[#<selector>]`. Every secret is a KV item whose
//! `key` is an optional group prefix (`1..=8` validated segments joined by `/`) plus a leaf key,
//! addressed by `vg://` and selected by a common target (`value`, `username`, `url`, `notes`), a
//! template field/alias, or an attachment.
//!
//! The parser splits the raw `vg://` prefix, authority, `/`-separated key segments, and the
//! optional `#` selector **before** percent-decoding each segment exactly once, bounds the raw wire
//! length before allocating, and rejects non-canonical percent-encoding so
//! [`VgUri::parse`]`(`[`Display`](fmt::Display)`) == the original value` holds as a round-trip identity.

#![forbid(unsafe_code)]

use std::fmt;

use unicode_normalization::is_nfc;

/// Maximum number of parent groups in a key (`8`).
pub const MAX_GROUP_DEPTH: usize = 8;
/// Maximum UTF-8 byte length of one path segment (`128`).
pub const MAX_SEGMENT_BYTES: usize = 128;
/// Maximum UTF-8 byte length of a full decoded key (`1,024`).
pub const MAX_SECRET_KEY_BYTES: usize = 1024;
/// Maximum byte length of a vault slug (`64`).
pub const MAX_VAULT_SLUG_BYTES: usize = 64;
/// Maximum byte length of a field selector key (`64`).
pub const MAX_FIELD_KEY_BYTES: usize = 64;
/// Maximum byte length of an attachment selector key (`64`).
pub const MAX_ATTACHMENT_KEY_BYTES: usize = 64;
/// Maximum byte length of a raw `vg://` wire string, checked before any allocation (`3,220`).
pub const MAX_VG_URI_WIRE_BYTES: usize = 3220;
/// Maximum UTF-8 byte length of a plaintext `url` value (`2,048`).
pub const MAX_URL_BYTES: usize = 2048;
/// Maximum UTF-8 byte length of a derived canonical `url_origin` (`320`).
pub const MAX_URL_ORIGIN_BYTES: usize = 320;

/// Reserved wire prefix for every Mark 2 vault address.
const VG_SCHEME: &str = "vg://";
/// Reserved prefix that marks a remote mount authority.
const MOUNT_MARKER: char = '~';
/// Reserved selector prefix that addresses an attachment instead of a field.
const ATTACHMENT_SELECTOR_PREFIX: &str = "attachment:";
/// Uppercase hexadecimal digits used by canonical percent-encoding.
const HEX_UPPER: [u8; 16] = *b"0123456789ABCDEF";

/// Error returned when parsing a `vg://` address, KV key, selector, or plaintext URL.
///
/// Variants are static categories; they never embed the offending input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriError {
    /// Vault slug or mount slug is empty, too long, or violates `[a-z0-9-]` slug syntax.
    InvalidSlug,
    /// A path segment, group prefix, or secret key violates length, segment, NFC, control-byte,
    /// traversal, delimiter, or percent-encoding rules.
    InvalidPath,
    /// The wire string is not `vg://`, lacks an authority or key, or exceeds the wire bound.
    InvalidUri,
    /// A field or attachment selector violates its alphabet, bounds, or reserved forms.
    InvalidSelector,
    /// A plaintext URL exceeds [`MAX_URL_BYTES`], contains controls, or contains raw whitespace.
    InvalidUrl,
    /// An `http`/`https` URL carries userinfo, a malformed host/port, or an oversized origin.
    InvalidOrigin,
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlug => f.write_str("invalid vault or mount slug"),
            Self::InvalidPath => f.write_str("invalid vault key path"),
            Self::InvalidUri => f.write_str("invalid vg URI"),
            Self::InvalidSelector => f.write_str("invalid field or attachment selector"),
            Self::InvalidUrl => f.write_str("invalid plaintext URL"),
            Self::InvalidOrigin => f.write_str("invalid or unsupported URL origin"),
        }
    }
}

impl std::error::Error for UriError {}

impl serde::Serialize for UriError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

/// Return whether `byte` is an unreserved RFC 3986 ASCII character.
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

macro_rules! impl_serde_via_display {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl serde::Serialize for $ty {
                fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
                where
                    S: serde::Serializer,
                {
                    serializer.collect_str(self)
                }
            }
        )+
    };
}

fn validate_slug(raw: &str) -> Result<(), UriError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_VAULT_SLUG_BYTES
        || bytes[0] == b'-'
        || bytes[bytes.len() - 1] == b'-'
        || !bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(UriError::InvalidSlug);
    }
    Ok(())
}

/// Validated lowercase vault slug (`1..=64` bytes, `[a-z0-9-]`, no leading/trailing `-`).
///
/// Serializes as its canonical string; deserialization must go through [`VaultSlug::parse`] so
/// validation cannot be bypassed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VaultSlug(String);

impl VaultSlug {
    /// Parse and validate a vault slug.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidSlug`] if empty, longer than [`MAX_VAULT_SLUG_BYTES`], containing
    /// bytes outside `[a-z0-9-]`, or starting/ending with `-`.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        validate_slug(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VaultSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for VaultSlug {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Validated lowercase remote-mount slug (`1..=64` bytes, `[a-z0-9-]`, no leading/trailing `-`).
///
/// The wire authority form is `~<mount>`. Serializes as the bare slug; deserialization must go
/// through [`MountSlug::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MountSlug(String);

impl MountSlug {
    /// Parse and validate a mount slug (same syntax as a vault slug).
    ///
    /// # Errors
    /// Returns [`UriError::InvalidSlug`] if empty, longer than [`MAX_VAULT_SLUG_BYTES`], containing
    /// bytes outside `[a-z0-9-]`, or starting/ending with `-`.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        validate_slug(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MountSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for MountSlug {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Disjoint `vg://` authority: a native vault slug or a remote `~<mount>` reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VgAuthority {
    /// Native vault authority (`vg://<vault>/...`).
    Vault(VaultSlug),
    /// Remote mount authority (`vg://~<mount>/...`).
    Mount(MountSlug),
}

impl VgAuthority {
    /// Parse a raw wire authority (`<vault>` or `~<mount>`) exactly as written before the first `/`.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidSlug`] when the slug syntax fails or the `~` marker is present but
    /// the mount slug is empty.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        match raw.strip_prefix(MOUNT_MARKER) {
            Some(mount) => Ok(Self::Mount(MountSlug::parse(mount)?)),
            None => Ok(Self::Vault(VaultSlug::parse(raw)?)),
        }
    }

    /// Borrow the validated slug without the `~` marker.
    #[must_use]
    pub fn slug(&self) -> &str {
        match self {
            Self::Vault(slug) => slug.as_str(),
            Self::Mount(slug) => slug.as_str(),
        }
    }

    /// Return whether this authority addresses a remote mount.
    #[must_use]
    pub const fn is_mount(&self) -> bool {
        matches!(self, Self::Mount(_))
    }
}

impl fmt::Display for VgAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(slug) => f.write_str(slug.as_str()),
            Self::Mount(slug) => {
                f.write_str("~")?;
                f.write_str(slug.as_str())
            }
        }
    }
}

impl AsRef<str> for VgAuthority {
    fn as_ref(&self) -> &str {
        self.slug()
    }
}

/// Validated canonical NFC path segment (`1..=128` UTF-8 bytes).
///
/// Rejects empty segments, `.` and `..`, leading/trailing Unicode whitespace, ASCII and Unicode
/// control characters, `/`, `\`, `?`, `#`, `%`, and any string that is not already strict NFC.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathSegment(String);

impl PathSegment {
    /// Parse and validate one path segment.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidPath`] if any structural, character, byte-bound, or NFC rule
    /// fails.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_SEGMENT_BYTES
            || raw == "."
            || raw == ".."
            || raw.starts_with(char::is_whitespace)
            || raw.ends_with(char::is_whitespace)
            || !is_nfc(raw)
            || bytes
                .iter()
                .any(|b| *b < 0x20 || *b == 0x7F || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
            || raw.chars().any(char::is_control)
        {
            return Err(UriError::InvalidPath);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated segment.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the validated segment bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Display for PathSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PathSegment {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Validated group prefix: `1..=8` [`PathSegment`]s joined by `/`, `<= 1,024` UTF-8 bytes total.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupPrefix {
    full: String,
    segments: Vec<PathSegment>,
}

impl GroupPrefix {
    /// Build a prefix from already-validated segments.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidPath`] if `segments` is empty, deeper than [`MAX_GROUP_DEPTH`], or
    /// joins to more than [`MAX_SECRET_KEY_BYTES`].
    pub fn from_segments(segments: &[PathSegment]) -> Result<Self, UriError> {
        if segments.is_empty() || segments.len() > MAX_GROUP_DEPTH {
            return Err(UriError::InvalidPath);
        }
        let mut full = String::new();
        for (index, segment) in segments.iter().enumerate() {
            if index > 0 {
                full.push('/');
            }
            full.push_str(segment.as_str());
        }
        if full.len() > MAX_SECRET_KEY_BYTES {
            return Err(UriError::InvalidPath);
        }
        Ok(Self {
            full,
            segments: segments.to_vec(),
        })
    }

    /// Parse a prefix string of `1..=8` `/`-separated segments.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidPath`] if the prefix is empty, has empty or invalid segments,
    /// exceeds [`MAX_GROUP_DEPTH`], or exceeds [`MAX_SECRET_KEY_BYTES`].
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        if raw.is_empty() || raw.len() > MAX_SECRET_KEY_BYTES {
            return Err(UriError::InvalidPath);
        }
        let mut segments = Vec::new();
        for part in raw.split('/') {
            segments.push(PathSegment::parse(part)?);
        }
        Self::from_segments(&segments)
    }

    /// Return the parent prefix, or `None` at the root group.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let depth = self.segments.len();
        if depth <= 1 {
            return None;
        }
        Self::from_segments(&self.segments[..depth - 1]).ok()
    }

    /// Return the number of parent groups (`1..=8`).
    #[must_use]
    pub fn depth(&self) -> usize {
        self.segments.len()
    }

    /// Borrow the ordered segments.
    #[must_use]
    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    /// Join a leaf segment onto this prefix to form a full [`SecretKey`].
    ///
    /// # Errors
    /// Returns [`UriError::InvalidPath`] if the joined key exceeds [`MAX_SECRET_KEY_BYTES`].
    pub fn join_leaf(&self, leaf: &PathSegment) -> Result<SecretKey, UriError> {
        SecretKey::from_parts(Some(self), leaf)
    }

    /// Borrow the canonical joined prefix string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.full
    }

    /// Borrow the canonical joined prefix bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.full.as_bytes()
    }
}

impl fmt::Display for GroupPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full)
    }
}

impl AsRef<str> for GroupPrefix {
    fn as_ref(&self) -> &str {
        &self.full
    }
}

/// Canonical secret key: optional [`GroupPrefix`] plus a leaf [`PathSegment`], `<= 1,024` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretKey {
    full: String,
    group_prefix: Option<GroupPrefix>,
    leaf_key: PathSegment,
}

impl SecretKey {
    /// Parse a canonical key string (`[<group>/<group>/.../]<leaf>`).
    ///
    /// # Errors
    /// Returns [`UriError::InvalidPath`] if the key is empty, longer than
    /// [`MAX_SECRET_KEY_BYTES`], has more than [`MAX_GROUP_DEPTH`] parent groups plus a leaf,
    /// contains empty segments, or any segment fails [`PathSegment::parse`].
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        if raw.is_empty() || raw.len() > MAX_SECRET_KEY_BYTES {
            return Err(UriError::InvalidPath);
        }
        let parts: Vec<&str> = raw.split('/').collect();
        if parts.len() > MAX_GROUP_DEPTH + 1 {
            return Err(UriError::InvalidPath);
        }
        let mut segments = Vec::with_capacity(parts.len());
        for part in parts {
            segments.push(PathSegment::parse(part)?);
        }
        let leaf = segments.pop().ok_or(UriError::InvalidPath)?;
        let group_prefix = if segments.is_empty() {
            None
        } else {
            Some(GroupPrefix::from_segments(&segments)?)
        };
        Self::from_parts(group_prefix.as_ref(), &leaf)
    }

    /// Build a key from already-validated parts.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidPath`] if the joined key exceeds [`MAX_SECRET_KEY_BYTES`].
    pub fn from_parts(
        group_prefix: Option<&GroupPrefix>,
        leaf_key: &PathSegment,
    ) -> Result<Self, UriError> {
        let mut full = String::new();
        if let Some(group) = group_prefix {
            full.push_str(group.as_str());
            full.push('/');
        }
        full.push_str(leaf_key.as_str());
        if full.len() > MAX_SECRET_KEY_BYTES {
            return Err(UriError::InvalidPath);
        }
        Ok(Self {
            full,
            group_prefix: group_prefix.cloned(),
            leaf_key: leaf_key.clone(),
        })
    }

    /// Borrow the optional group prefix.
    #[must_use]
    pub fn group_prefix(&self) -> Option<&GroupPrefix> {
        self.group_prefix.as_ref()
    }

    /// Borrow the leaf segment.
    #[must_use]
    pub fn leaf_key(&self) -> &PathSegment {
        &self.leaf_key
    }

    /// Borrow the canonical joined key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.full
    }

    /// Borrow the canonical joined key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.full.as_bytes()
    }
}

impl fmt::Display for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full)
    }
}

impl AsRef<str> for SecretKey {
    fn as_ref(&self) -> &str {
        &self.full
    }
}

/// Validated custom field key (`[a-z][a-z0-9_]{0,63}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldKey(String);

impl FieldKey {
    /// Parse and validate a field key.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidSelector`] if empty, longer than [`MAX_FIELD_KEY_BYTES`], or
    /// outside `[a-z][a-z0-9_]*`.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_FIELD_KEY_BYTES
            || !bytes[0].is_ascii_lowercase()
            || !bytes[1..]
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
        {
            return Err(UriError::InvalidSelector);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FieldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for FieldKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Validated attachment key (`[a-z0-9][a-z0-9._-]{0,63}`, rejecting `.`, `..`, and trailing `.`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttachmentKey(String);

impl AttachmentKey {
    /// Parse and validate an attachment key.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidSelector`] if empty, longer than [`MAX_ATTACHMENT_KEY_BYTES`],
    /// outside `[a-z0-9][a-z0-9._-]*`, equal to `.`/`..`, or ending with `.`.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_ATTACHMENT_KEY_BYTES
            || !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
            || !bytes[1..]
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
            || raw == "."
            || raw == ".."
            || raw.ends_with('.')
        {
            return Err(UriError::InvalidSelector);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AttachmentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for AttachmentKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Optional `vg://` fragment selector: a field key or an `attachment:<key>` reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VgSelector {
    /// Field/target selector (`#<field>`).
    Field(FieldKey),
    /// Attachment selector (`#attachment:<attachment_key>`).
    Attachment(AttachmentKey),
}

impl VgSelector {
    /// Parse a raw fragment (without the leading `#`).
    ///
    /// # Errors
    /// Returns [`UriError::InvalidSelector`] if the field or attachment grammar is violated.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        if let Some(key) = raw.strip_prefix(ATTACHMENT_SELECTOR_PREFIX) {
            return Ok(Self::Attachment(AttachmentKey::parse(key)?));
        }
        Ok(Self::Field(FieldKey::parse(raw)?))
    }

    /// Borrow the underlying selector key string (without the `attachment:` prefix).
    #[must_use]
    pub fn key_str(&self) -> &str {
        match self {
            Self::Field(key) => key.as_str(),
            Self::Attachment(key) => key.as_str(),
        }
    }
}

impl fmt::Display for VgSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field(key) => f.write_str(key.as_str()),
            Self::Attachment(key) => {
                f.write_str(ATTACHMENT_SELECTOR_PREFIX)?;
                f.write_str(key.as_str())
            }
        }
    }
}

impl AsRef<str> for VgSelector {
    fn as_ref(&self) -> &str {
        self.key_str()
    }
}

/// Canonical `vg://<vault>|<~mount>/<key>[#<selector>]` secret address.
///
/// Construction validates every component and caches the canonical wire form, so
/// [`Display`](fmt::Display) never re-encodes and `parse(to_string())` round-trips exactly.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VgUri {
    authority: VgAuthority,
    key: SecretKey,
    selector: Option<VgSelector>,
    wire: String,
}

impl VgUri {
    /// Build a canonical address from validated parts.
    #[must_use]
    pub fn new(authority: VgAuthority, key: SecretKey, selector: Option<VgSelector>) -> Self {
        let wire = render_wire(&authority, &key, selector.as_ref());
        Self {
            authority,
            key,
            selector,
            wire,
        }
    }

    /// Parse a canonical `vg://<vault>|<~mount>/<key>[#<selector>]` wire string.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidUri`] when the scheme, structure, or [`MAX_VG_URI_WIRE_BYTES`]
    /// bound fails; [`UriError::InvalidSlug`], [`UriError::InvalidPath`], or
    /// [`UriError::InvalidSelector`] for component-level failures (including non-canonical
    /// percent-encoding).
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        if raw.len() > MAX_VG_URI_WIRE_BYTES {
            return Err(UriError::InvalidUri);
        }
        let rest = raw.strip_prefix(VG_SCHEME).ok_or(UriError::InvalidUri)?;
        let (authority_and_key, selector_raw) = match rest.split_once('#') {
            Some((left, fragment)) => (left, Some(fragment)),
            None => (rest, None),
        };
        let (authority_raw, key_raw) = authority_and_key
            .split_once('/')
            .ok_or(UriError::InvalidUri)?;
        if key_raw.is_empty() {
            return Err(UriError::InvalidUri);
        }
        let authority = VgAuthority::parse(authority_raw)?;
        let key = parse_wire_key(key_raw)?;
        let selector = match selector_raw {
            Some(fragment) => Some(VgSelector::parse(fragment)?),
            None => None,
        };
        Ok(Self::new(authority, key, selector))
    }

    /// Borrow the authority.
    #[must_use]
    pub fn authority(&self) -> &VgAuthority {
        &self.authority
    }

    /// Borrow the secret key.
    #[must_use]
    pub fn key(&self) -> &SecretKey {
        &self.key
    }

    /// Borrow the optional selector.
    #[must_use]
    pub fn selector(&self) -> Option<&VgSelector> {
        self.selector.as_ref()
    }

    /// Borrow the canonical wire string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.wire
    }
}

impl fmt::Display for VgUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.wire)
    }
}

impl AsRef<str> for VgUri {
    fn as_ref(&self) -> &str {
        &self.wire
    }
}

/// Canonical lowercase `scheme://host[:port]` origin for an `http`/`https` URL (`<= 320` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UrlOrigin(String);

impl UrlOrigin {
    /// Borrow the canonical origin string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UrlOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for UrlOrigin {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl_serde_via_display!(
    VaultSlug,
    MountSlug,
    VgAuthority,
    PathSegment,
    GroupPrefix,
    SecretKey,
    FieldKey,
    AttachmentKey,
    VgSelector,
    VgUri,
    UrlOrigin,
);

/// Validate a plaintext `url` value and derive its canonical origin for browser matching.
///
/// Returns `Ok(None)` for an empty value or a non-`http(s)` URL (the `url` value is still stored,
/// but no browser origin is derived). `http`/`https` URLs strictly reject userinfo (`@` in the
/// authority), non-canonical hosts/ports, and origins longer than [`MAX_URL_ORIGIN_BYTES`];
/// default ports `80`/`443` are omitted and scheme/host are lowercased.
///
/// # Errors
/// Returns [`UriError::InvalidUrl`] when the value exceeds [`MAX_URL_BYTES`] or contains control or
/// whitespace bytes, and [`UriError::InvalidOrigin`] when an `http(s)` authority is malformed or
/// carries userinfo.
pub fn validate_plaintext_url(raw: &str) -> Result<Option<UrlOrigin>, UriError> {
    if raw.len() > MAX_URL_BYTES {
        return Err(UriError::InvalidUrl);
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace())
        || raw.chars().any(char::is_control)
    {
        return Err(UriError::InvalidUrl);
    }
    if raw.is_empty() {
        return Ok(None);
    }
    let Some((scheme, after_colon)) = raw.split_once(':') else {
        return Ok(None);
    };
    let is_http = scheme.eq_ignore_ascii_case("http");
    let is_https = scheme.eq_ignore_ascii_case("https");
    if !is_http && !is_https {
        return Ok(None);
    }
    // Require canonical "//" immediately after ':' so browser-normalized forms
    // such as `http:user@evil.com` or `https:\user@evil.com` can never bypass
    // the '@' userinfo rejection below.
    let Some(rest) = after_colon.strip_prefix("//") else {
        return Err(UriError::InvalidOrigin);
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(UriError::InvalidOrigin);
    }
    let (host, port) = split_authority(authority)?;
    let default_port = if is_https { 443 } else { 80 };
    let mut origin = String::with_capacity(MAX_URL_ORIGIN_BYTES.min(host.len() + 12));
    origin.push_str(if is_https { "https" } else { "http" });
    origin.push_str("://");
    origin.push_str(&host);
    if let Some(port) = port
        && port != default_port
    {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    if origin.len() > MAX_URL_ORIGIN_BYTES {
        return Err(UriError::InvalidOrigin);
    }
    Ok(Some(UrlOrigin(origin)))
}

/// Render the canonical wire form for validated parts.
fn render_wire(authority: &VgAuthority, key: &SecretKey, selector: Option<&VgSelector>) -> String {
    let mut wire = String::new();
    wire.push_str(VG_SCHEME);
    match authority {
        VgAuthority::Vault(slug) => wire.push_str(slug.as_str()),
        VgAuthority::Mount(slug) => {
            wire.push(MOUNT_MARKER);
            wire.push_str(slug.as_str());
        }
    }
    wire.push('/');
    if let Some(group) = key.group_prefix() {
        for segment in group.segments() {
            push_wire_segment(&mut wire, segment.as_str());
            wire.push('/');
        }
    }
    push_wire_segment(&mut wire, key.leaf_key().as_str());
    if let Some(selector) = selector {
        wire.push('#');
        match selector {
            VgSelector::Field(field) => wire.push_str(field.as_str()),
            VgSelector::Attachment(attachment) => {
                wire.push_str(ATTACHMENT_SELECTOR_PREFIX);
                wire.push_str(attachment.as_str());
            }
        }
    }
    wire
}

/// Append `segment` in canonical wire syntax (unreserved ASCII literal, everything else `%XX`).
fn push_wire_segment(wire: &mut String, segment: &str) {
    for &byte in segment.as_bytes() {
        if is_unreserved(byte) {
            wire.push(char::from(byte));
        } else {
            wire.push('%');
            wire.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
            wire.push(char::from(HEX_UPPER[usize::from(byte & 0x0F)]));
        }
    }
}

/// Decode the uppercase-hexadecimal value of one `%XX` digit byte.
const fn uppercase_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Single-pass percent-decode one raw `/`-separated key segment.
///
/// Rejects literal bytes outside the unreserved RFC 3986 set, malformed or lowercase `%XX`,
/// percent-encoded unreserved ASCII (non-canonical), and percent-decoded `/`, `%`, `?`, `#`, `\`,
/// control bytes, or non-UTF-8 sequences.
fn percent_decode_segment(raw: &str) -> Result<String, UriError> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let high = bytes.get(index + 1).ok_or(UriError::InvalidPath)?;
            let low = bytes.get(index + 2).ok_or(UriError::InvalidPath)?;
            let value = (uppercase_hex_digit(*high).ok_or(UriError::InvalidPath)? << 4)
                | uppercase_hex_digit(*low).ok_or(UriError::InvalidPath)?;
            if is_unreserved(value)
                || matches!(value, b'/' | b'%' | b'?' | b'#' | b'\\')
                || value < 0x20
                || value == 0x7F
            {
                return Err(UriError::InvalidPath);
            }
            decoded.push(value);
            index += 3;
        } else {
            if !is_unreserved(byte) {
                return Err(UriError::InvalidPath);
            }
            decoded.push(byte);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| UriError::InvalidPath)
}

/// Decode and validate every raw key segment, then assemble the canonical [`SecretKey`].
fn parse_wire_key(raw: &str) -> Result<SecretKey, UriError> {
    let raw_segments: Vec<&str> = raw.split('/').collect();
    if raw_segments.len() > MAX_GROUP_DEPTH + 1 {
        return Err(UriError::InvalidPath);
    }
    let mut total = raw_segments.len().saturating_sub(1);
    let mut segments = Vec::with_capacity(raw_segments.len());
    for raw_segment in raw_segments {
        let decoded = percent_decode_segment(raw_segment)?;
        total = total
            .checked_add(decoded.len())
            .ok_or(UriError::InvalidPath)?;
        segments.push(PathSegment::parse(&decoded)?);
    }
    if total > MAX_SECRET_KEY_BYTES {
        return Err(UriError::InvalidPath);
    }
    let leaf = segments.pop().ok_or(UriError::InvalidPath)?;
    let group_prefix = if segments.is_empty() {
        None
    } else {
        Some(GroupPrefix::from_segments(&segments)?)
    };
    SecretKey::from_parts(group_prefix.as_ref(), &leaf)
}

/// Split and validate an `http(s)` authority into a canonical lowercase host and optional port.
fn split_authority(authority: &str) -> Result<(String, Option<u16>), UriError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or(UriError::InvalidOrigin)?;
        let inner = &rest[..close];
        let after = &rest[close + 1..];
        if inner.is_empty()
            || !inner.contains(':')
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return Err(UriError::InvalidOrigin);
        }
        let port = match after {
            "" => None,
            _ => Some(parse_port(
                after.strip_prefix(':').ok_or(UriError::InvalidOrigin)?,
            )?),
        };
        return Ok((format!("[{}]", inner.to_ascii_lowercase()), port));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(UriError::InvalidOrigin);
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(parse_port(port)?)),
        None => (authority, None),
    };
    validate_dns_host(host)?;
    Ok((host.to_ascii_lowercase(), port))
}

/// Validate a non-bracketed DNS/IPv4 host before lowercasing.
fn validate_dns_host(host: &str) -> Result<(), UriError> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(UriError::InvalidOrigin);
    }
    Ok(())
}

/// Parse a canonical decimal port (`1..=65535`, no leading zeros).
fn parse_port(port: &str) -> Result<u16, UriError> {
    if port.is_empty()
        || (port.len() > 1 && port.starts_with('0'))
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UriError::InvalidOrigin);
    }
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err(UriError::InvalidOrigin),
        Ok(value) => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(raw: &str) -> PathSegment {
        PathSegment::parse(raw).expect("segment should parse")
    }

    #[test]
    fn vault_slug_accepts_canonical_slugs() {
        for raw in ["v", "prod-infra", "a1-b2", "0", "team-shared-2"] {
            let slug = VaultSlug::parse(raw).expect("slug should parse");
            assert_eq!(slug.as_str(), raw);
            assert_eq!(slug.to_string(), raw);
        }
        assert!(VaultSlug::parse(&"a".repeat(MAX_VAULT_SLUG_BYTES)).is_ok());
    }

    #[test]
    fn vault_slug_rejects_malformed_slugs() {
        for raw in [
            "",
            "Prod",
            "prod_infra",
            "prod infra",
            "-prod",
            "prod-",
            "prod/",
            "prod\u{00e9}",
            "a\u{0}",
        ] {
            assert_eq!(VaultSlug::parse(raw), Err(UriError::InvalidSlug));
        }
        assert_eq!(
            VaultSlug::parse(&"a".repeat(MAX_VAULT_SLUG_BYTES + 1)),
            Err(UriError::InvalidSlug)
        );
    }

    #[test]
    fn mount_slug_matches_vault_slug_syntax() {
        assert_eq!(
            MountSlug::parse("team-shared").expect("mount").as_str(),
            "team-shared"
        );
        assert_eq!(MountSlug::parse("~team"), Err(UriError::InvalidSlug));
        assert_eq!(MountSlug::parse("Team"), Err(UriError::InvalidSlug));
    }

    #[test]
    fn path_segment_rejects_forbidden_characters() {
        for raw in [
            "",
            ".",
            "..",
            " lead",
            "trail ",
            "\ttab",
            "line\nbreak",
            "\u{7f}",
            "nul\u{0}",
            "a/b",
            "a\\b",
            "a?b",
            "a#b",
            "a%b",
            "a\u{85}b",
        ] {
            assert_eq!(
                PathSegment::parse(raw),
                Err(UriError::InvalidPath),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn path_segment_enforces_byte_bound_and_nfc() {
        assert!(PathSegment::parse(&"a".repeat(MAX_SEGMENT_BYTES)).is_ok());
        assert_eq!(
            PathSegment::parse(&"a".repeat(MAX_SEGMENT_BYTES + 1)),
            Err(UriError::InvalidPath)
        );
        assert!(PathSegment::parse("caf\u{00e9}").is_ok());
        assert_eq!(
            PathSegment::parse("cafe\u{0301}"),
            Err(UriError::InvalidPath),
            "NFD input must be rejected, not normalized"
        );
        assert!(
            PathSegment::parse("prod api").is_ok(),
            "interior space is allowed"
        );
        assert!(PathSegment::parse("emoji-\u{1f512}").is_ok());
    }

    #[test]
    fn group_prefix_depth_parent_and_join() {
        let deep: Vec<PathSegment> = (0..MAX_GROUP_DEPTH)
            .map(|i| segment(&format!("g{i}")))
            .collect();
        let prefix = GroupPrefix::from_segments(&deep).expect("8 groups");
        assert_eq!(prefix.depth(), MAX_GROUP_DEPTH);
        assert_eq!(
            prefix.parent().expect("parent").depth(),
            MAX_GROUP_DEPTH - 1
        );
        let root = GroupPrefix::from_segments(&deep[..1]).expect("one group");
        assert!(root.parent().is_none());
        let joined = root.join_leaf(&segment("stripe-key")).expect("join");
        assert_eq!(joined.as_str(), "g0/stripe-key");
        assert_eq!(joined.group_prefix().expect("prefix").as_str(), "g0");

        let too_deep: Vec<PathSegment> = (0..=MAX_GROUP_DEPTH)
            .map(|i| segment(&format!("g{i}")))
            .collect();
        assert_eq!(
            GroupPrefix::from_segments(&too_deep),
            Err(UriError::InvalidPath)
        );
        assert_eq!(GroupPrefix::parse("a//b"), Err(UriError::InvalidPath));
        assert_eq!(GroupPrefix::parse(""), Err(UriError::InvalidPath));
    }

    #[test]
    fn secret_key_parse_round_trip() {
        let root = SecretKey::parse("stripe-key").expect("root key");
        assert!(root.group_prefix().is_none());
        assert_eq!(root.leaf_key().as_str(), "stripe-key");
        assert_eq!(root.as_bytes(), b"stripe-key");

        let grouped = SecretKey::parse("prod/api/stripe-key").expect("grouped key");
        assert_eq!(grouped.group_prefix().expect("prefix").depth(), 2);
        assert_eq!(grouped.leaf_key().as_str(), "stripe-key");
        assert_eq!(grouped.to_string(), "prod/api/stripe-key");
        assert_eq!(SecretKey::parse(grouped.as_str()), Ok(grouped));
    }

    #[test]
    fn secret_key_enforces_bounds() {
        assert_eq!(SecretKey::parse(""), Err(UriError::InvalidPath));
        assert_eq!(SecretKey::parse("a//b"), Err(UriError::InvalidPath));
        assert_eq!(SecretKey::parse("a/"), Err(UriError::InvalidPath));
        assert_eq!(SecretKey::parse("/a"), Err(UriError::InvalidPath));
        let nine_groups: Vec<String> = (0..=MAX_GROUP_DEPTH).map(|i| format!("g{i}")).collect();
        assert_eq!(
            SecretKey::parse(&format!("{}/leaf", nine_groups.join("/"))),
            Err(UriError::InvalidPath)
        );
        let oversized: Vec<String> = (0..MAX_GROUP_DEPTH).map(|_| "a".repeat(128)).collect();
        assert_eq!(
            SecretKey::parse(&format!("{}/leaf", oversized.join("/"))),
            Err(UriError::InvalidPath)
        );
    }

    #[test]
    fn field_and_attachment_keys() {
        assert!(FieldKey::parse("password").is_ok());
        assert!(FieldKey::parse("a").is_ok());
        assert!(FieldKey::parse("user_name_2").is_ok());
        assert!(FieldKey::parse(&format!("a{}", "b".repeat(MAX_FIELD_KEY_BYTES - 1))).is_ok());
        for raw in ["", "Password", "1abc", "_abc", "a-b", "a b", "a.b"] {
            assert_eq!(
                FieldKey::parse(raw),
                Err(UriError::InvalidSelector),
                "{raw:?}"
            );
        }
        assert_eq!(
            FieldKey::parse(&format!("a{}", "b".repeat(MAX_FIELD_KEY_BYTES))),
            Err(UriError::InvalidSelector)
        );

        for raw in ["crt.pem", "a", "0", "backup-2024_01.tar.gz", "a..b"] {
            assert!(AttachmentKey::parse(raw).is_ok(), "{raw:?}");
        }
        for raw in ["", ".hidden", ".", "..", "abc.", "a b", "A", "a/b"] {
            assert_eq!(
                AttachmentKey::parse(raw),
                Err(UriError::InvalidSelector),
                "{raw:?}"
            );
        }
        assert_eq!(
            AttachmentKey::parse(&format!("a{}", "b".repeat(MAX_ATTACHMENT_KEY_BYTES))),
            Err(UriError::InvalidSelector)
        );
    }

    #[test]
    fn selector_parse_distinguishes_attachment() {
        assert_eq!(
            VgSelector::parse("password"),
            Ok(VgSelector::Field(
                FieldKey::parse("password").expect("field")
            ))
        );
        assert_eq!(
            VgSelector::parse("attachment:crt.pem"),
            Ok(VgSelector::Attachment(
                AttachmentKey::parse("crt.pem").expect("attachment")
            ))
        );
        assert_eq!(
            VgSelector::parse("attachment:"),
            Err(UriError::InvalidSelector)
        );
        assert_eq!(
            VgSelector::parse("attachment:../etc"),
            Err(UriError::InvalidSelector)
        );
        assert_eq!(VgSelector::parse(""), Err(UriError::InvalidSelector));
        assert_eq!(
            VgSelector::parse("attachment:crt.pem")
                .expect("selector")
                .to_string(),
            "attachment:crt.pem"
        );
    }

    #[test]
    fn vg_uri_parses_root_grouped_and_mount_addresses() {
        let root = VgUri::parse("vg://prod-infra/stripe-key").expect("root");
        assert_eq!(
            root.authority(),
            &VgAuthority::Vault(VaultSlug::parse("prod-infra").expect("slug"))
        );
        assert!(root.key().group_prefix().is_none());
        assert_eq!(root.selector(), None);
        assert!(!root.authority().is_mount());

        let grouped =
            VgUri::parse("vg://prod-infra/prod/api/stripe-key#password").expect("grouped");
        assert_eq!(grouped.key().as_str(), "prod/api/stripe-key");
        assert_eq!(
            grouped.selector(),
            Some(&VgSelector::Field(
                FieldKey::parse("password").expect("field")
            ))
        );

        let mount = VgUri::parse("vg://~team-shared/prod/api/stripe-key").expect("mount");
        assert_eq!(
            mount.authority(),
            &VgAuthority::Mount(MountSlug::parse("team-shared").expect("slug"))
        );
        assert!(mount.authority().is_mount());
        assert_eq!(mount.authority().to_string(), "~team-shared");
        assert_eq!(mount.authority().slug(), "team-shared");
    }

    #[test]
    fn vg_uri_rejects_malformed_structure() {
        for raw in [
            "",
            "vg:/prod/key",
            "https://prod/key",
            "vg://prod",
            "vg://prod/",
            "vg:///key",
            "vg://prod//key",
            "vg://prod/key/",
            "vg://prod/key?query",
            "vg://prod/a b",
            "vg://prod/key#",
            "vg://prod/key#Password",
            "vg://prod/key#value#url",
            "vg://Prod/key",
            "vg://~Team/key",
        ] {
            assert!(VgUri::parse(raw).is_err(), "{raw:?} must be rejected");
        }
    }

    #[test]
    fn vg_uri_percent_decoding_is_canonical_and_single_pass() {
        let spaced = VgUri::parse("vg://prod/a%20b").expect("percent-decoded space");
        assert_eq!(spaced.key().leaf_key().as_str(), "a b");
        assert_eq!(spaced.to_string(), "vg://prod/a%20b");

        let unicode = VgUri::parse("vg://prod/caf%C3%A9").expect("percent-decoded utf-8");
        assert_eq!(unicode.key().leaf_key().as_str(), "caf\u{00e9}");

        let encoded_printable =
            VgUri::parse("vg://prod/a%3Ab/c%2Bd").expect("percent-encoded printable ascii");
        assert_eq!(encoded_printable.key().as_str(), "a:b/c+d");
        assert_eq!(encoded_printable.to_string(), "vg://prod/a%3Ab/c%2Bd");

        for raw in [
            "vg://prod/a%2Fb",
            "vg://prod/a%25b",
            "vg://prod/a%3Fb",
            "vg://prod/a%23b",
            "vg://prod/a%5Cb",
            "vg://prod/a%4",
            "vg://prod/a%",
            "vg://prod/a%zz",
            "vg://prod/a%4g",
            "vg://prod/a%2fb",
            "vg://prod/a%41b",
            "vg://prod/a%7Eb",
            "vg://prod/a%2Eb",
            "vg://prod/%FF",
            "vg://prod/%00",
            "vg://prod/%C2%80",
            "vg://prod/a%0Ab",
            "vg://prod/a%20",
            "vg://prod/%20a",
            "vg://prod/%2520",
            "vg://prod/%25",
            "vg://prod/a:b",
            "vg://prod/a@b",
        ] {
            assert_eq!(
                VgUri::parse(raw).map(|uri| uri.to_string()),
                Err(UriError::InvalidPath),
                "{raw:?} must fail closed"
            );
        }
    }

    #[test]
    fn vg_uri_rejects_non_nfc_and_traversal_segments() {
        for raw in [
            "vg://prod/cafe%CC%81",
            "vg://prod/.",
            "vg://prod/..",
            "vg://prod/a/../b",
            "vg://prod/%2E",
            "vg://prod/%20lead",
            "vg://prod/trail%20",
            "vg://prod/a%09b",
        ] {
            assert_eq!(
                VgUri::parse(raw).map(|uri| uri.to_string()),
                Err(UriError::InvalidPath),
                "{raw:?} must fail closed"
            );
        }
    }

    #[test]
    fn vg_uri_wire_length_bound_is_checked_first() {
        let prefix_len = "vg://prod/".len();
        let at_bound = format!(
            "vg://prod/{}",
            "a".repeat(MAX_VG_URI_WIRE_BYTES - prefix_len)
        );
        assert_eq!(at_bound.len(), MAX_VG_URI_WIRE_BYTES);
        assert_eq!(
            VgUri::parse(&at_bound).map(|uri| uri.to_string()),
            Err(UriError::InvalidPath),
            "over-long segment must fail on the segment bound, not the wire bound"
        );
        let over_bound = format!(
            "vg://prod/{}",
            "a".repeat(MAX_VG_URI_WIRE_BYTES - prefix_len + 1)
        );
        assert_eq!(over_bound.len(), MAX_VG_URI_WIRE_BYTES + 1);
        assert_eq!(VgUri::parse(&over_bound), Err(UriError::InvalidUri));
    }

    #[test]
    fn vg_uri_depth_and_key_byte_bounds() {
        let nine: Vec<String> = (0..MAX_GROUP_DEPTH).map(|i| format!("g{i}")).collect();
        assert!(VgUri::parse(&format!("vg://prod/{}/leaf", nine.join("/"))).is_ok());
        let ten: Vec<String> = (0..=MAX_GROUP_DEPTH).map(|i| format!("g{i}")).collect();
        assert_eq!(
            VgUri::parse(&format!("vg://prod/{}/leaf", ten.join("/"))),
            Err(UriError::InvalidPath)
        );
    }

    #[test]
    fn vg_uri_display_parse_round_trip_identity() {
        let cases = [
            "vg://prod/stripe-key",
            "vg://prod/prod/api/stripe-key",
            "vg://prod/prod/api/stripe-key#password",
            "vg://prod/login#url",
            "vg://prod/login#notes",
            "vg://prod/login#attachment:crt.pem",
            "vg://~team-shared/db/postgres/password",
            "vg://prod/a%20b/c%3Ad",
            "vg://prod/caf%C3%A9/%E9%8D%B5",
            "vg://prod/a%2Bb/c%3Ad",
        ];
        for raw in cases {
            let uri = VgUri::parse(raw).unwrap_or_else(|err| panic!("{raw:?}: {err}"));
            assert_eq!(uri.as_str(), raw);
            assert_eq!(uri.to_string(), raw);
            assert_eq!(VgUri::parse(uri.as_str()), Ok(uri.clone()));
        }
    }

    #[test]
    fn authority_parse_and_display() {
        assert_eq!(
            VgAuthority::parse("prod").expect("vault").to_string(),
            "prod"
        );
        assert_eq!(
            VgAuthority::parse("~team").expect("mount").to_string(),
            "~team"
        );
        assert_eq!(VgAuthority::parse("~"), Err(UriError::InvalidSlug));
        assert_eq!(VgAuthority::parse("Pro"), Err(UriError::InvalidSlug));
    }

    #[test]
    fn url_origin_derivation_and_rejection() {
        assert_eq!(validate_plaintext_url("").expect("empty"), None);
        assert_eq!(
            validate_plaintext_url("mailto:user@example.com").expect("other scheme"),
            None
        );
        assert_eq!(
            validate_plaintext_url("postgres://db:5432/app").expect("dsn"),
            None
        );

        let plain = validate_plaintext_url("https://Example.COM/login?next=%2F")
            .expect("https")
            .expect("origin");
        assert_eq!(plain.as_str(), "https://example.com");
        assert_eq!(plain.to_string(), "https://example.com");

        let explicit_default = validate_plaintext_url("https://example.com:443/")
            .expect("https default port")
            .expect("origin");
        assert_eq!(explicit_default.as_str(), "https://example.com");

        let http_default = validate_plaintext_url("http://example.com:80")
            .expect("http default port")
            .expect("origin");
        assert_eq!(http_default.as_str(), "http://example.com");

        let custom_port = validate_plaintext_url("HTTP://Panel.Example.com:8443/admin")
            .expect("custom port")
            .expect("origin");
        assert_eq!(custom_port.as_str(), "http://panel.example.com:8443");

        let ipv6 = validate_plaintext_url("https://[2001:DB8::1]:8443/x")
            .expect("ipv6")
            .expect("origin");
        assert_eq!(ipv6.as_str(), "https://[2001:db8::1]:8443");

        let ipv6_bare = validate_plaintext_url("http://[::1]/")
            .expect("ipv6 bare")
            .expect("origin");
        assert_eq!(ipv6_bare.as_str(), "http://[::1]");

        let localhost = validate_plaintext_url("http://localhost:8787/health")
            .expect("localhost")
            .expect("origin");
        assert_eq!(localhost.as_str(), "http://localhost:8787");
    }

    #[test]
    fn url_origin_rejects_userinfo_and_malformed_authorities() {
        for raw in [
            "https://user@example.com/",
            "https://user:pass@example.com/",
            "https://example.com@evil.example/",
            "http://@example.com/",
            "https://:8443/",
            "https:///path",
            "https://example.com:/x",
            "https://example.com:0/x",
            "https://example.com:65536/x",
            "https://example.com:080/x",
            "https://example.com:+80/x",
            "https://example.com:8o/x",
            "https://example..com/x",
            "https://.example.com/x",
            "https://example.com./x",
            "https://[::1/x",
            "https://[zz::1]/x",
            "https://[2001:db8::1]junk/x",
        ] {
            assert_eq!(
                validate_plaintext_url(raw),
                Err(UriError::InvalidOrigin),
                "{raw:?} must be rejected"
            );
        }
        assert_eq!(
            validate_plaintext_url("https://exa mple.com/x"),
            Err(UriError::InvalidUrl)
        );
        assert_eq!(
            validate_plaintext_url("https://exa\tmple.com/"),
            Err(UriError::InvalidUrl)
        );
        assert_eq!(
            validate_plaintext_url(&format!(
                "https://example.com/{}",
                "a".repeat(MAX_URL_BYTES)
            )),
            Err(UriError::InvalidUrl)
        );
    }

    #[test]
    fn http_scheme_requires_canonical_slashes_and_rejects_backslash_authority() {
        // Browser-normalized forms without "//" must never bypass userinfo rejection.
        for raw in [
            "http:user@evil.com",
            "https:\\user@evil.com",
            "HTTPS:example.com",
            "http:example.com",
            "https:/example.com",
            "https:\\\\example.com",
            "https://example.com\\@evil.com/",
            "https://user\\@example.com/",
        ] {
            assert_eq!(
                validate_plaintext_url(raw),
                Err(UriError::InvalidOrigin),
                "{raw:?} must be rejected"
            );
        }
        // Valid non-HTTP schemes carry no browser origin (userinfo allowed there).
        assert_eq!(
            validate_plaintext_url("ssh://git@example.com/repo.git").expect("ssh"),
            None
        );
        assert_eq!(
            validate_plaintext_url("mailto:user@example.com").expect("mailto"),
            None
        );
        assert_eq!(
            validate_plaintext_url("postgres://db:5432/app").expect("postgres"),
            None
        );
        // Canonical uppercase HTTP still derives a lowercase origin.
        assert_eq!(
            validate_plaintext_url("HTTPS://EXAMPLE.COM/x")
                .expect("uppercase https")
                .expect("origin")
                .as_str(),
            "https://example.com"
        );
    }

    #[test]
    fn url_origin_respects_origin_byte_bound() {
        let long_host = format!("{}.example.com", "a".repeat(240));
        let derived = validate_plaintext_url(&format!("https://{long_host}:8443/x"))
            .expect("within url bound")
            .expect("origin");
        assert!(derived.as_str().len() <= MAX_URL_ORIGIN_BYTES);

        let over_host = format!("[{}]", ":".repeat(400));
        assert_eq!(
            validate_plaintext_url(&format!("https://{over_host}/x")),
            Err(UriError::InvalidOrigin)
        );
    }

    #[test]
    fn address_types_serialize_as_canonical_strings() {
        let uri = VgUri::parse("vg://prod/prod/api/stripe-key#attachment:crt.pem").expect("uri");
        assert_eq!(
            serde_json::to_string(&uri).expect("json"),
            "\"vg://prod/prod/api/stripe-key#attachment:crt.pem\""
        );
        assert_eq!(
            serde_json::to_string(&VaultSlug::parse("prod").expect("slug")).expect("json"),
            "\"prod\""
        );
        assert_eq!(
            serde_json::to_string(&VgSelector::parse("attachment:crt.pem").expect("selector"))
                .expect("json"),
            "\"attachment:crt.pem\""
        );
        let origin = validate_plaintext_url("https://example.com")
            .expect("url")
            .expect("origin");
        assert_eq!(
            serde_json::to_string(&origin).expect("json"),
            "\"https://example.com\""
        );
    }

    #[test]
    fn error_display_is_static_and_never_echoes_input() {
        let errors = [
            UriError::InvalidSlug,
            UriError::InvalidPath,
            UriError::InvalidUri,
            UriError::InvalidSelector,
            UriError::InvalidUrl,
            UriError::InvalidOrigin,
        ];
        for error in errors {
            let rendered = error.to_string();
            assert_ne!(rendered, "");
            assert!(!rendered.contains('/'));
        }
    }
}
