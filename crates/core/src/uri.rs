//! Validated vault slugs, hierarchical item paths, and canonical `vg://` URIs.

use std::fmt;

use crate::types::VaultSecretKind;

/// Maximum UTF-8 byte length of a [`VaultPath`].
pub const MAX_VAULT_PATH_BYTES: usize = 1024;
/// Maximum byte length of a [`VaultSlug`].
pub const MAX_VAULT_SLUG_BYTES: usize = 64;
/// Maximum byte length of a [`VgUri`] `#field` fragment.
pub const MAX_URI_FRAGMENT_BYTES: usize = 128;

/// Error returned when parsing a [`VaultSlug`], [`VaultPath`], or [`VgUri`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriError {
    /// Vault slug is empty, too long, or contains disallowed characters.
    InvalidSlug,
    /// Item path violates length, segment, control-byte, traversal, or delimiter rules.
    InvalidPath,
    /// URI scheme is not `vg://`, or the authority/kind/path structure is malformed.
    InvalidUri,
    /// Item kind segment is outside `{secrets, logins, keys, certificates, notes, passkeys}`.
    UnknownKind,
    /// Fragment `#field` is empty, malformed, or forbidden for `keys`/`certificates`.
    InvalidFragment,
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlug => f.write_str("invalid vault slug"),
            Self::InvalidPath => f.write_str("invalid vault path"),
            Self::InvalidUri => f.write_str("invalid vg URI"),
            Self::UnknownKind => f.write_str("unknown vault item kind in URI"),
            Self::InvalidFragment => f.write_str("invalid or disallowed URI fragment"),
        }
    }
}

impl std::error::Error for UriError {}

/// Validated lowercase ASCII vault slug (`1..=64` bytes, `[a-z0-9-]`, no leading/trailing `-`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VaultSlug(String);

impl VaultSlug {
    /// Parse and validate a vault slug matching the schema `CHECK` constraint.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidSlug`] if empty, longer than 64 bytes, containing non-`[a-z0-9-]`,
    /// or starting/ending with `-`.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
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
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated slug string.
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

/// Validated hierarchical vault item path (`1..=1024` UTF-8 bytes).
///
/// Rejects empty paths, empty segments (`//`), leading/trailing `/`, `.` and `..` segments,
/// `?`, `#`, NUL (`0x00`), ASCII control bytes (`0x01..=0x1F`, `0x7F`), and non-ASCII
/// Unicode control characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VaultPath(String);

impl VaultPath {
    /// Parse and validate a [`VaultPath`].
    ///
    /// # Errors
    /// Returns [`UriError::InvalidPath`] if any structural or character rule fails.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_VAULT_PATH_BYTES {
            return Err(UriError::InvalidPath);
        }
        if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
            return Err(UriError::InvalidPath);
        }
        if raw
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b == b'?' || b == b'#')
        {
            return Err(UriError::InvalidPath);
        }
        if raw.chars().any(char::is_control) {
            return Err(UriError::InvalidPath);
        }
        for segment in raw.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(UriError::InvalidPath);
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VaultPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for VaultPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Canonical `vg://<vault-slug>/<kind>/<path>[#<field>]` item reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VgUri {
    /// Target vault slug.
    pub vault_slug: VaultSlug,
    /// Secret kind (`secrets`, `logins`, `keys`, `certificates`, `notes`, or `passkeys`).
    pub kind: VaultSecretKind,
    /// Validated hierarchical secret path.
    pub path: VaultPath,
    /// Optional `#field` selector (strictly forbidden for `Key` and `Certificate`).
    pub field: Option<String>,
}

impl VgUri {
    /// Construct and validate a [`VgUri`] from typed parts.
    ///
    /// # Errors
    /// Returns [`UriError::InvalidFragment`] if `field` is supplied on `Key` or `Certificate`
    /// or violates fragment bounds/characters.
    pub fn new(
        vault_slug: VaultSlug,
        kind: VaultSecretKind,
        path: VaultPath,
        field: Option<String>,
    ) -> Result<Self, UriError> {
        if let Some(frag) = &field {
            validate_fragment(kind, frag)?;
        }
        Ok(Self {
            vault_slug,
            kind,
            path,
            field,
        })
    }

    /// Parse a canonical `vg://<vault-slug>/<kind>/<path>[#<field>]` URI.
    ///
    /// # Errors
    /// Returns [`UriError`] if the scheme, slug, kind, path, or fragment is invalid,
    /// including `#field` fragments on `keys` or `certificates` URIs.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        let rest = raw.strip_prefix("vg://").ok_or(UriError::InvalidUri)?;
        if rest.contains('?') {
            return Err(UriError::InvalidUri);
        }
        let (slug_str, after_slug) = rest.split_once('/').ok_or(UriError::InvalidUri)?;
        let vault_slug = VaultSlug::parse(slug_str)?;

        let (kind_and_path, fragment) = match after_slug.split_once('#') {
            Some((before, frag)) => (before, Some(frag)),
            None => (after_slug, None),
        };

        let (kind_str, path_str) = kind_and_path.split_once('/').ok_or(UriError::InvalidUri)?;
        let kind = match kind_str {
            "secrets" => VaultSecretKind::Secret,
            "logins" => VaultSecretKind::Login,
            "keys" => VaultSecretKind::Key,
            "certificates" => VaultSecretKind::Certificate,
            "notes" => VaultSecretKind::Note,
            "passkeys" => VaultSecretKind::Passkey,
            _ => return Err(UriError::UnknownKind),
        };

        let path = VaultPath::parse(path_str)?;
        let field = match fragment {
            Some(frag) => {
                validate_fragment(kind, frag)?;
                Some(frag.to_owned())
            }
            None => None,
        };

        Ok(Self {
            vault_slug,
            kind,
            path,
            field,
        })
    }
}

fn validate_fragment(kind: VaultSecretKind, fragment: &str) -> Result<(), UriError> {
    if matches!(kind, VaultSecretKind::Key | VaultSecretKind::Certificate) {
        return Err(UriError::InvalidFragment);
    }
    if fragment.is_empty()
        || fragment.len() > MAX_URI_FRAGMENT_BYTES
        || fragment
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b == b'#' || b == b'?')
        || fragment.chars().any(char::is_control)
    {
        return Err(UriError::InvalidFragment);
    }
    Ok(())
}

impl fmt::Display for VgUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "vg://{}/{}/{}",
            self.vault_slug,
            self.kind.uri_segment(),
            self.path
        )?;
        if let Some(field) = &self.field {
            write!(f, "#{field}")?;
        }
        Ok(())
    }
}
