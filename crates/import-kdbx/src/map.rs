//! `KeePass` tree mapped into a redacted, editable bundle.

use std::collections::BTreeSet;
use std::fmt;

use neotales_keepass::{
    Attachment, BinaryPool, CustomData, Entry, Field, Group, KdbxReadLimits, KdbxTimestamp,
    KdbxUuid, KeePassDatabase, KeePassTimes, KeePassXcOtp, OtpAlgorithm, OtpDigits, OtpKind,
    OtpUri, ProtectedValue,
};

use crate::limits::{
    MAX_ATTACHMENTS_PER_ENTRY, MAX_CUSTOM_FIELDS, MAX_NAME_BYTES, MAX_TAGS, MAX_TEXT_BYTES,
    MAX_XML_DEPTH,
};
use crate::{KdbxImportError, REDACTED, map_kdbx_error};

const MAX_GROUP_SEGMENTS: usize = 16;
const RESERVED_KEYS: &[&str] = &["Title", "UserName", "Password", "URL", "Notes", "otp"];
const OTP_FIELD_KEYS: &[&str] = &[
    "otp",
    "TimeOtp-Secret-Base32",
    "TimeOtp-Secret",
    "TimeOtp-Algorithm",
    "TimeOtp-Length",
    "TimeOtp-Period",
    "HmacOtp-Secret-Base32",
    "HmacOtp-Secret",
    "HmacOtp-Counter",
];

/// UTF-8 secret. `Debug` is [`REDACTED`]. There is no `Display`.
pub struct SecretText(zeroize::Zeroizing<String>);

impl SecretText {
    /// Copies `text` into a zeroizing buffer.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(zeroize::Zeroizing::new(text.into()))
    }

    /// Borrows the secret text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Byte length of the UTF-8 text.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the text is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretText(")?;
        formatter.write_str(REDACTED)?;
        formatter.write_str(")")
    }
}

/// Secret bytes. `Debug` is [`REDACTED`]. There is no `Display`.
pub struct SecretBytes(zeroize::Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Copies `bytes` into a zeroizing buffer.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut out = zeroize::Zeroizing::new(vec![0_u8; bytes.len()]);
        out.copy_from_slice(bytes);
        Self(out)
    }

    /// Borrows the secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Number of secret bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBytes(")?;
        formatter.write_str(REDACTED)?;
        formatter.write_str(")")
    }
}

/// A custom-field value. Text is preferred; non-UTF-8 is kept as bytes.
pub enum KdbxFieldValue {
    /// UTF-8 field value.
    Text(SecretText),
    /// Non-UTF-8 field value.
    Bytes(SecretBytes),
}

impl KdbxFieldValue {
    /// Borrow the value as text when it is valid UTF-8.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text.as_str()),
            Self::Bytes(bytes) => std::str::from_utf8(bytes.expose()).ok(),
        }
    }

    /// Borrow the raw value bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_str().as_bytes(),
            Self::Bytes(bytes) => bytes.expose(),
        }
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Returns whether the value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for KdbxFieldValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KdbxFieldValue(")?;
        formatter.write_str(REDACTED)?;
        formatter.write_str(")")
    }
}

/// Vault kind inferred from an entry. This is a hint for callers, not a second store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KdbxItemKind {
    /// Username, password, or URL is present, and the payload is not a key.
    Login,
    /// Notes are the only content.
    Note,
    /// A recognized PEM or OpenSSH private key was found. Recognition failure is not a key.
    Key,
    /// A PEM certificate was found and the entry is not a login.
    Certificate,
    /// Anything else, including custom fields without a more specific kind.
    Secret,
}

impl KdbxItemKind {
    /// Stable name shared with `VaultSecretKind` (`certificate`, not `cert`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Note => "note",
            Self::Key => "key",
            Self::Certificate => "certificate",
            Self::Secret => "secret",
        }
    }
}

impl fmt::Display for KdbxItemKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Maximum UTF-8 byte length of a Mark 2 tag key (`64`).
pub const MAX_MARK2_TAG_KEY_BYTES: usize = 64;
/// Maximum UTF-8 byte length of a Mark 2 tag value (`128`).
pub const MAX_MARK2_TAG_VALUE_BYTES: usize = 128;
/// Maximum number of strict `key=value` Mark 2 tags per secret (`64`).
pub const MAX_MARK2_TAGS_PER_SECRET: usize = 64;
/// Tag key under which legacy bare `KeePass` tags are preserved by
/// [`convert_tags_to_mark2`] (`bare` becomes `kdbx=bare`).
pub const MARK2_LEGACY_TAG_KEY: &str = "kdbx";

/// Mark 2 secret template type inferred for a `KeePass` entry.
///
/// This is the Mark 2 `vault_secret.secret_type` vocabulary (the seeded
/// built-in templates other than `device`, which has no distinct `KeePass`
/// shape and therefore maps to the default `login`). [`KdbxEntry::secret_type`]
/// documents the deterministic inference precedence; [`Self::Login`] is the
/// default for every entry that matches no more specific shape.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum KdbxSecretType {
    /// Username/password/url login credentials (the default).
    #[default]
    Login,
    /// A bare API key or access token with no login material.
    ApiKey,
    /// An SSH private key, optionally with passphrase/public-key fields.
    Ssh,
    /// A Wi-Fi network password (SSID is the leaf key).
    Wifi,
    /// Database credentials with host/port/type fields or a database URL.
    Database,
    /// A payment card (`cvv`/`exp`-shaped fields present).
    CreditCard,
    /// A bank account (`routing`/`iban`/`swift`/`account_type` present).
    BankAccount,
    /// A social security number (`dob` present or SSN-shaped value).
    Ssn,
}

impl KdbxSecretType {
    /// Every Mark 2 secret type this crate can infer, in template order.
    pub const ALL: [Self; 8] = [
        Self::Login,
        Self::ApiKey,
        Self::Ssh,
        Self::Wifi,
        Self::Database,
        Self::CreditCard,
        Self::BankAccount,
        Self::Ssn,
    ];

    /// Stable Mark 2 `secret_type` string (`login`, `api_key`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::ApiKey => "api_key",
            Self::Ssh => "ssh",
            Self::Wifi => "wifi",
            Self::Database => "database",
            Self::CreditCard => "credit_card",
            Self::BankAccount => "bank_account",
            Self::Ssn => "ssn",
        }
    }

    /// Parse a Mark 2 `secret_type` string.
    ///
    /// Returns `None` for `device`, custom template identifiers, and every
    /// other value this crate cannot represent; callers must fall back to
    /// [`Self::Login`] instead of guessing.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "login" => Some(Self::Login),
            "api_key" => Some(Self::ApiKey),
            "ssh" => Some(Self::Ssh),
            "wifi" => Some(Self::Wifi),
            "database" => Some(Self::Database),
            "credit_card" => Some(Self::CreditCard),
            "bank_account" => Some(Self::BankAccount),
            "ssn" => Some(Self::Ssn),
            _ => None,
        }
    }
}

impl fmt::Display for KdbxSecretType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One strict Mark 2 `key=value` tag (`vault_secret_tag` row).
///
/// The key is lowercase ASCII `[a-z0-9][a-z0-9._-]{0,63}` and the value is
/// `1..=128` UTF-8 bytes with no controls. Bare tags without `=` are never
/// represented by this type; see [`convert_tags_to_mark2`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct KdbxMark2Tag {
    /// Tag key.
    pub key: String,
    /// Tag value (internal `=` characters are preserved).
    pub value: String,
}

impl KdbxMark2Tag {
    /// Validate and build a tag from already-split parts.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] on any key/value violation.
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Result<Self, KdbxImportError> {
        let tag = Self {
            key: key.into(),
            value: value.into(),
        };
        tag.validate()?;
        Ok(tag)
    }

    /// Parse a strict `key=value` pair: split on the first `=`, trim both
    /// sides, and validate. Bare tags without `=` are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] for a bare tag or any key/value
    /// violation. NFC validation of the value is performed by
    /// `vaelguard-core::parse_tag_pair` at vault insert time.
    pub fn parse_pair(raw: &str) -> Result<Self, KdbxImportError> {
        let (key, value) = raw.split_once('=').ok_or(KdbxImportError::Invalid)?;
        Self::new(key.trim(), value.trim())
    }

    /// Validate the tag key and value bounds and characters.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] on any violation.
    pub fn validate(&self) -> Result<(), KdbxImportError> {
        validate_mark2_tag_key(&self.key)?;
        validate_mark2_tag_value(&self.value)
    }

    /// Canonical `key=value` rendering.
    #[must_use]
    pub fn as_pair(&self) -> String {
        format!("{}={}", self.key, self.value)
    }
}

impl fmt::Display for KdbxMark2Tag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}={}", self.key, self.value)
    }
}

/// Validate a Mark 2 tag key (`[a-z0-9][a-z0-9._-]{0,63}`, `1..=64` bytes).
///
/// # Errors
///
/// Returns [`KdbxImportError::Invalid`] on any violation.
pub fn validate_mark2_tag_key(key: &str) -> Result<(), KdbxImportError> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_MARK2_TAG_KEY_BYTES
        || !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        || !bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(KdbxImportError::Invalid);
    }
    Ok(())
}

/// Validate a Mark 2 tag value (`1..=128` UTF-8 bytes, no controls).
///
/// # Errors
///
/// Returns [`KdbxImportError::Invalid`] on any violation.
pub fn validate_mark2_tag_value(value: &str) -> Result<(), KdbxImportError> {
    if value.is_empty()
        || value.len() > MAX_MARK2_TAG_VALUE_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(KdbxImportError::Invalid);
    }
    Ok(())
}

/// Result of converting raw `KeePass` tags to strict Mark 2 `key=value` tags.
///
/// Nothing is dropped silently: every input tag is accounted for in exactly
/// one of `tags` (converted, deduplicated), `legacy_bare_tags` (bare tags
/// additionally mapped to `kdbx=<tag>` and listed here with their original
/// spelling), `invalid_tags` (tags that cannot become Mark 2 pairs), or
/// `overflow_tags` (valid pairs beyond [`MAX_MARK2_TAGS_PER_SECRET`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KdbxTagConversion {
    /// Strict Mark 2 pairs ready for `vault_secret_tag` (after the caller's
    /// Mark 2 NFC re-validation at insert time).
    pub tags: Vec<KdbxMark2Tag>,
    /// Original bare `KeePass` tags (no `=`) that were mapped to
    /// `kdbx=<tag>` pairs in `tags`.
    pub legacy_bare_tags: Vec<String>,
    /// Tags that are neither valid `key=value` pairs nor mappable bare tags.
    pub invalid_tags: Vec<String>,
    /// Valid pairs dropped only because `tags` reached the Mark 2 cap.
    pub overflow_tags: Vec<String>,
}

impl KdbxTagConversion {
    /// Whether every input tag converted cleanly (nothing invalid/overflow).
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.invalid_tags.is_empty() && self.overflow_tags.is_empty()
    }
}

/// Convert raw `KeePass` tags to strict Mark 2 `key=value` tags.
///
/// - `key=value` pairs are split on the first `=`, trimmed, and validated
///   against the Mark 2 tag grammar; internal `=` in the value is preserved.
/// - Legacy bare tags (no `=`) are mapped explicitly to `kdbx=<tag>` so the
///   `vault_secret_tag` table never receives a bare tag, and their original
///   spelling is listed in [`KdbxTagConversion::legacy_bare_tags`].
/// - Tags with an invalid key, an empty/oversized/control-bearing value, or
///   a NUL byte are listed in `invalid_tags`; valid pairs past the
///   [`MAX_MARK2_TAGS_PER_SECRET`] cap are listed in `overflow_tags`.
///   Exact duplicate pairs are deduplicated (Mark 2 semantics).
#[must_use]
pub fn convert_tags_to_mark2(raw_tags: &[String]) -> KdbxTagConversion {
    let mut conversion = KdbxTagConversion::default();
    for raw in raw_tags {
        if raw.contains('\0') {
            conversion.invalid_tags.push(raw.clone());
            continue;
        }
        let trimmed = raw.trim();
        let (pair, is_bare) = if let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            if validate_mark2_tag_key(key).is_err() || validate_mark2_tag_value(value).is_err() {
                conversion.invalid_tags.push(raw.clone());
                continue;
            }
            (
                KdbxMark2Tag {
                    key: key.to_owned(),
                    value: value.to_owned(),
                },
                false,
            )
        } else if validate_mark2_tag_value(trimmed).is_ok() {
            (
                KdbxMark2Tag {
                    key: MARK2_LEGACY_TAG_KEY.to_owned(),
                    value: trimmed.to_owned(),
                },
                true,
            )
        } else {
            conversion.invalid_tags.push(raw.clone());
            continue;
        };
        if conversion.tags.contains(&pair) {
            continue;
        }
        if conversion.tags.len() >= MAX_MARK2_TAGS_PER_SECRET {
            conversion.overflow_tags.push(raw.clone());
            continue;
        }
        if is_bare {
            conversion.legacy_bare_tags.push(raw.clone());
        }
        conversion.tags.push(pair);
    }
    conversion
}

/// Render Mark 2 tags back to raw `KeePass` tag strings (`key=value` each).
#[must_use]
pub fn kdbx_tags_from_mark2(tags: &[KdbxMark2Tag]) -> Vec<String> {
    tags.iter().map(KdbxMark2Tag::as_pair).collect()
}

/// TOTP or HOTP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KdbxOtpKind {
    /// Time-based one-time password.
    Totp,
    /// Counter-based one-time password.
    Hotp,
}

/// HMAC algorithm for an OTP seed. The seed itself is not stored beside this enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KdbxOtpAlgorithm {
    /// HMAC-SHA-1.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// OTP parameters. The seed lives only in [`KdbxOtp::uri`].
pub struct KdbxOtp {
    /// TOTP or HOTP.
    pub kind: KdbxOtpKind,
    /// HMAC algorithm.
    pub algorithm: KdbxOtpAlgorithm,
    /// Code width.
    pub digits: u8,
    /// TOTP step, in seconds.
    pub period: Option<u64>,
    /// HOTP counter.
    pub counter: Option<u64>,
    /// Account label. Not the seed.
    pub account: String,
    /// Optional issuer. Not the seed.
    pub issuer: Option<String>,
    /// `otpauth://` URI, including the seed.
    pub uri: SecretText,
}

impl fmt::Debug for KdbxOtp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KdbxOtp")
            .field("kind", &self.kind)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("counter", &self.counter)
            .field("account", &self.account)
            .field("issuer", &self.issuer)
            .field("uri", &REDACTED)
            .finish()
    }
}

/// One custom string or binary field.
pub struct KdbxCustomField {
    /// Field name. Not a secret.
    pub key: String,
    /// Field value.
    pub value: KdbxFieldValue,
    /// `KeePass` inner-stream `Protected` flag from the source file.
    ///
    /// `true` maps to Mark 2 `storage = 'sealed'` (`encrypted`); `false`
    /// maps to Mark 2 `storage = 'plain'`. Export preserves the flag.
    pub protected: bool,
}

impl KdbxCustomField {
    /// A custom field protected by the KDBX inner stream (secure default).
    #[must_use]
    pub fn new(key: impl Into<String>, value: KdbxFieldValue) -> Self {
        Self {
            key: key.into(),
            value,
            protected: true,
        }
    }

    /// Mark 2 terminology for [`Self::protected`]: this field must be stored
    /// sealed (`storage = 'sealed'`) rather than as a plaintext field row.
    #[must_use]
    pub const fn encrypted(&self) -> bool {
        self.protected
    }
}

impl fmt::Debug for KdbxCustomField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KdbxCustomField")
            .field("key", &self.key)
            .field("value", &REDACTED)
            .field("protected", &self.protected)
            .finish()
    }
}

/// An attachment. The name is metadata; the bytes are secret.
pub struct KdbxAttachment {
    /// File name.
    pub name: String,
    /// Payload bytes.
    pub bytes: SecretBytes,
}

impl fmt::Debug for KdbxAttachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KdbxAttachment")
            .field("name", &self.name)
            .field("bytes", &REDACTED)
            .finish()
    }
}

/// One `KeePass` entry projected into vaelguard kinds.
pub struct KdbxEntry {
    /// `KeePass` UUID bytes. Not a secret.
    pub id: [u8; 16],
    /// Entry title. The last path segment.
    pub title: String,
    /// Username. Listed as metadata; not a password.
    pub username: String,
    /// Password bytes. Empty means absent.
    pub password: Option<SecretBytes>,
    /// URL. Listed as metadata.
    pub url: String,
    /// Notes.
    pub notes: Option<SecretText>,
    /// OTP, when a `KeePassXC` or `KeePass` 2.x OTP field parsed.
    pub otp: Option<KdbxOtp>,
    /// Non-standard string fields.
    pub custom_fields: Vec<KdbxCustomField>,
    /// Raw `KeePass` tags, preserved verbatim for lossless KDBX round-trip.
    /// A tag cannot contain `;`. Use [`Self::mark2_tags`] for the strict
    /// Mark 2 `key=value` projection; bare tags are never silently treated
    /// as Mark 2 pairs.
    pub tags: Vec<String>,
    /// Unix expiry, set only when `KeePass` expiry is enabled.
    pub expires_unix: Option<i64>,
    /// Attachment payloads.
    pub attachments: Vec<KdbxAttachment>,
}

impl KdbxEntry {
    /// An entry with no secrets. The id is all zeros until the caller sets one.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            id: [0; 16],
            title: title.into(),
            username: String::new(),
            password: None,
            url: String::new(),
            notes: None,
            otp: None,
            custom_fields: Vec::new(),
            tags: Vec::new(),
            expires_unix: None,
            attachments: Vec::new(),
        }
    }

    /// Password as UTF-8, if it is UTF-8.
    #[must_use]
    pub fn password_text(&self) -> Option<&str> {
        self.password
            .as_ref()
            .and_then(|password| std::str::from_utf8(password.expose()).ok())
    }

    /// Kind hint. Key and certificate recognition requires a header at the start of a payload.
    #[must_use]
    pub fn kind(&self) -> KdbxItemKind {
        if self.payloads().any(is_private_key) {
            return KdbxItemKind::Key;
        }
        let login = self.has_login_material();
        if !login && self.payloads().any(is_pem_certificate) {
            return KdbxItemKind::Certificate;
        }
        if login {
            return KdbxItemKind::Login;
        }
        if self.is_notes_only() {
            return KdbxItemKind::Note;
        }
        KdbxItemKind::Secret
    }

    /// Mark 2 secret template type for this entry.
    ///
    /// Deterministic precedence (first match wins):
    ///
    /// 1. An explicit Mark 2 tag hint: a converted tag with key `type`,
    ///    `secret_type`, or `kind` whose value parses as a
    ///    [`KdbxSecretType`].
    /// 2. [`KdbxSecretType::Ssh`]: any payload (password, notes, custom
    ///    field, or attachment) starts with a recognized private-key
    ///    header, or a `private_key`/`public_key`/`passphrase` custom
    ///    field is present.
    /// 3. [`KdbxSecretType::CreditCard`]: a `cvv`/`csv`/`exp` (or
    ///    `card_number`) custom field is present.
    /// 4. [`KdbxSecretType::BankAccount`]: a `routing`/`iban`/`swift`/
    ///    `account_type`/`account_number` custom field is present.
    /// 5. [`KdbxSecretType::Ssn`]: an `ssn`/`dob` custom field is present,
    ///    or the password is SSN-shaped (`NNN-NN-NNNN`).
    /// 6. [`KdbxSecretType::Wifi`]: an `ssid` custom field is present, or a
    ///    security-type field names `WPA`/`WEP`/`Enterprise`.
    /// 7. [`KdbxSecretType::Database`]: the URL scheme is a database
    ///    scheme, both `host` and `port` custom fields are present, or a
    ///    database-type field is present.
    /// 8. [`KdbxSecretType::ApiKey`]: no username/URL login material, plus
    ///    an `api_key`/`token`-shaped custom field.
    /// 9. [`KdbxSecretType::Login`] (default).
    ///
    /// Custom-field keys are matched after ASCII-lowercasing and mapping
    /// `-`/space to `_`. Certificates have no secret template: entries
    /// whose [`Self::kind`] is [`KdbxItemKind::Certificate`] belong to the
    /// Mark 2 Certs domain and must be routed there by the caller before
    /// consulting this mapping.
    #[must_use]
    pub fn secret_type(&self) -> KdbxSecretType {
        for tag in self.mark2_tags().tags {
            if matches!(tag.key.as_str(), "type" | "secret_type" | "kind")
                && let Some(secret_type) = KdbxSecretType::parse(&tag.value)
            {
                return secret_type;
            }
        }
        if self.payloads().any(is_private_key)
            || self.has_custom_field(&["private_key", "public_key", "passphrase"])
        {
            return KdbxSecretType::Ssh;
        }
        if self.has_custom_field(&["cvv", "csv", "exp", "card_number", "cardnumber"]) {
            return KdbxSecretType::CreditCard;
        }
        if self.has_custom_field(&[
            "routing",
            "iban",
            "swift",
            "bic",
            "account_type",
            "account_number",
            "bank_account",
        ]) {
            return KdbxSecretType::BankAccount;
        }
        if self.has_custom_field(&["ssn", "social_security", "social_security_number", "dob"])
            || self
                .password
                .as_ref()
                .is_some_and(|password| is_ssn_shaped(password.expose()))
        {
            return KdbxSecretType::Ssn;
        }
        if self.has_custom_field(&["ssid"]) || self.has_wifi_security_field() {
            return KdbxSecretType::Wifi;
        }
        if is_database_url(&self.url)
            || (self.has_custom_field(&["host"]) && self.has_custom_field(&["port"]))
            || self.has_custom_field(&["database_type", "db_type", "dbtype", "db_engine"])
        {
            return KdbxSecretType::Database;
        }
        if self.username.is_empty()
            && self.url.is_empty()
            && self.has_custom_field(&[
                "api_key",
                "apikey",
                "access_token",
                "auth_token",
                "secret_key",
                "token",
            ])
        {
            return KdbxSecretType::ApiKey;
        }
        KdbxSecretType::Login
    }

    /// Strict Mark 2 tag projection of [`Self::tags`]; see
    /// [`convert_tags_to_mark2`] for how bare/invalid tags are reported.
    #[must_use]
    pub fn mark2_tags(&self) -> KdbxTagConversion {
        convert_tags_to_mark2(&self.tags)
    }

    /// Replace the raw tags with the renderings of strict Mark 2 tags.
    pub fn set_tags_from_mark2(&mut self, tags: &[KdbxMark2Tag]) {
        self.tags = kdbx_tags_from_mark2(tags);
    }

    fn has_custom_field(&self, normalized_keys: &[&str]) -> bool {
        self.custom_fields
            .iter()
            .any(|field| normalized_keys.contains(&normalized_field_key(&field.key).as_str()))
    }

    fn has_wifi_security_field(&self) -> bool {
        self.custom_fields
            .iter()
            .filter(|field| {
                matches!(
                    normalized_field_key(&field.key).as_str(),
                    "type" | "security_type" | "wifi_type" | "security"
                )
            })
            .filter_map(|field| field.value.as_text())
            .any(|text| {
                let upper = text.trim().to_ascii_uppercase();
                upper.starts_with("WPA") || upper.starts_with("WEP") || upper.contains("ENTERPRISE")
            })
    }

    fn has_login_material(&self) -> bool {
        !self.username.is_empty()
            || self
                .password
                .as_ref()
                .is_some_and(|password| !password.is_empty())
            || !self.url.is_empty()
    }

    fn is_notes_only(&self) -> bool {
        self.notes.as_ref().is_some_and(|notes| !notes.is_empty())
            && !self.has_login_material()
            && self.otp.is_none()
            && self.custom_fields.is_empty()
            && self.attachments.is_empty()
    }

    fn payloads(&self) -> impl Iterator<Item = &[u8]> {
        let password = self
            .password
            .as_ref()
            .map(SecretBytes::expose)
            .filter(|bytes| !bytes.is_empty());
        let notes = self
            .notes
            .as_ref()
            .map(|notes| notes.as_str().as_bytes())
            .filter(|bytes| !bytes.is_empty());
        let fields = self
            .custom_fields
            .iter()
            .map(|field| field.value.as_bytes());
        let attachments = self.attachments.iter().map(|item| item.bytes.expose());
        password
            .into_iter()
            .chain(notes)
            .chain(fields)
            .chain(attachments)
    }
}

impl fmt::Debug for KdbxEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KdbxEntry")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("url", &self.url)
            .field("kind", &self.kind())
            .field("tags", &self.tags)
            .field("expires_unix", &self.expires_unix)
            .field("password", &REDACTED)
            .field("notes", &REDACTED)
            .field("otp", &REDACTED)
            .field("custom_fields", &REDACTED)
            .field("attachments", &REDACTED)
            .finish()
    }
}

/// A group. Names and notes are metadata; secrets live on entries.
#[derive(Debug)]
pub struct KdbxGroup {
    /// Group name.
    pub name: String,
    /// Group notes. `KeePass` does not treat these as protected secrets.
    pub notes: String,
    /// Group tags.
    pub tags: Vec<String>,
    /// Child groups, in file order.
    pub groups: Vec<KdbxGroup>,
    /// Child entries, in file order.
    pub entries: Vec<KdbxEntry>,
}

impl KdbxGroup {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            notes: String::new(),
            tags: Vec::new(),
            groups: Vec::new(),
            entries: Vec::new(),
        }
    }
}

/// Metadata for one item. Secret payloads are not copied here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KdbxItemMeta {
    /// Entry UUID.
    pub id: [u8; 16],
    /// Canonical path. Pass this to [`KdbxBundle::get`].
    pub path: String,
    /// Entry title.
    pub title: String,
    /// Username.
    pub username: String,
    /// URL.
    pub url: String,
    /// Inferred kind.
    pub kind: KdbxItemKind,
    /// Inferred Mark 2 secret template type.
    pub secret_type: KdbxSecretType,
    /// Raw `KeePass` tags (verbatim).
    pub tags: Vec<String>,
    /// Strict Mark 2 `key=value` tags converted from `tags` (bare tags are
    /// present as `kdbx=<tag>` pairs; use [`KdbxEntry::mark2_tags`] for the
    /// full conversion report including invalid/overflow tags).
    pub mark2_tags: Vec<KdbxMark2Tag>,
    /// Unix expiry, if enabled.
    pub expires_unix: Option<i64>,
    /// Whether a password payload is present.
    pub has_password: bool,
    /// Whether notes are present.
    pub has_notes: bool,
    /// Whether OTP parsed.
    pub has_otp: bool,
    /// Custom field names only.
    pub custom_field_keys: Vec<String>,
    /// Attachment names only.
    pub attachment_names: Vec<String>,
}

/// Editable KDBX document.
///
/// Paths are `/`-separated. The last segment is the entry title. Group names
/// come from the tree under the root and do not include the root group name.
/// `Debug` always contains [`REDACTED`] and does not print entry payloads.
pub struct KdbxBundle {
    /// Database name from `KeePass` metadata.
    pub name: String,
    root: KdbxGroup,
}

impl KdbxBundle {
    /// Empty database whose root group is named `Root`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            root: KdbxGroup::new("Root"),
        }
    }

    /// Root group. Secrets are on the entries inside it.
    #[must_use]
    pub fn root(&self) -> &KdbxGroup {
        &self.root
    }

    /// Every entry, metadata only, in pre-order.
    #[must_use]
    pub fn list(&self) -> Vec<KdbxItemMeta> {
        self.indexed()
            .into_iter()
            .map(|(path, entry)| meta_for(&path, entry))
            .collect()
    }

    /// Items whose canonical path equals `prefix` or starts with `prefix/`.
    ///
    /// An empty prefix lists everything. `.` and `..` segments are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] when `prefix` is a traversal path.
    pub fn list_prefix(&self, prefix: &str) -> Result<Vec<KdbxItemMeta>, KdbxImportError> {
        if prefix.is_empty() {
            return Ok(self.list());
        }
        reject_traversal(prefix)?;
        Ok(self
            .list()
            .into_iter()
            .filter(|item| item.path == prefix || item.path.starts_with(&format!("{prefix}/")))
            .collect())
    }

    /// One entry by canonical or logical path, including secret payloads.
    ///
    /// Logical paths (`Work/Infra/db`) work when every segment is free of `/`.
    /// Titles that contain `/` or other reserved bytes must use the canonical
    /// path from [`Self::list`]. When several entries share a title, the
    /// unsuffixed path is the first and later items use `~` plus the hex id.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] for an empty path, a trailing slash,
    /// or a `.` / `..` segment. Returns [`KdbxImportError::NotFound`] when no
    /// entry has that path.
    pub fn get(&self, path: &str) -> Result<&KdbxEntry, KdbxImportError> {
        reject_traversal(path)?;
        if let Some(entry) = self.find_canonical(path) {
            return Ok(entry);
        }
        let parsed = parse_item_path(path)?;
        self.find_named(&parsed)
    }

    /// One entry by UUID bytes.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::NotFound`] when the id is absent.
    pub fn get_by_id(&self, id: &[u8; 16]) -> Result<&KdbxEntry, KdbxImportError> {
        self.walk_entries()
            .find(|entry| entry.id == *id)
            .ok_or(KdbxImportError::NotFound)
    }

    /// Inserts or replaces the entry at `path`. Missing groups are created.
    ///
    /// The last segment becomes the entry title. A `~` plus 32 hex digits on
    /// that segment addresses one duplicate and cannot create a new row.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] for a bad path, a reserved custom
    /// field, or an id that already belongs to a different entry. Returns
    /// [`KdbxImportError::Limits`] when a field or the group depth is over the
    /// bundle ceiling.
    pub fn upsert(&mut self, path: &str, mut entry: KdbxEntry) -> Result<(), KdbxImportError> {
        reject_traversal(path)?;
        let parsed = parse_item_path(path)?;
        entry.title.clone_from(&parsed.title);
        validate_entry(&entry)?;
        if self.id_is_elsewhere(&entry.id, &parsed) {
            return Err(KdbxImportError::Invalid);
        }
        let indexes = ensure_group_indexes(&mut self.root, &parsed.groups);
        let group = group_at_mut(&mut self.root, &indexes);
        match entry_slot(group, &parsed.title, parsed.id_suffix.as_deref()) {
            Some(index) => {
                group.entries[index] = entry;
                Ok(())
            }
            None if parsed.id_suffix.is_some() => Err(KdbxImportError::Invalid),
            None => {
                group.entries.push(entry);
                Ok(())
            }
        }
    }

    /// Removes the entry at `path` and returns it.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] for a bad path and
    /// [`KdbxImportError::NotFound`] when the entry is absent.
    pub fn remove(&mut self, path: &str) -> Result<KdbxEntry, KdbxImportError> {
        reject_traversal(path)?;
        if let Some(located) = self.locate_canonical(path) {
            return Ok(take_at(&mut self.root, &located));
        }
        let parsed = parse_item_path(path)?;
        let indexes = descend_indexes(&self.root, &parsed.groups)?;
        let group = group_at(&self.root, &indexes);
        let index = entry_slot(group, &parsed.title, parsed.id_suffix.as_deref())
            .ok_or(KdbxImportError::NotFound)?;
        let group = group_at_mut(&mut self.root, &indexes);
        Ok(group.entries.remove(index))
    }

    /// Removes an entry by UUID.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::NotFound`] when the id is absent.
    pub fn remove_by_id(&mut self, id: &[u8; 16]) -> Result<KdbxEntry, KdbxImportError> {
        let located = self.locate_id(id).ok_or(KdbxImportError::NotFound)?;
        Ok(take_at(&mut self.root, &located))
    }

    /// Creates nested groups. `path` is a group path, not an entry title.
    ///
    /// # Errors
    ///
    /// Returns [`KdbxImportError::Invalid`] for a bad path and
    /// [`KdbxImportError::Limits`] when the depth ceiling is exceeded.
    pub fn ensure_group(&mut self, path: &str) -> Result<(), KdbxImportError> {
        reject_traversal(path)?;
        let names = parse_group_path(path)?;
        let _ = ensure_group_indexes(&mut self.root, &names);
        Ok(())
    }

    fn indexed(&self) -> Vec<(String, &KdbxEntry)> {
        let mut rows = Vec::new();
        collect(&self.root, &[], &mut rows);
        let mut used = BTreeSet::new();
        rows.into_iter()
            .map(|row| {
                let path = assign_path(&row.groups, row.entry, &mut used);
                (path, row.entry)
            })
            .collect()
    }

    fn find_canonical(&self, path: &str) -> Option<&KdbxEntry> {
        self.indexed()
            .into_iter()
            .find(|(candidate, _)| candidate == path)
            .map(|(_, entry)| entry)
    }

    fn locate_canonical(&self, path: &str) -> Option<Located> {
        let mut rows = Vec::new();
        collect_located(&self.root, &[], &[], &mut rows);
        let mut used = BTreeSet::new();
        for row in rows {
            let assigned = assign_path(&row.groups, row.entry, &mut used);
            if assigned == path {
                return Some(row.located);
            }
        }
        None
    }

    fn find_named(&self, parsed: &ItemPath) -> Result<&KdbxEntry, KdbxImportError> {
        let group = descend(&self.root, &parsed.groups)?;
        let index = entry_slot(group, &parsed.title, parsed.id_suffix.as_deref())
            .ok_or(KdbxImportError::NotFound)?;
        Ok(&group.entries[index])
    }

    fn locate_id(&self, id: &[u8; 16]) -> Option<Located> {
        locate_id_in(&self.root, &[], id)
    }

    fn id_is_elsewhere(&self, id: &[u8; 16], parsed: &ItemPath) -> bool {
        let Some(owner) = self.locate_id(id) else {
            return false;
        };
        let Ok(indexes) = descend_indexes(&self.root, &parsed.groups) else {
            return true;
        };
        let group = group_at(&self.root, &indexes);
        let Some(slot) = entry_slot(group, &parsed.title, parsed.id_suffix.as_deref()) else {
            return true;
        };
        owner.groups != indexes || owner.entry != slot
    }

    fn walk_entries(&self) -> impl Iterator<Item = &KdbxEntry> {
        fn visit<'a>(group: &'a KdbxGroup, out: &mut Vec<&'a KdbxEntry>) {
            out.extend(group.entries.iter());
            for child in &group.groups {
                visit(child, out);
            }
        }
        let mut out = Vec::new();
        visit(&self.root, &mut out);
        out.into_iter()
    }
}

impl fmt::Debug for KdbxBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KdbxBundle")
            .field("name", &self.name)
            .field("root", &self.root.name)
            .field("entries", &REDACTED)
            .finish()
    }
}

struct ItemPath {
    groups: Vec<String>,
    title: String,
    id_suffix: Option<String>,
}

struct IndexedRef<'a> {
    groups: Vec<String>,
    entry: &'a KdbxEntry,
}

struct LocatedRef<'a> {
    groups: Vec<String>,
    entry: &'a KdbxEntry,
    located: Located,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Located {
    groups: Vec<usize>,
    entry: usize,
}

fn meta_for(path: &str, entry: &KdbxEntry) -> KdbxItemMeta {
    KdbxItemMeta {
        id: entry.id,
        path: path.to_owned(),
        title: entry.title.clone(),
        username: entry.username.clone(),
        url: entry.url.clone(),
        kind: entry.kind(),
        secret_type: entry.secret_type(),
        tags: entry.tags.clone(),
        mark2_tags: entry.mark2_tags().tags,
        expires_unix: entry.expires_unix,
        has_password: entry
            .password
            .as_ref()
            .is_some_and(|password| !password.is_empty()),
        has_notes: entry.notes.as_ref().is_some_and(|notes| !notes.is_empty()),
        has_otp: entry.otp.is_some(),
        custom_field_keys: entry
            .custom_fields
            .iter()
            .map(|field| field.key.clone())
            .collect(),
        attachment_names: entry
            .attachments
            .iter()
            .map(|item| item.name.clone())
            .collect(),
    }
}

fn collect<'a>(group: &'a KdbxGroup, prefix: &[String], out: &mut Vec<IndexedRef<'a>>) {
    for entry in &group.entries {
        out.push(IndexedRef {
            groups: prefix.to_vec(),
            entry,
        });
    }
    for child in &group.groups {
        let mut next = prefix.to_vec();
        next.push(child.name.clone());
        collect(child, &next, out);
    }
}

fn collect_located<'a>(
    group: &'a KdbxGroup,
    prefix: &[String],
    indexes: &[usize],
    out: &mut Vec<LocatedRef<'a>>,
) {
    for (entry_index, entry) in group.entries.iter().enumerate() {
        out.push(LocatedRef {
            groups: prefix.to_vec(),
            entry,
            located: Located {
                groups: indexes.to_vec(),
                entry: entry_index,
            },
        });
    }
    for (child_index, child) in group.groups.iter().enumerate() {
        let mut next = prefix.to_vec();
        next.push(child.name.clone());
        let mut next_indexes = indexes.to_vec();
        next_indexes.push(child_index);
        collect_located(child, &next, &next_indexes, out);
    }
}

fn assign_path(groups: &[String], entry: &KdbxEntry, used: &mut BTreeSet<String>) -> String {
    let mut segments: Vec<String> = groups.iter().map(|name| encode_segment(name)).collect();
    let title = if entry.title.is_empty() {
        format!("id-{}", hex_id(&entry.id))
    } else {
        encode_segment(&entry.title)
    };
    segments.push(title);
    let base = segments.join("/");
    if used.insert(base.clone()) {
        return base;
    }
    let unique = format!("{base}~{}", hex_id(&entry.id));
    let _ = used.insert(unique.clone());
    unique
}

fn locate_id_in(group: &KdbxGroup, indexes: &[usize], id: &[u8; 16]) -> Option<Located> {
    for (entry_index, entry) in group.entries.iter().enumerate() {
        if entry.id == *id {
            return Some(Located {
                groups: indexes.to_vec(),
                entry: entry_index,
            });
        }
    }
    for (child_index, child) in group.groups.iter().enumerate() {
        let mut next = indexes.to_vec();
        next.push(child_index);
        if let Some(found) = locate_id_in(child, &next, id) {
            return Some(found);
        }
    }
    None
}

fn take_at(root: &mut KdbxGroup, located: &Located) -> KdbxEntry {
    let group = group_at_mut(root, &located.groups);
    group.entries.remove(located.entry)
}

fn descend<'a>(group: &'a KdbxGroup, names: &[String]) -> Result<&'a KdbxGroup, KdbxImportError> {
    let mut current = group;
    for name in names {
        current = current
            .groups
            .iter()
            .find(|child| child.name == *name)
            .ok_or(KdbxImportError::NotFound)?;
    }
    Ok(current)
}

fn descend_indexes(group: &KdbxGroup, names: &[String]) -> Result<Vec<usize>, KdbxImportError> {
    let mut indexes = Vec::new();
    let mut current = group;
    for name in names {
        let index = current
            .groups
            .iter()
            .position(|child| child.name == *name)
            .ok_or(KdbxImportError::NotFound)?;
        indexes.push(index);
        current = &current.groups[index];
    }
    Ok(indexes)
}

fn ensure_group_indexes(root: &mut KdbxGroup, names: &[String]) -> Vec<usize> {
    let mut indexes = Vec::new();
    for name in names {
        let index = {
            let parent = group_at_mut(root, &indexes);
            if let Some(index) = parent.groups.iter().position(|child| child.name == *name) {
                index
            } else {
                parent.groups.push(KdbxGroup::new(name));
                parent.groups.len() - 1
            }
        };
        indexes.push(index);
    }
    indexes
}

fn group_at<'a>(root: &'a KdbxGroup, indexes: &[usize]) -> &'a KdbxGroup {
    let mut current = root;
    for index in indexes {
        current = &current.groups[*index];
    }
    current
}

fn group_at_mut<'a>(root: &'a mut KdbxGroup, indexes: &[usize]) -> &'a mut KdbxGroup {
    let mut current = root;
    for index in indexes {
        current = &mut current.groups[*index];
    }
    current
}

fn entry_slot(group: &KdbxGroup, title: &str, id_suffix: Option<&str>) -> Option<usize> {
    let mut first = None;
    for (index, entry) in group.entries.iter().enumerate() {
        if entry.title != title {
            continue;
        }
        if let Some(suffix) = id_suffix {
            if hex_id(&entry.id) == suffix {
                return Some(index);
            }
            continue;
        }
        if first.is_none() {
            first = Some(index);
        }
    }
    first
}

fn reject_traversal(path: &str) -> Result<(), KdbxImportError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.as_bytes().contains(&0)
    {
        return Err(KdbxImportError::Invalid);
    }
    if path
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(KdbxImportError::Invalid);
    }
    Ok(())
}

fn parse_item_path(path: &str) -> Result<ItemPath, KdbxImportError> {
    let mut segments: Vec<&str> = path.split('/').collect();
    let last = segments.pop().ok_or(KdbxImportError::Invalid)?;
    let (title_segment, id_suffix) = split_id_suffix(last);
    if segments.len() > MAX_GROUP_SEGMENTS {
        return Err(KdbxImportError::Limits);
    }
    let mut groups = Vec::with_capacity(segments.len());
    for segment in segments {
        groups.push(decode_segment(segment)?);
    }
    Ok(ItemPath {
        groups,
        title: decode_segment(title_segment)?,
        id_suffix,
    })
}

fn parse_group_path(path: &str) -> Result<Vec<String>, KdbxImportError> {
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_GROUP_SEGMENTS {
        return Err(KdbxImportError::Limits);
    }
    segments
        .iter()
        .map(|segment| decode_segment(segment))
        .collect()
}

fn split_id_suffix(segment: &str) -> (&str, Option<String>) {
    match segment.rsplit_once('~') {
        Some((name, suffix))
            if suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            (name, Some(suffix.to_ascii_lowercase()))
        }
        _ => (segment, None),
    }
}

fn decode_segment(segment: &str) -> Result<String, KdbxImportError> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(KdbxImportError::Invalid);
    }
    if !segment.contains('%') {
        if segment.chars().any(char::is_control) {
            return Err(KdbxImportError::Invalid);
        }
        return Ok(segment.to_owned());
    }
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(KdbxImportError::Invalid);
                }
                let high = hex_nibble(bytes[index + 1])?;
                let low = hex_nibble(bytes[index + 2])?;
                out.push((high << 4) | low);
                index += 3;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                out.push(bytes[index]);
                index += 1;
            }
            _ => return Err(KdbxImportError::Invalid),
        }
    }
    if out.is_empty() || out.len() > MAX_NAME_BYTES {
        return Err(KdbxImportError::Invalid);
    }
    String::from_utf8(out).map_err(|_| KdbxImportError::Invalid)
}

fn encode_segment(name: &str) -> String {
    if name.is_empty() {
        return "id-empty".to_owned();
    }
    let mut encoded = String::new();
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                encoded.push(char::from(byte));
            }
            _ => push_percent(&mut encoded, byte),
        }
    }
    if encoded == "." || encoded == ".." {
        let mut fully = String::new();
        for byte in name.bytes() {
            push_percent(&mut fully, byte);
        }
        return fully;
    }
    encoded
}

fn push_percent(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(HEX[usize::from(byte >> 4)]));
    out.push(char::from(HEX[usize::from(byte & 0x0f)]));
}

fn hex_nibble(byte: u8) -> Result<u8, KdbxImportError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(KdbxImportError::Invalid),
    }
}

fn hex_id(id: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for byte in id {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn validate_entry(entry: &KdbxEntry) -> Result<(), KdbxImportError> {
    if entry.title.len() > MAX_NAME_BYTES
        || entry.username.len() > MAX_NAME_BYTES
        || entry.url.len() > MAX_TEXT_BYTES
    {
        return Err(KdbxImportError::Limits);
    }
    if entry.title.contains('\0') || entry.username.contains('\0') || entry.url.contains('\0') {
        return Err(KdbxImportError::Invalid);
    }
    if entry
        .password
        .as_ref()
        .is_some_and(|password| password.len() > MAX_TEXT_BYTES)
        || entry
            .notes
            .as_ref()
            .is_some_and(|notes| notes.len() > MAX_TEXT_BYTES)
    {
        return Err(KdbxImportError::Limits);
    }
    if entry.custom_fields.len() > MAX_CUSTOM_FIELDS
        || entry.attachments.len() > MAX_ATTACHMENTS_PER_ENTRY
        || entry.tags.len() > MAX_TAGS
    {
        return Err(KdbxImportError::Limits);
    }
    for tag in &entry.tags {
        if tag.is_empty() || tag.contains(';') || tag.contains('\0') {
            return Err(KdbxImportError::Invalid);
        }
    }
    for field in &entry.custom_fields {
        if field.key.is_empty()
            || field.key.contains('\0')
            || field.key.len() > MAX_NAME_BYTES
            || is_reserved_key(&field.key)
        {
            return Err(KdbxImportError::Invalid);
        }
        if field.value.len() > MAX_TEXT_BYTES {
            return Err(KdbxImportError::Limits);
        }
        // An unprotected KDBX field is XML text; non-UTF-8 plaintext bytes
        // cannot be represented without inner-stream protection.
        if !field.protected
            && matches!(field.value, KdbxFieldValue::Bytes(_))
            && field.value.as_text().is_none()
        {
            return Err(KdbxImportError::Invalid);
        }
    }
    for attachment in &entry.attachments {
        if attachment.name.is_empty()
            || attachment.name.contains('\0')
            || attachment.name.len() > MAX_NAME_BYTES
        {
            return Err(KdbxImportError::Invalid);
        }
    }
    Ok(())
}

fn is_reserved_key(key: &str) -> bool {
    RESERVED_KEYS.contains(&key)
}

/// Normalize a `KeePass` custom-field key for Mark 2 template matching:
/// trim, ASCII-lowercase, and map `-`/space to `_`.
fn normalized_field_key(key: &str) -> String {
    key.trim()
        .chars()
        .map(|c| match c {
            '-' | ' ' => '_',
            _ => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Whether `bytes` are exactly SSN-shaped (`NNN-NN-NNNN`, ASCII digits).
fn is_ssn_shaped(bytes: &[u8]) -> bool {
    bytes.len() == 11
        && bytes[3] == b'-'
        && bytes[6] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 3 || index == 6 || byte.is_ascii_digit())
}

/// Whether `url` carries a recognized database scheme.
fn is_database_url(url: &str) -> bool {
    let Some((scheme, _)) = url.split_once(':') else {
        return false;
    };
    matches!(
        scheme.trim().to_ascii_lowercase().as_str(),
        "postgres"
            | "postgresql"
            | "mysql"
            | "mariadb"
            | "mssql"
            | "sqlserver"
            | "sqlite"
            | "sqlite3"
            | "mongodb"
            | "mongodb+srv"
            | "redis"
            | "rediss"
    )
}

fn is_private_key(bytes: &[u8]) -> bool {
    let trimmed = trim_ascii_start(bytes);
    trimmed.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        || trimmed.starts_with(b"-----BEGIN PRIVATE KEY-----")
        || trimmed.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
        || trimmed.starts_with(b"-----BEGIN EC PRIVATE KEY-----")
        || trimmed.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
        || trimmed.starts_with(b"-----BEGIN DSA PRIVATE KEY-----")
        || trimmed.starts_with(b"openssh-key-v1\0")
}

fn is_pem_certificate(bytes: &[u8]) -> bool {
    trim_ascii_start(bytes).starts_with(b"-----BEGIN CERTIFICATE-----")
}

fn trim_ascii_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    &bytes[start..]
}

pub(crate) fn bundle_from_database(
    database: &KeePassDatabase,
    limits: &KdbxReadLimits,
) -> Result<KdbxBundle, KdbxImportError> {
    let mut used_binaries = 0_u64;
    let root = map_group(
        &database.root,
        &database.binary_pool,
        limits,
        &mut used_binaries,
        0,
    )?;
    let name = if database.meta.name.is_empty() {
        root.name.clone()
    } else {
        database.meta.name.clone()
    };
    Ok(KdbxBundle { name, root })
}

fn map_group(
    group: &Group,
    pool: &BinaryPool,
    limits: &KdbxReadLimits,
    used_binaries: &mut u64,
    depth: usize,
) -> Result<KdbxGroup, KdbxImportError> {
    if depth > limits.max_xml_depth {
        return Err(KdbxImportError::Limits);
    }
    let mut mapped = KdbxGroup::new(group.name.clone());
    mapped.notes.clone_from(&group.notes);
    mapped.tags.clone_from(&group.tags);
    mapped.entries.reserve(group.entries.len());
    for entry in &group.entries {
        mapped
            .entries
            .push(map_entry(entry, pool, limits, used_binaries)?);
    }
    mapped.groups.reserve(group.groups.len());
    for child in &group.groups {
        mapped.groups.push(map_group(
            child,
            pool,
            limits,
            used_binaries,
            depth.saturating_add(1),
        )?);
    }
    Ok(mapped)
}

fn map_entry(
    entry: &Entry,
    pool: &BinaryPool,
    limits: &KdbxReadLimits,
    used_binaries: &mut u64,
) -> Result<KdbxEntry, KdbxImportError> {
    let otp = map_otp(entry);
    let mut mapped = KdbxEntry::new(projected_text(
        entry,
        "Title",
        entry.title().unwrap_or_default(),
    )?);
    mapped.id = *entry.id.as_bytes();
    mapped.username = projected_text(entry, "UserName", entry.username().unwrap_or_default())?;
    mapped.url = projected_text(entry, "URL", entry.url().unwrap_or_default())?;
    mapped.password = map_password(entry)?;
    mapped.notes = map_notes(entry)?;
    mapped.otp = otp;
    // Fail closed rather than silently dropping a corrupt tag: the parser
    // splits on ';' and normalizes, so an empty/NUL/';'-bearing tag here
    // means malformed interchange data. Legacy *bare* tags are kept
    // verbatim; Mark 2 conversion reports them explicitly.
    let mut tags = Vec::with_capacity(entry.tags.len());
    for tag in &entry.tags {
        if tag.is_empty() || tag.contains('\0') || tag.contains(';') {
            return Err(KdbxImportError::Malformed);
        }
        tags.push(tag.clone());
    }
    mapped.tags = tags;
    mapped.expires_unix = expiry_of(&entry.times)?;
    mapped.custom_fields = map_custom_fields(entry, mapped.otp.is_some())?;
    mapped.attachments = map_attachments(entry, pool, limits, used_binaries)?;
    Ok(mapped)
}

fn projected_text(entry: &Entry, key: &str, fallback: &str) -> Result<String, KdbxImportError> {
    let Some(field) = entry.field(key) else {
        return Ok(fallback.to_owned());
    };
    let revealed = field.value.reveal_bytes().map_err(map_kdbx_error)?;
    if revealed.is_empty() {
        return Ok(String::new());
    }
    std::str::from_utf8(revealed.as_slice())
        .map(str::to_owned)
        .map_err(|_| KdbxImportError::Malformed)
}

fn map_password(entry: &Entry) -> Result<Option<SecretBytes>, KdbxImportError> {
    let Some(password) = entry.password() else {
        return Ok(None);
    };
    if password.is_empty() {
        return Ok(None);
    }
    let revealed = password.reveal_bytes().map_err(map_kdbx_error)?;
    if revealed.is_empty() {
        return Ok(None);
    }
    Ok(Some(SecretBytes::from_slice(revealed.as_slice())))
}

fn map_notes(entry: &Entry) -> Result<Option<SecretText>, KdbxImportError> {
    if let Some(field) = entry.field("Notes") {
        let revealed = field.value.reveal_bytes().map_err(map_kdbx_error)?;
        if revealed.is_empty() {
            return Ok(None);
        }
        let text =
            std::str::from_utf8(revealed.as_slice()).map_err(|_| KdbxImportError::Malformed)?;
        return Ok(Some(SecretText::new(text)));
    }
    let Some(notes) = entry.notes() else {
        return Ok(None);
    };
    if notes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(SecretText::new(notes)))
    }
}

fn map_otp(entry: &Entry) -> Option<KdbxOtp> {
    let present = entry.field("otp").is_some() || entry.field("TimeOtp-Secret-Base32").is_some();
    if !present {
        return None;
    }
    let Ok(uri) = KeePassXcOtp::read_entry_fallback(entry) else {
        return None;
    };
    let rendered = uri.to_uri_string();
    Some(KdbxOtp {
        kind: match uri.kind() {
            OtpKind::Totp => KdbxOtpKind::Totp,
            OtpKind::Hotp => KdbxOtpKind::Hotp,
        },
        algorithm: match uri.algorithm() {
            OtpAlgorithm::Sha1 => KdbxOtpAlgorithm::Sha1,
            OtpAlgorithm::Sha256 => KdbxOtpAlgorithm::Sha256,
            OtpAlgorithm::Sha512 => KdbxOtpAlgorithm::Sha512,
        },
        digits: match uri.digits() {
            OtpDigits::Five => 5,
            OtpDigits::Six => 6,
            OtpDigits::Eight => 8,
        },
        period: uri.period(),
        counter: uri.counter(),
        account: uri.account().to_owned(),
        issuer: uri.issuer().map(str::to_owned),
        uri: SecretText::new(rendered.as_str()),
    })
}

fn map_custom_fields(
    entry: &Entry,
    otp_parsed: bool,
) -> Result<Vec<KdbxCustomField>, KdbxImportError> {
    let mut fields = Vec::new();
    for field in entry.fields() {
        if is_standard_projection(field.key()) || (otp_parsed && is_otp_key(field.key())) {
            continue;
        }
        if fields.len() >= MAX_CUSTOM_FIELDS {
            return Err(KdbxImportError::Limits);
        }
        fields.push(KdbxCustomField {
            key: field.key().to_owned(),
            value: field_value(field)?,
            protected: field.protected,
        });
    }
    Ok(fields)
}

fn field_value(field: &Field) -> Result<KdbxFieldValue, KdbxImportError> {
    let revealed = field.value.reveal_bytes().map_err(map_kdbx_error)?;
    if revealed.len() > MAX_TEXT_BYTES {
        return Err(KdbxImportError::Limits);
    }
    Ok(match std::str::from_utf8(revealed.as_slice()) {
        Ok(text) => KdbxFieldValue::Text(SecretText::new(text)),
        Err(_) => KdbxFieldValue::Bytes(SecretBytes::from_slice(revealed.as_slice())),
    })
}

fn map_attachments(
    entry: &Entry,
    pool: &BinaryPool,
    limits: &KdbxReadLimits,
    used_binaries: &mut u64,
) -> Result<Vec<KdbxAttachment>, KdbxImportError> {
    if entry.attachments.len() > MAX_ATTACHMENTS_PER_ENTRY {
        return Err(KdbxImportError::Limits);
    }
    let mut attachments = Vec::with_capacity(entry.attachments.len());
    for attachment in &entry.attachments {
        let Some(record) = pool.get(attachment.reference) else {
            return Err(KdbxImportError::Malformed);
        };
        let revealed = record.reveal_bytes().map_err(|_| KdbxImportError::Crypto)?;
        let len = u64::try_from(revealed.len()).unwrap_or(u64::MAX);
        *used_binaries = used_binaries.saturating_add(len);
        if *used_binaries > limits.max_binary_bytes {
            return Err(KdbxImportError::Limits);
        }
        attachments.push(KdbxAttachment {
            name: attachment.name.clone(),
            bytes: SecretBytes::from_slice(revealed.as_slice()),
        });
    }
    Ok(attachments)
}

fn is_standard_projection(key: &str) -> bool {
    matches!(key, "Title" | "UserName" | "Password" | "URL" | "Notes")
}

fn is_otp_key(key: &str) -> bool {
    OTP_FIELD_KEYS.contains(&key)
}

fn expiry_of(times: &KeePassTimes) -> Result<Option<i64>, KdbxImportError> {
    if times.expires_enabled {
        times
            .expires
            .unix_seconds()
            .map(Some)
            .ok_or(KdbxImportError::Malformed)
    } else {
        Ok(None)
    }
}

pub(crate) fn database_from_bundle(
    bundle: &KdbxBundle,
    limits: &KdbxReadLimits,
) -> Result<KeePassDatabase, KdbxImportError> {
    let mut database = empty_database(&bundle.name);
    let mut used_binaries = 0_u64;
    let mut next_group_id = 1_u128;
    database.root = write_group(
        &bundle.root,
        &mut database.binary_pool,
        limits,
        &mut used_binaries,
        &mut next_group_id,
        0,
    )?;
    Ok(database)
}

fn empty_database(name: &str) -> KeePassDatabase {
    let mut database = KeePassDatabase::default();
    "vaelguard-import-kdbx".clone_into(&mut database.meta.generator);
    name.clone_into(&mut database.meta.name);
    database.meta.protect_password = true;
    database.meta.memory_protection = true;
    database
}

fn write_group(
    group: &KdbxGroup,
    pool: &mut BinaryPool,
    limits: &KdbxReadLimits,
    used_binaries: &mut u64,
    next_group_id: &mut u128,
    depth: usize,
) -> Result<Group, KdbxImportError> {
    if depth > MAX_XML_DEPTH {
        return Err(KdbxImportError::Limits);
    }
    let id = next_synthetic_id(next_group_id);
    let mut written = plain_group(&group.name, id);
    written.notes.clone_from(&group.notes);
    written.tags.clone_from(&group.tags);
    for entry in &group.entries {
        written
            .entries
            .push(write_entry(entry, pool, limits, used_binaries)?);
    }
    for child in &group.groups {
        written.groups.push(write_group(
            child,
            pool,
            limits,
            used_binaries,
            next_group_id,
            depth.saturating_add(1),
        )?);
    }
    Ok(written)
}

fn write_entry(
    entry: &KdbxEntry,
    pool: &mut BinaryPool,
    limits: &KdbxReadLimits,
    used_binaries: &mut u64,
) -> Result<Entry, KdbxImportError> {
    validate_entry(entry)?;
    let mut written = plain_entry(entry.id, entry.title.clone());
    written.set_username_plaintext(entry.username.clone());
    written.set_url_plaintext(entry.url.clone());
    written.tags.clone_from(&entry.tags);
    if let Some(expires) = entry.expires_unix {
        let timestamp =
            KdbxTimestamp::from_unix_seconds(expires).ok_or(KdbxImportError::Malformed)?;
        written.times.expires = timestamp;
        written.times.expires_enabled = true;
    }
    if let Some(password) = &entry.password
        && !password.is_empty()
    {
        written.set_password(ProtectedValue::from_bytes_unprotected(
            password.expose().to_vec(),
        ));
    }
    if let Some(notes) = &entry.notes
        && !notes.is_empty()
    {
        written.set_field(protected_text("Notes", notes.as_str()));
    }
    if let Some(otp) = &entry.otp {
        write_otp(&mut written, otp)?;
    }
    for field in &entry.custom_fields {
        written.set_field(write_custom_field(field));
    }
    if entry.attachments.len() > MAX_ATTACHMENTS_PER_ENTRY {
        return Err(KdbxImportError::Limits);
    }
    for attachment in &entry.attachments {
        let len = u64::try_from(attachment.bytes.len()).unwrap_or(u64::MAX);
        *used_binaries = used_binaries.saturating_add(len);
        if *used_binaries > limits.max_binary_bytes {
            return Err(KdbxImportError::Limits);
        }
        let reference = pool
            .add_protected(attachment.bytes.expose().to_vec())
            .map_err(|_| KdbxImportError::Crypto)?;
        written.attachments.push(Attachment {
            name: attachment.name.clone(),
            reference,
        });
    }
    Ok(written)
}

fn write_otp(entry: &mut Entry, otp: &KdbxOtp) -> Result<(), KdbxImportError> {
    if let Ok(uri) = OtpUri::parse(otp.uri.as_str()) {
        KeePassXcOtp::write(entry, &uri).map_err(|_| KdbxImportError::Crypto)?;
        return Ok(());
    }
    entry.set_field(protected_text("otp", otp.uri.as_str()));
    Ok(())
}

/// Write one custom field honoring its `KeePass` `protected` flag: protected
/// fields use the inner stream, plain fields are stored unprotected.
fn write_custom_field(field: &KdbxCustomField) -> Field {
    match (&field.value, field.protected) {
        (KdbxFieldValue::Text(text), true) => protected_text(&field.key, text.as_str()),
        (KdbxFieldValue::Bytes(bytes), true) => protected_bytes(&field.key, bytes.expose()),
        (KdbxFieldValue::Text(text), false) => Field::new(field.key.clone(), text.as_str()),
        (KdbxFieldValue::Bytes(bytes), false) => {
            let mut written = Field::new(field.key.clone(), "");
            written.value = ProtectedValue::from_bytes_unprotected(bytes.expose().to_vec());
            written
        }
    }
}

fn protected_text(key: &str, value: &str) -> Field {
    Field::from_protected(key, ProtectedValue::from_text(value))
}

fn protected_bytes(key: &str, value: &[u8]) -> Field {
    Field::from_protected(key, ProtectedValue::from_bytes_unprotected(value.to_vec()))
}

fn next_synthetic_id(counter: &mut u128) -> [u8; 16] {
    let id = counter.to_be_bytes();
    *counter = counter.saturating_add(1);
    id
}

fn plain_group(name: impl Into<String>, id: [u8; 16]) -> Group {
    Group {
        id: KdbxUuid::from_bytes(id),
        name: name.into(),
        notes: String::new(),
        icon_id: 48,
        custom_icon_id: KdbxUuid::ZERO,
        times: KeePassTimes::default(),
        is_expanded: true,
        enable_auto_type: None,
        enable_searching: None,
        default_auto_type_sequence: String::new(),
        last_top_visible_entry_id: KdbxUuid::ZERO,
        previous_parent_group_id: KdbxUuid::ZERO,
        custom_data: CustomData::default(),
        groups: Vec::new(),
        entries: Vec::new(),
        tags: Vec::new(),
    }
}

fn plain_entry(id: [u8; 16], title: String) -> Entry {
    let mut entry = Entry::new(title);
    entry.id = KdbxUuid::from_bytes(id);
    entry
}
