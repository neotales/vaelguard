//! Mark 2 domain types, closed enums, capability parsing, and audit hashing.
//!
//! Every struct in this module mirrors its `vault_*` table in
//! `crates/migrations/src/vault_schema.rs` column-for-column (1-to-1): field names are the
//! schema column names, coded columns use the closed enums below, byte-bounded canonical
//! addresses use the validated newtypes from [`crate::uri`], and timestamps are UTC Unix
//! microseconds via [`Timestamp`].

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use unicode_normalization::is_nfc;
use uuid::Uuid;

use crate::codec::CodecError;
use crate::secret::KeyBytes;
use crate::store::StoreError;
use crate::templates::{FieldStorage, FieldTypeHint};
use crate::uri::{
    AttachmentKey, FieldKey, GroupPrefix, PathSegment, SecretKey, UrlOrigin, VaultSlug,
    validate_plaintext_url,
};

/// Canonical UTC timestamp alias.
pub type Timestamp = OffsetDateTime;
/// Canonical 16-byte `UUIDv7` identifier alias.
pub type Id = Uuid;

/// Reserved all-zero root identifier. Never allocated to any entity; used for the
/// `group_slot` / `parent_slot` root sentinel (`group_id IS NULL AND group_slot = ROOT_UUID`).
pub const ROOT_UUID: Id = Id::nil();

/// Maximum number of parent groups in a secret key (`8`).
pub const MAX_GROUP_DEPTH: usize = crate::uri::MAX_GROUP_DEPTH;
/// Backwards-compatible alias for [`MAX_GROUP_DEPTH`].
pub const MAX_FOLDER_DEPTH: usize = crate::uri::MAX_GROUP_DEPTH;
/// Maximum UTF-8 byte length of a tag key (`64`).
pub const MAX_TAG_KEY_BYTES: usize = 64;
/// Maximum UTF-8 byte length of a tag value (`128`).
pub const MAX_TAG_VALUE_BYTES: usize = 128;
/// Maximum number of `key=value` tag pairs per secret (`64`).
pub const MAX_TAGS_PER_SECRET: usize = 64;
/// Maximum number of custom fields per secret (`64`).
pub const MAX_FIELDS_PER_SECRET: usize = 64;
/// Maximum number of attachments per secret (`16`).
pub const MAX_ATTACHMENTS_PER_SECRET: usize = 16;
/// Maximum UTF-8 byte length of a plaintext `username` (`1,024`).
pub const MAX_USERNAME_BYTES: usize = 1024;
/// Maximum number of descendant groups rewritten by one group move (`1,000`).
pub const MAX_SUBGROUPS_PER_MOVE: usize = 1000;
/// Maximum member-share link lifetime in seconds (`7` days).
pub const MAX_MEMBER_SHARE_TTL_SECS: u64 = 7 * 86_400;
/// Maximum number of views for a member-share link (`1,000`).
pub const MAX_MEMBER_SHARE_VIEWS: u64 = 1000;

/// Return the non-null slot identifier for an optional parent/group identifier.
///
/// This enforces the Mark 2 zero-NULL tree invariant in Rust before persistence:
/// `None` (root) maps to [`ROOT_UUID`], `Some(id)` maps to `id` itself.
///
/// # Examples
/// ```
/// use uuid::Uuid;
/// use vaelguard_core::slot_for_optional;
///
/// assert_eq!(slot_for_optional(None), Uuid::nil());
/// let id = Uuid::from_u128(7);
/// assert_eq!(slot_for_optional(Some(id)), id);
/// ```
#[must_use]
pub const fn slot_for_optional(parent_id: Option<Id>) -> Id {
    match parent_id {
        Some(id) => id,
        None => ROOT_UUID,
    }
}

/// Floor `ts` to microsecond boundaries in UTC so SQLite, PostgreSQL, and MySQL agree identically.
///
/// # Errors
/// Returns [`StoreError::Invalid`] if nanosecond truncation fails.
pub fn floor_micros(ts: Timestamp) -> Result<Timestamp, StoreError> {
    let utc = ts.to_offset(UtcOffset::UTC);
    let floored_ns = (utc.nanosecond() / 1_000) * 1_000;
    utc.replace_nanosecond(floored_ns)
        .map_err(|_| StoreError::Invalid)
}

/// Format a timestamp as 9-digit UTC RFC3339 floored to microseconds (`YYYY-MM-DDTHH:MM:SS.mmmmmm000Z`).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if the year is outside `0..=9999`.
pub fn format_rfc3339_micros(ts: Timestamp) -> Result<String, StoreError> {
    let floored = floor_micros(ts)?;
    let year = floored.year();
    if !(0..=9999).contains(&year) {
        return Err(StoreError::Invalid);
    }
    let micros = floored.nanosecond() / 1_000;
    Ok(format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{micros:06}000Z",
        u8::from(floored.month()),
        floored.day(),
        floored.hour(),
        floored.minute(),
        floored.second(),
    ))
}

/// Parse an RFC3339 timestamp string and floor it to microsecond UTC precision.
///
/// # Errors
/// Returns [`StoreError::Corrupt`] if the persisted string is not valid RFC3339.
pub fn parse_rfc3339_micros(raw: &str) -> Result<Timestamp, StoreError> {
    let parsed = OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| StoreError::Corrupt)?;
    floor_micros(parsed).map_err(|_| StoreError::Corrupt)
}

/// Convert a timestamp to signed Unix microseconds (floored).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if outside `i64` microsecond range.
pub fn timestamp_to_unix_micros(ts: Timestamp) -> Result<i64, StoreError> {
    let floored = floor_micros(ts)?;
    let nanos = floored.unix_timestamp_nanos();
    i64::try_from(nanos.div_euclid(1_000)).map_err(|_| StoreError::Invalid)
}

/// Validate that `id` is a strict RFC 9562 `UUIDv7` (`version == 7`, `variant == RFC 4122`).
#[must_use]
pub const fn validate_uuid_v7(id: Id) -> bool {
    let bytes = id.as_bytes();
    (bytes[6] >> 4) == 0x7 && (bytes[8] & 0xC0) == 0x80
}

fn has_control_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F) || s.chars().any(char::is_control)
}

/// Generate `as_str` / `parse` for a closed string-coded enum.
macro_rules! impl_str_enum {
    ($ty:ty, $err:expr, $( $variant:ident => $s:literal ),+ $(,)?) => {
        impl $ty {
            /// Stable SQL string representation.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $( Self::$variant => $s ),+ }
            }

            /// Parse from SQL column text.
            ///
            /// # Errors
            /// Returns the mapped [`StoreError`] category for unknown values.
            pub fn parse(raw: &str) -> Result<Self, StoreError> {
                match raw {
                    $( $s => Ok(Self::$variant) ),+,
                    _ => Err($err),
                }
            }
        }
    };
}

/// Physical store topology (`vault_meta.store_format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreFormat {
    /// Strictly one vault per local SQLite database (`.vgdb` / CLI / desktop / local `ssh-agent`).
    LocalSqlite,
    /// Single-instance multi-vault server deployment served over `/api/v1`.
    RemoteServer,
}

impl_str_enum!(
    StoreFormat,
    StoreError::CorruptSchema,
    LocalSqlite => "local_sqlite",
    RemoteServer => "remote_server"
);

impl StoreFormat {
    /// Every supported store format.
    pub const ALL: [Self; 2] = [Self::LocalSqlite, Self::RemoteServer];
}

/// Single-instance scope flavor (`vault_scope.flavor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceFlavor {
    /// Single-user instance.
    User,
    /// Single-family instance with multiple members.
    Family,
    /// Single-organization instance with multiple users.
    Business,
}

impl_str_enum!(
    InstanceFlavor,
    StoreError::Corrupt,
    User => "user",
    Family => "family",
    Business => "business"
);

/// Scope lifecycle status (`vault_scope.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeStatus {
    /// Scope is usable.
    Active,
    /// Scope is suspended; all access fails closed.
    Suspended,
}

impl_str_enum!(
    ScopeStatus,
    StoreError::Corrupt,
    Active => "active",
    Suspended => "suspended"
);

/// Member role inside a `family` / `business` scope (`vault_member.role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    /// Scope owner.
    Owner,
    /// Scope administrator.
    Admin,
    /// Ordinary member.
    Member,
}

impl_str_enum!(
    MemberRole,
    StoreError::Corrupt,
    Owner => "owner",
    Admin => "admin",
    Member => "member"
);

/// Member lifecycle state (`vault_member.state`); non-`active` members fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberState {
    /// Member may be granted access.
    Active,
    /// Member is temporarily suspended.
    Suspended,
    /// Member is revoked.
    Revoked,
}

impl_str_enum!(
    MemberState,
    StoreError::Corrupt,
    Active => "active",
    Suspended => "suspended",
    Revoked => "revoked"
);

/// Key epoch layer (`vault_key_epoch.layer`, `vault_key_slot.layer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEpochLayer {
    /// Inner (client / single-layer) DEK epoch.
    Inner,
    /// Outer server DEK epoch (`client_e2ee_double` on `remote_server`).
    Outer,
}

impl KeyEpochLayer {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inner => "inner",
            Self::Outer => "outer",
        }
    }

    /// Parse from SQL column text. Legacy `vault_dek` / `outer_server_dek` aliases are accepted.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "inner" | "vault_dek" => Ok(Self::Inner),
            "outer" | "outer_server_dek" => Ok(Self::Outer),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Top-level vault domain addressed by a member share (`vault_member_share.domain`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareDomain {
    /// Native secret item.
    Secret,
    /// Standalone certificate.
    Cert,
    /// Standalone key.
    Key,
}

impl_str_enum!(
    ShareDomain,
    StoreError::Corrupt,
    Secret => "secret",
    Cert => "cert",
    Key => "key"
);

/// Key / key-slot lifecycle status.
///
/// `Active`, `Revoked`, `Expired`, and `Disabled` describe standalone `vault_key` material;
/// `Rotated` describes a superseded `vault_key_slot` retained for historical decryption
/// (the `vault_key_slot.status` column admits `active` / `rotated` / `revoked`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// Active key or slot usable for encryption and decryption.
    Active,
    /// Superseded slot retained for decrypting historical epochs.
    Rotated,
    /// Revoked key or slot; never usable.
    Revoked,
    /// Key whose validity period has elapsed.
    Expired,
    /// Administratively disabled key.
    Disabled,
}

impl_str_enum!(
    KeyStatus,
    StoreError::Corrupt,
    Active => "active",
    Rotated => "rotated",
    Revoked => "revoked",
    Expired => "expired",
    Disabled => "disabled"
);

/// Logical category of a vault (`vault.vault_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultKind {
    /// User personal vault.
    Personal,
    /// Shared team or organization vault.
    Shared,
    /// Automation / service-account vault.
    Service,
}

impl_str_enum!(
    VaultKind,
    StoreError::Corrupt,
    Personal => "personal",
    Shared => "shared",
    Service => "service"
);

/// Dual encryption mode per vault (`vault.encryption_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMode {
    /// Single-layer encryption under the server vault DEK.
    ServerSealed,
    /// Client E2EE inner envelope wrapped at rest by a server outer envelope.
    ClientE2eeDouble,
}

impl_str_enum!(
    EncryptionMode,
    StoreError::Corrupt,
    ServerSealed => "server_sealed",
    ClientE2eeDouble => "client_e2ee_double"
);

/// Principal kind stored in `vault_key_slot.principal_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Human user.
    User,
    /// Service account.
    ServiceAccount,
    /// Internal system actor.
    System,
    /// Organization escrow public key (enterprise custody; retained for `vaelguard-seal` compatibility).
    OrgEscrow,
    /// Server master KEK (`VAELGUARD_VAULT_KEK`).
    ServerKek,
    /// Passphrase / Argon2id recovery slot.
    Recovery,
    /// Local single-user master key (`local_mk`).
    LocalMk,
}

impl PrincipalKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ServiceAccount => "service_account",
            Self::System => "system",
            Self::OrgEscrow => "org_escrow",
            Self::ServerKek => "server_kek",
            Self::Recovery => "recovery",
            Self::LocalMk => "local_mk",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "user" => Ok(Self::User),
            "service_account" => Ok(Self::ServiceAccount),
            "system" => Ok(Self::System),
            "org_escrow" => Ok(Self::OrgEscrow),
            "server_kek" => Ok(Self::ServerKek),
            "recovery" => Ok(Self::Recovery),
            "local_mk" => Ok(Self::LocalMk),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Whether this principal kind requires a `recipient_key_id`.
    #[must_use]
    pub const fn requires_recipient_key_id(self) -> bool {
        matches!(self, Self::User | Self::ServiceAccount | Self::OrgEscrow)
    }
}

/// Actor kind recorded in audit and mutation attribution columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// Authenticated human user.
    User,
    /// Authenticated service account.
    ServiceAccount,
    /// Internal system maintenance or bootstrap actor.
    System,
    /// Unauthenticated actor (valid in `vault_audit` only).
    Anonymous,
}

impl_str_enum!(
    ActorKind,
    StoreError::Corrupt,
    User => "user",
    ServiceAccount => "service_account",
    System => "system",
    Anonymous => "anonymous"
);

/// Audit event outcome (`vault_audit.outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Operation succeeded.
    Ok,
    /// Operation denied by policy or ACL.
    Denied,
    /// Operation failed due to error.
    Error,
}

impl_str_enum!(
    AuditOutcome,
    StoreError::Corrupt,
    Ok => "ok",
    Denied => "denied",
    Error => "error"
);

/// Scope kind for a persisted encryption policy (retained for `vaelguard-seal` compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeKind {
    /// Tenant-wide policy.
    Tenant,
    /// User personal preference policy.
    User,
}

impl_str_enum!(
    PolicyScopeKind,
    StoreError::Corrupt,
    Tenant => "tenant",
    User => "user"
);

/// Key-slot layer (`vault_dek` vs `outer_server_dek`), retained for `vaelguard-seal` compatibility.
///
/// Mark 2 persisted rows use [`KeyEpochLayer`]; this enum maps 1-to-1 onto it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotLayer {
    /// Inner or single-layer vault DEK slot.
    VaultDek,
    /// Server-side outer at-rest DEK slot.
    OuterServerDek,
}

impl SlotLayer {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultDek => "vault_dek",
            Self::OuterServerDek => "outer_server_dek",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "vault_dek" | "inner" => Ok(Self::VaultDek),
            "outer_server_dek" | "outer" => Ok(Self::OuterServerDek),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Map onto the Mark 2 persisted [`KeyEpochLayer`].
    #[must_use]
    pub const fn epoch_layer(self) -> KeyEpochLayer {
        match self {
            Self::VaultDek => KeyEpochLayer::Inner,
            Self::OuterServerDek => KeyEpochLayer::Outer,
        }
    }

    /// Map a Mark 2 [`KeyEpochLayer`] back onto this compatibility enum.
    #[must_use]
    pub const fn from_epoch_layer(layer: KeyEpochLayer) -> Self {
        match layer {
            KeyEpochLayer::Inner => Self::VaultDek,
            KeyEpochLayer::Outer => Self::OuterServerDek,
        }
    }
}

/// Certificate wire/text encoding (`vault_cert.encoding`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertEncoding {
    /// RFC 7468 PEM `"CERTIFICATE"` blocks.
    Pem,
    /// Raw ASN.1 DER X.509 certificate bytes.
    Der,
    /// OpenSSH certificate (`*-cert-v01@openssh.com`).
    OpensshCert,
}

impl CertEncoding {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pem => "pem",
            Self::Der => "der",
            Self::OpensshCert => "openssh_cert",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "pem" => Ok(Self::Pem),
            "der" => Ok(Self::Der),
            "openssh_cert" => Ok(Self::OpensshCert),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Binary tag used inside `CertificateBody` (`VGPM2` tag `4`).
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Pem => 1,
            Self::Der => 2,
            Self::OpensshCert => 3,
        }
    }

    /// Decode from `CertificateBody` tag byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Pem),
            2 => Some(Self::Der),
            3 => Some(Self::OpensshCert),
            _ => None,
        }
    }
}

/// Usage classification for a standalone key (`vault_key.key_usage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsage {
    /// SSH key.
    Ssh,
    /// TLS key.
    Tls,
    /// Code / artifact signing key.
    Signing,
    /// Symmetric secret key.
    Symmetric,
    /// Age key stored as a vault item (excluded from `VG01` slots).
    Age,
    /// PGP / `OpenPGP` key.
    Pgp,
}

impl KeyUsage {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Tls => "tls",
            Self::Signing => "signing",
            Self::Symmetric => "symmetric",
            Self::Age => "age",
            Self::Pgp => "pgp",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "ssh" => Ok(Self::Ssh),
            "tls" => Ok(Self::Tls),
            "signing" => Ok(Self::Signing),
            "symmetric" => Ok(Self::Symmetric),
            "age" => Ok(Self::Age),
            "pgp" => Ok(Self::Pgp),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Binary tag used inside `KeyBody` (`VGPM2` tag `5`).
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Ssh => 1,
            Self::Tls => 2,
            Self::Signing => 3,
            Self::Symmetric => 4,
            Self::Age => 5,
            Self::Pgp => 6,
        }
    }

    /// Decode from `KeyBody` tag byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Ssh),
            2 => Some(Self::Tls),
            3 => Some(Self::Signing),
            4 => Some(Self::Symmetric),
            5 => Some(Self::Age),
            6 => Some(Self::Pgp),
            _ => None,
        }
    }
}

/// Key visibility (`vault_key.visibility`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyVisibility {
    /// Public key material only.
    Public,
    /// Private (and optionally public) key material.
    Private,
}

impl KeyVisibility {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "public" => Ok(Self::Public),
            "private" => Ok(Self::Private),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Binary tag used inside `KeyBody` (`VGPM2` tag `5`).
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Public => 1,
            Self::Private => 2,
        }
    }

    /// Decode from `KeyBody` tag byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Public),
            2 => Some(Self::Private),
            _ => None,
        }
    }
}

/// Concrete cryptographic key algorithm and bit-width (`vault_key.key_kind`).
///
/// Wire JSON is the canonical kebab-case [`KeyKind::as_str`] spelling
/// (`rsa-2048`, `ec-p256`, `symmetric-256`, ...), matching the persisted
/// `algorithm` string. Legacy `snake_case` spellings (`rsa2048`, `ec_p256`,
/// `symmetric256`, `age_x25519`, ...) are accepted on deserialize via
/// `alias` but never emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyKind {
    /// 2048-bit RSA key (`rsa-2048`).
    #[serde(rename = "rsa-2048", alias = "rsa2048", alias = "rsa_2048")]
    Rsa2048,
    /// 3072-bit RSA key (`rsa-3072`).
    #[serde(rename = "rsa-3072", alias = "rsa3072", alias = "rsa_3072")]
    Rsa3072,
    /// 4096-bit RSA key (`rsa-4096`).
    #[serde(rename = "rsa-4096", alias = "rsa4096", alias = "rsa_4096")]
    Rsa4096,
    /// NIST P-256 EC key (`ec-p256`).
    #[serde(rename = "ec-p256", alias = "ec_p256", alias = "ecp256")]
    EcP256,
    /// NIST P-384 EC key (`ec-p384`).
    #[serde(rename = "ec-p384", alias = "ec_p384", alias = "ecp384")]
    EcP384,
    /// NIST P-521 EC key (`ec-p521`).
    #[serde(rename = "ec-p521", alias = "ec_p521", alias = "ecp521")]
    EcP521,
    /// Ed25519 signing / SSH / PGP key (`ed25519`).
    #[serde(rename = "ed25519")]
    Ed25519,
    /// X25519 key-agreement / age / PGP key (`x25519`).
    #[serde(
        rename = "x25519",
        alias = "age-x25519",
        alias = "age_x25519",
        alias = "agex25519"
    )]
    X25519,
    /// 128-bit symmetric key (`symmetric-128`).
    #[serde(
        rename = "symmetric-128",
        alias = "symmetric128",
        alias = "symmetric_128"
    )]
    Symmetric128,
    /// 192-bit symmetric key (`symmetric-192`).
    #[serde(
        rename = "symmetric-192",
        alias = "symmetric192",
        alias = "symmetric_192"
    )]
    Symmetric192,
    /// 256-bit symmetric key (`symmetric-256`).
    #[serde(
        rename = "symmetric-256",
        alias = "symmetric256",
        alias = "symmetric_256"
    )]
    Symmetric256,
}

impl KeyKind {
    /// Stable canonical string representation (`rsa-2048`, `ec-p256`, `ed25519`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rsa2048 => "rsa-2048",
            Self::Rsa3072 => "rsa-3072",
            Self::Rsa4096 => "rsa-4096",
            Self::EcP256 => "ec-p256",
            Self::EcP384 => "ec-p384",
            Self::EcP521 => "ec-p521",
            Self::Ed25519 => "ed25519",
            Self::X25519 => "x25519",
            Self::Symmetric128 => "symmetric-128",
            Self::Symmetric192 => "symmetric-192",
            Self::Symmetric256 => "symmetric-256",
        }
    }

    /// Parse from SQL column text or canonical string.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "rsa-2048" => Ok(Self::Rsa2048),
            "rsa-3072" => Ok(Self::Rsa3072),
            "rsa-4096" => Ok(Self::Rsa4096),
            "ec-p256" => Ok(Self::EcP256),
            "ec-p384" => Ok(Self::EcP384),
            "ec-p521" => Ok(Self::EcP521),
            "ed25519" => Ok(Self::Ed25519),
            "x25519" => Ok(Self::X25519),
            "symmetric-128" => Ok(Self::Symmetric128),
            "symmetric-192" => Ok(Self::Symmetric192),
            "symmetric-256" => Ok(Self::Symmetric256),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Binary tag used inside `KeyBodyFormat::Unified` (`1..=11`).
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Rsa2048 => 1,
            Self::Rsa3072 => 2,
            Self::Rsa4096 => 3,
            Self::EcP256 => 4,
            Self::EcP384 => 5,
            Self::EcP521 => 6,
            Self::Ed25519 => 7,
            Self::X25519 => 8,
            Self::Symmetric128 => 9,
            Self::Symmetric192 => 10,
            Self::Symmetric256 => 11,
        }
    }

    /// Decode from `KeyBodyFormat::Unified` tag byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Rsa2048),
            2 => Some(Self::Rsa3072),
            3 => Some(Self::Rsa4096),
            4 => Some(Self::EcP256),
            5 => Some(Self::EcP384),
            6 => Some(Self::EcP521),
            7 => Some(Self::Ed25519),
            8 => Some(Self::X25519),
            9 => Some(Self::Symmetric128),
            10 => Some(Self::Symmetric192),
            11 => Some(Self::Symmetric256),
            _ => None,
        }
    }

    /// Whether this key algorithm is permitted under `FIPS_MODE`.
    #[must_use]
    pub const fn is_fips_allowed(self) -> bool {
        matches!(
            self,
            Self::Rsa2048
                | Self::Rsa3072
                | Self::Rsa4096
                | Self::EcP256
                | Self::EcP384
                | Self::EcP521
                | Self::Symmetric128
                | Self::Symmetric192
                | Self::Symmetric256
        )
    }

    /// Whether this key kind represents raw symmetric key bytes.
    #[must_use]
    pub const fn is_symmetric(self) -> bool {
        matches!(
            self,
            Self::Symmetric128 | Self::Symmetric192 | Self::Symmetric256
        )
    }

    /// Byte length for symmetric key kinds (`16`, `24`, or `32`), or `None` for asymmetric.
    #[must_use]
    pub const fn symmetric_byte_len(self) -> Option<usize> {
        match self {
            Self::Symmetric128 => Some(16),
            Self::Symmetric192 => Some(24),
            Self::Symmetric256 => Some(32),
            _ => None,
        }
    }

    /// Validate that `self` is compatible with `usage` and optional `fips_mode`.
    ///
    /// # Errors
    /// Returns [`CodecError::Refused`] if the combination is disallowed by usage or FIPS policy.
    pub const fn validate_for_usage(
        self,
        usage: KeyUsage,
        fips_mode: bool,
    ) -> Result<(), CodecError> {
        if fips_mode && (!self.is_fips_allowed() || matches!(usage, KeyUsage::Age)) {
            return Err(CodecError::Refused);
        }
        let allowed = match usage {
            KeyUsage::Symmetric => matches!(
                self,
                Self::Symmetric128 | Self::Symmetric192 | Self::Symmetric256
            ),
            KeyUsage::Age => matches!(self, Self::X25519),
            KeyUsage::Ssh => matches!(
                self,
                Self::Ed25519
                    | Self::EcP256
                    | Self::EcP384
                    | Self::EcP521
                    | Self::Rsa2048
                    | Self::Rsa3072
                    | Self::Rsa4096
            ),
            KeyUsage::Tls | KeyUsage::Signing => matches!(
                self,
                Self::Rsa2048
                    | Self::Rsa3072
                    | Self::Rsa4096
                    | Self::EcP256
                    | Self::EcP384
                    | Self::EcP521
                    | Self::Ed25519
            ),
            KeyUsage::Pgp => matches!(
                self,
                Self::Rsa2048
                    | Self::Rsa3072
                    | Self::Rsa4096
                    | Self::EcP256
                    | Self::EcP384
                    | Self::EcP521
                    | Self::Ed25519
                    | Self::X25519
            ),
        };
        if allowed {
            Ok(())
        } else {
            Err(CodecError::Refused)
        }
    }
}

/// Factor kind for composite local single-user unlock (`vault_local_unlock_slot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalFactorKind {
    /// User passphrase derived via Argon2id.
    Password,
    /// Keyfile hashed via streaming BLAKE3 / HKDF.
    KeyFile,
    /// FIDO2 `hmac-secret` 32-byte PRF output.
    Fido2HmacSecret,
    /// OS Keyring / Keychain 32-byte hardware-backed secret.
    OsKeyring,
    /// Offline 32-byte recovery key.
    Recovery,
    /// `YubiKey` HMAC-SHA1 challenge-response (20-byte response bound to domain challenge).
    YubiKeyChallenge,
}

impl LocalFactorKind {
    /// Stable string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::KeyFile => "key_file",
            Self::Fido2HmacSecret => "fido2_hmac_secret",
            Self::OsKeyring => "os_keyring",
            Self::Recovery => "recovery",
            Self::YubiKeyChallenge => "yubikey_challenge",
        }
    }

    /// Binary tag byte used in canonical composite factor descriptors.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Password => 1,
            Self::KeyFile => 2,
            Self::Fido2HmacSecret => 3,
            Self::OsKeyring => 4,
            Self::Recovery => 5,
            Self::YubiKeyChallenge => 6,
        }
    }

    /// Decode from binary tag byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Password),
            2 => Some(Self::KeyFile),
            3 => Some(Self::Fido2HmacSecret),
            4 => Some(Self::OsKeyring),
            5 => Some(Self::Recovery),
            6 => Some(Self::YubiKeyChallenge),
            _ => None,
        }
    }

    /// Parse from string label.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "password" => Ok(Self::Password),
            "key_file" => Ok(Self::KeyFile),
            "fido2_hmac_secret" => Ok(Self::Fido2HmacSecret),
            "os_keyring" => Ok(Self::OsKeyring),
            "recovery" => Ok(Self::Recovery),
            "yubikey_challenge" => Ok(Self::YubiKeyChallenge),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Return `true` if `bytes` appear to contain private key material (PEM `PRIVATE KEY`,
/// OpenSSH `openssh-key-v1` header, or `OpenPGP` secret/subkey packet tag for `KeyUsage::Pgp`).
#[must_use]
pub fn public_blob_has_private_markers(key_usage: KeyUsage, bytes: &[u8]) -> bool {
    const PRIVATE_KEY_MARKER: &[u8] = b"PRIVATE KEY";
    const OPENSSH_V1_MARKER: &[u8] = b"openssh-key-v1";
    let has_text_marker = bytes
        .windows(PRIVATE_KEY_MARKER.len())
        .any(|w| w.eq_ignore_ascii_case(PRIVATE_KEY_MARKER))
        || bytes
            .windows(OPENSSH_V1_MARKER.len())
            .any(|w| w == OPENSSH_V1_MARKER);
    let has_pgp_secret_hdr = key_usage == KeyUsage::Pgp
        && matches!(bytes.first(), Some(0x94..=0x97 | 0x9C..=0x9F | 0xC5 | 0xC7));
    has_text_marker || has_pgp_secret_hdr
}

/// Scope level for a [`VaultGrant`] (`vault_grant.grant_scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScopeKind {
    /// Whole-vault grant.
    Vault,
    /// Group-subtree grant (inherited by descendants).
    Group,
    /// Individual secret grant.
    Secret,
}

impl GrantScopeKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Group => "group",
            Self::Secret => "secret",
        }
    }

    /// Parse from SQL column text. Legacy `folder` / `item` aliases are accepted.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "vault" => Ok(Self::Vault),
            "group" | "folder" => Ok(Self::Group),
            "secret" | "item" => Ok(Self::Secret),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Principal kind referenced by a [`VaultGrant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantPrincipalKind {
    /// Human user.
    User,
    /// Member group.
    Group,
    /// Service account.
    ServiceAccount,
}

impl_str_enum!(
    GrantPrincipalKind,
    StoreError::Corrupt,
    User => "user",
    Group => "group",
    ServiceAccount => "service_account"
);

/// Grant evaluation effect (`deny` unconditionally overrides `allow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantEffect {
    /// Permits listed capabilities unless overridden by a matching `Deny`.
    Allow,
    /// Denies listed capabilities unconditionally.
    Deny,
}

impl_str_enum!(
    GrantEffect,
    StoreError::Corrupt,
    Allow => "allow",
    Deny => "deny"
);

/// Closed set of Mark 2 data-plane capabilities permitted in `vault_grant.permissions`.
///
/// `ReadMetadata` never implies `RevealField`; `RevealField` is granted per canonical
/// target after alias resolution, never by alias alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultCapability {
    /// Read item/group metadata and non-secret fields.
    ReadMetadata,
    /// Reveal a decrypted field value (canonical target only).
    RevealField,
    /// Download an attachment blob.
    DownloadAttachment,
    /// Create or update groups, items, fields, tags, and attachments.
    Write,
    /// Read version history.
    ReadHistory,
    /// Request SSH signing without exporting private key material.
    SshSign,
    /// Modify policy-governed tag keys.
    ManageAccessTags,
    /// Issue expiring member-share links.
    Share,
    /// Manage vault metadata and lifecycle.
    ManageVault,
    /// Manage scope members and member groups.
    ManageMembers,
    /// Manage access policies.
    ManagePolicies,
    /// Publish or retire secret templates.
    ManageTemplates,
    /// Manage standalone certificates.
    ManageCerts,
    /// Manage standalone keys.
    ManageKeys,
    /// Manage PKI roles and issuing.
    ManagePki,
    /// Manage JIT targets and leases.
    ManageJit,
    /// Full administrative capability set.
    Admin,
}

impl VaultCapability {
    /// Every capability, in canonical sorted order.
    pub const ALL: [Self; 17] = [
        Self::ReadMetadata,
        Self::RevealField,
        Self::DownloadAttachment,
        Self::Write,
        Self::ReadHistory,
        Self::SshSign,
        Self::ManageAccessTags,
        Self::Share,
        Self::ManageVault,
        Self::ManageMembers,
        Self::ManagePolicies,
        Self::ManageTemplates,
        Self::ManageCerts,
        Self::ManageKeys,
        Self::ManagePki,
        Self::ManageJit,
        Self::Admin,
    ];

    /// Stable canonical permission string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadMetadata => "read_metadata",
            Self::RevealField => "reveal_field",
            Self::DownloadAttachment => "download_attachment",
            Self::Write => "write",
            Self::ReadHistory => "read_history",
            Self::SshSign => "ssh_sign",
            Self::ManageAccessTags => "manage_access_tags",
            Self::Share => "share",
            Self::ManageVault => "manage_vault",
            Self::ManageMembers => "manage_members",
            Self::ManagePolicies => "manage_policies",
            Self::ManageTemplates => "manage_templates",
            Self::ManageCerts => "manage_certs",
            Self::ManageKeys => "manage_keys",
            Self::ManagePki => "manage_pki",
            Self::ManageJit => "manage_jit",
            Self::Admin => "admin",
        }
    }

    /// Parse a single capability string from the closed set.
    ///
    /// Accepts the canonical bare form and the legacy `vault:`-prefixed forms
    /// (`vault:read_meta`, `vault:read_secret`, `vault:write`, `vault:ssh_sign`).
    ///
    /// # Errors
    /// Returns [`StoreError::CorruptAcl`] for any unknown capability string.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        let normalized = raw.strip_prefix("vault:").unwrap_or(raw);
        match normalized {
            "read_metadata" | "read_meta" => Ok(Self::ReadMetadata),
            "reveal_field" | "read_secret" => Ok(Self::RevealField),
            "download_attachment" => Ok(Self::DownloadAttachment),
            "write" => Ok(Self::Write),
            "read_history" => Ok(Self::ReadHistory),
            "ssh_sign" => Ok(Self::SshSign),
            "manage_access_tags" => Ok(Self::ManageAccessTags),
            "share" => Ok(Self::Share),
            "manage_vault" => Ok(Self::ManageVault),
            "manage_members" => Ok(Self::ManageMembers),
            "manage_policies" => Ok(Self::ManagePolicies),
            "manage_templates" => Ok(Self::ManageTemplates),
            "manage_certs" => Ok(Self::ManageCerts),
            "manage_keys" => Ok(Self::ManageKeys),
            "manage_pki" => Ok(Self::ManagePki),
            "manage_jit" => Ok(Self::ManageJit),
            "admin" => Ok(Self::Admin),
            _ => Err(StoreError::CorruptAcl),
        }
    }

    /// Whether this capability is the full administrative capability.
    #[must_use]
    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Parse `vault_grant.permissions` JSON array strictly, failing closed on malformed JSON,
/// non-array values, duplicates/unsorted inputs, or unknown capability strings.
///
/// # Errors
/// Returns [`StoreError::CorruptAcl`] on any parse or validation failure.
pub fn parse_canonical_permissions(json: &str) -> Result<Vec<VaultCapability>, StoreError> {
    if json.len() < 2 || json.len() > 2048 {
        return Err(StoreError::CorruptAcl);
    }
    let raw: Vec<String> = serde_json::from_str(json).map_err(|_| StoreError::CorruptAcl)?;
    let mut caps = Vec::with_capacity(raw.len());
    for entry in raw {
        let cap = VaultCapability::parse(&entry)?;
        if let Some(prev) = caps.last()
            && *prev >= cap
        {
            return Err(StoreError::CorruptAcl);
        }
        caps.push(cap);
    }
    Ok(caps)
}

/// Serialize a capability slice into canonical sorted, deduplicated JSON (`<= 2048` bytes).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if the encoded JSON exceeds 2048 bytes.
pub fn encode_canonical_permissions(caps: &[VaultCapability]) -> Result<String, StoreError> {
    let mut set = BTreeSet::new();
    for cap in caps {
        set.insert(*cap);
    }
    let strs: Vec<&'static str> = set.into_iter().map(VaultCapability::as_str).collect();
    let json = serde_json::to_string(&strs).map_err(|_| StoreError::Invalid)?;
    if json.len() > 2048 {
        return Err(StoreError::Invalid);
    }
    Ok(json)
}

/// Entity kind recorded in `vault_change_log` (`vault_change_log.entity_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeEntityKind {
    /// Vault metadata or lifecycle.
    Vault,
    /// Group create / move / trash.
    Group,
    /// Secret create / update / trash / restore.
    Secret,
    /// Secret version snapshot append / restore.
    SecretVersion,
    /// Key epoch / slot upsert / rotation / revocation.
    KeySlot,
    /// Standalone certificate change.
    Cert,
    /// Standalone key change.
    Key,
    /// Grant create / revoke.
    Grant,
    /// Attachment manifest / blob change.
    Attachment,
    /// Icon upsert / delete.
    Icon,
    /// Secret tag set replacement.
    Tag,
    /// Agent authorization policy change.
    AgentPolicy,
    /// Member / member-group change.
    Member,
    /// Secret template publish / retire.
    Template,
}

impl ChangeEntityKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Group => "group",
            Self::Secret => "secret",
            Self::SecretVersion => "secret_version",
            Self::KeySlot => "key_slot",
            Self::Cert => "cert",
            Self::Key => "key",
            Self::Grant => "grant",
            Self::Attachment => "attachment",
            Self::Icon => "icon",
            Self::Tag => "tag",
            Self::AgentPolicy => "agent_policy",
            Self::Member => "member",
            Self::Template => "template",
        }
    }

    /// Parse from SQL column text. Legacy `folder` / `item` / `file` aliases are accepted.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "vault" => Ok(Self::Vault),
            "group" | "folder" => Ok(Self::Group),
            "secret" | "item" => Ok(Self::Secret),
            "secret_version" | "item_version" => Ok(Self::SecretVersion),
            "key_slot" => Ok(Self::KeySlot),
            "cert" | "certificate" => Ok(Self::Cert),
            "key" => Ok(Self::Key),
            "grant" => Ok(Self::Grant),
            "attachment" | "file" | "item_file" => Ok(Self::Attachment),
            "icon" => Ok(Self::Icon),
            "tag" => Ok(Self::Tag),
            "agent_policy" => Ok(Self::AgentPolicy),
            "member" => Ok(Self::Member),
            "template" => Ok(Self::Template),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Mutation operation recorded in `vault_change_log` (`vault_change_log.op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOp {
    /// Created or updated.
    Upsert,
    /// Soft-deleted (Trash).
    Trash,
    /// Restored from Trash.
    Restore,
    /// Hard-purged tombstone (zero ciphertext remains).
    Delete,
}

impl_str_enum!(
    ChangeOp,
    StoreError::Corrupt,
    Upsert => "upsert",
    Trash => "trash",
    Restore => "restore",
    Delete => "delete"
);

/// Classification of a [`VaultIcon`] entry (`vault_icon.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultIconKind {
    /// Curated built-in icon referenced by slug (`png_bytes` = `None`).
    BuiltIn,
    /// Validated, stripped canonical RGBA8 PNG custom icon (`<= 128 KiB`, `<= 256x256`).
    CustomPng,
}

impl_str_enum!(
    VaultIconKind,
    StoreError::Corrupt,
    BuiltIn => "built_in",
    CustomPng => "custom_png"
);

/// Single-instance scope row (`vault_scope`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultScope {
    /// `UUIDv7` identifier (never [`ROOT_UUID`]).
    pub id: Id,
    /// Instance flavor (`user`, `family`, or `business`).
    pub flavor: InstanceFlavor,
    /// Scope lifecycle status.
    pub status: ScopeStatus,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Vault header row (`vault`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vault {
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Unique live slug within the scope (`1..=64` bytes).
    pub slug: VaultSlug,
    /// Display name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Vault classification (`personal`, `shared`, `service`).
    pub vault_kind: VaultKind,
    /// Encryption mode (`server_sealed` or `client_e2ee_double`).
    pub encryption_mode: EncryptionMode,
    /// Current inner DEK epoch row (`vault_key_epoch.id`, layer `inner`).
    pub current_inner_key_id: Id,
    /// Current outer DEK epoch row (only on `remote_server` + `client_e2ee_double`).
    pub current_outer_key_id: Option<Id>,
    /// True when DEK rotation must complete before new writes.
    pub rekey_required: bool,
    /// Monotonic per-vault sync counter.
    pub sync_seq: u64,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Soft-delete timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

impl Vault {
    /// Whether this vault is soft-deleted (trashed).
    #[must_use]
    pub const fn is_trashed(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// DEK epoch row (`vault_key_epoch`); `id` is the key identifier referenced by sealed cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyEpoch {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Epoch key identifier (`UUIDv7`), referenced as `key_id` by sealed cells.
    pub id: Id,
    /// Epoch layer (`inner` or `outer`).
    pub layer: KeyEpochLayer,
    /// Epoch number (`>= 1`), unique per `(vault_id, layer)`.
    pub epoch: u64,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Retirement timestamp; retired epochs still decrypt retained history during rotation.
    pub retired_at: Option<Timestamp>,
}

impl VaultKeyEpoch {
    /// Whether this epoch has been retired.
    #[must_use]
    pub const fn is_retired(&self) -> bool {
        self.retired_at.is_some()
    }
}

/// Wrapped DEK slot row (`vault_key_slot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeySlot {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` slot identifier.
    pub id: Id,
    /// Target epoch key identifier (`vault_key_epoch.id`).
    pub key_id: Id,
    /// Slot layer (`inner` or `outer`).
    pub layer: KeyEpochLayer,
    /// Target epoch number (`>= 1`).
    pub epoch: u64,
    /// Authorized principal kind.
    pub principal_kind: PrincipalKind,
    /// Authorized principal identifier.
    pub principal_id: Id,
    /// Recipient principal key identifier, when `principal_kind` requires one.
    pub recipient_key_id: Option<Id>,
    /// `VG01` envelope wrapping the DEK bytes for this slot.
    pub wrapped_key: Vec<u8>,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Non-secret persisted local unlock slot (`vault_local_unlock_slot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultLocalUnlockSlot {
    /// `UUIDv7` slot identifier.
    pub id: Id,
    /// Human-readable slot label (`1..=128` bytes).
    pub slot_label: String,
    /// Canonical binary factor manifest bytes (non-secret salts, Argon2id params, factor kinds).
    pub factor_manifest: Vec<u8>,
    /// `VG01` envelope wrapping the local master key (`None` once revoked).
    pub wrapped_local_mk: Option<Vec<u8>>,
    /// Lifecycle status (`active` or `revoked`).
    pub status: KeyStatus,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Persisted icon entry (`vault_icon`).
#[derive(Clone, PartialEq, Eq)]
pub struct VaultIcon {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Built-in slug (e.g. `"dragon"`) or canonical lowercase `UUIDv7` string for custom PNGs.
    pub id: String,
    /// Built-in or custom PNG kind.
    pub kind: VaultIconKind,
    /// Canonical stripped PNG bytes (`Some` for `CustomPng`; `None` for `BuiltIn`).
    pub png_bytes: Option<Vec<u8>>,
    /// Pixel width (`1..=256`, `Some` for `CustomPng`).
    pub width: Option<u16>,
    /// Pixel height (`1..=256`, `Some` for `CustomPng`).
    pub height: Option<u16>,
    /// SHA-256 digest of canonical PNG bytes (`Some` for `CustomPng`).
    pub sha256: Option<[u8; 32]>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl fmt::Debug for VaultIcon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultIcon")
            .field("vault_id", &self.vault_id)
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("png_bytes_len", &self.png_bytes.as_ref().map(Vec::len))
            .field("width", &self.width)
            .field("height", &self.height)
            .field("sha256", &self.sha256)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl VaultIcon {
    /// Construct a built-in [`VaultIcon`] entry for `slug` (must be in [`crate::icon::BUILTIN_ICONS`]).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if `slug` is not a recognized built-in icon.
    pub fn built_in(vault_id: Id, slug: &str, created_at: Timestamp) -> Result<Self, StoreError> {
        if !crate::icon::is_builtin_icon(slug) {
            return Err(StoreError::Invalid);
        }
        Ok(Self {
            vault_id,
            id: slug.to_owned(),
            kind: VaultIconKind::BuiltIn,
            png_bytes: None,
            width: None,
            height: None,
            sha256: None,
            created_at,
        })
    }

    /// Construct a validated `CustomPng` [`VaultIcon`] entry from [`crate::icon::NormalizedIcon`].
    #[must_use]
    pub fn custom_png(
        vault_id: Id,
        id: Id,
        normalized: crate::icon::NormalizedIcon,
        created_at: Timestamp,
    ) -> Self {
        Self {
            vault_id,
            id: id.hyphenated().to_string(),
            kind: VaultIconKind::CustomPng,
            png_bytes: Some(normalized.png_bytes),
            width: Some(normalized.width),
            height: Some(normalized.height),
            sha256: Some(normalized.sha256),
            created_at,
        }
    }

    /// Validate structural invariants before persistence.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if fields violate kind, length, or ID rules.
    pub fn validate(&self) -> Result<(), StoreError> {
        match self.kind {
            VaultIconKind::BuiltIn => {
                if !crate::icon::is_builtin_icon(&self.id)
                    || self.png_bytes.is_some()
                    || self.width.is_some()
                    || self.height.is_some()
                    || self.sha256.is_some()
                {
                    return Err(StoreError::Invalid);
                }
            }
            VaultIconKind::CustomPng => {
                let parsed_id = Uuid::parse_str(&self.id).map_err(|_| StoreError::Invalid)?;
                if !validate_uuid_v7(parsed_id) || parsed_id.hyphenated().to_string() != self.id {
                    return Err(StoreError::Invalid);
                }
                let Some(bytes) = &self.png_bytes else {
                    return Err(StoreError::Invalid);
                };
                let Some(expected_sha256) = self.sha256 else {
                    return Err(StoreError::Invalid);
                };
                if !self.width.is_some_and(|w| (1..=256).contains(&w))
                    || !self.height.is_some_and(|h| (1..=256).contains(&h))
                    || bytes.is_empty()
                    || bytes.len() > crate::icon::MAX_ICON_BYTES
                {
                    return Err(StoreError::Invalid);
                }
                let actual_sha256: [u8; 32] = Sha256::digest(bytes).into();
                if actual_sha256 != expected_sha256 {
                    return Err(StoreError::Invalid);
                }
            }
        }
        Ok(())
    }
}

/// Validate an icon identifier: either a curated built-in slug or a canonical lowercase `UUIDv7` string.
///
/// # Errors
/// Returns [`StoreError::Invalid`] if malformed.
pub fn validate_icon_id(icon_id: &str) -> Result<(), StoreError> {
    if crate::icon::is_builtin_icon(icon_id) {
        return Ok(());
    }
    let parsed = Uuid::parse_str(icon_id).map_err(|_| StoreError::Invalid)?;
    if !validate_uuid_v7(parsed) || parsed.hyphenated().to_string() != icon_id {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Hierarchical group directory node (`vault_group`).
///
/// `slug` is the validated final path segment and `full_prefix` is the canonical joined
/// prefix; renaming or moving a group rewrites only group rows (`O(subgroups)`), never
/// secret payloads, because content sealed-cell `ContextAad` excludes mutable path data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultGroup {
    /// `UUIDv7` identifier (never [`ROOT_UUID`]).
    pub id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Optional parent group identifier.
    pub parent_id: Option<Id>,
    /// Stored non-null parent slot: [`ROOT_UUID`] at the root, else `parent_id`.
    pub parent_slot: Id,
    /// Human display label (`1..=128` NFC bytes, no controls). Editing `name` alone
    /// preserves `slug` / `full_prefix`.
    pub name: String,
    /// Validated path segment (`slug = name` initially on auto-create).
    pub slug: PathSegment,
    /// Optional icon identifier (built-in slug or custom `UUIDv7` string).
    pub icon_id: Option<String>,
    /// Sibling ordering position.
    pub sort_order: i64,
    /// Canonical joined group prefix (`1..=1024` bytes, depth `1..=8`).
    pub full_prefix: GroupPrefix,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

impl VaultGroup {
    /// Return the non-null `parent_slot` for an optional parent: [`ROOT_UUID`] at the root.
    #[must_use]
    pub const fn slot_for_optional(parent_id: Option<Id>) -> Id {
        slot_for_optional(parent_id)
    }

    /// Validate slot, slug/prefix, and display-name invariants before persistence.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if `parent_slot != slot_for_optional(parent_id)`,
    /// the slug is not the final `full_prefix` segment, or the name violates its bounds.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.parent_slot != slot_for_optional(self.parent_id) {
            return Err(StoreError::Invalid);
        }
        if self.id == ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        validate_display_name(&self.name)?;
        let last = self
            .full_prefix
            .segments()
            .last()
            .ok_or(StoreError::Invalid)?;
        if *last != self.slug {
            return Err(StoreError::Invalid);
        }
        if let Some(icon_id) = &self.icon_id {
            validate_icon_id(icon_id)?;
        }
        Ok(())
    }
}

/// Validate a human display name (`1..=128` NFC bytes, no controls).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on violation.
pub fn validate_display_name(name: &str) -> Result<(), StoreError> {
    if name.is_empty() || name.len() > 128 || !is_nfc(name) || name.chars().any(char::is_control) {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Validate a standalone cert/key domain name (`1..=128` NFC bytes, no controls).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on violation.
pub fn validate_domain_name(name: &str) -> Result<(), StoreError> {
    validate_display_name(name)
}

/// KV secret header row (`vault_secret`).
///
/// Plaintext on this row is limited to the audited metadata boundary (`leaf_key`,
/// `secret_type`, `url`, derived `url_origin`, and `username`); `value_*` and `notes_*`
/// are sealed envelope metadata and never carry plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecret {
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Optional parent group identifier.
    pub group_id: Option<Id>,
    /// Stored non-null group slot: [`ROOT_UUID`] at the root, else `group_id`.
    pub group_slot: Id,
    /// Leaf path segment; IS the item title/leaf segment (no separate title column).
    pub leaf_key: PathSegment,
    /// Template identifier (`login`, `ssh`, ..., or `custom_<32 lowercase hex>`).
    pub secret_type: String,
    /// Pinned template revision (`>= 1`).
    pub template_revision: i64,
    /// Optional plaintext URL (`<= 2048` UTF-8 bytes, never encrypted).
    pub url: Option<String>,
    /// Derived canonical `scheme://host[:port]` origin (`<= 320` bytes) for browser matching.
    pub url_origin: Option<UrlOrigin>,
    /// Optional plaintext username (`<= 1024` UTF-8 bytes).
    pub username: Option<String>,
    /// Sibling ordering position.
    pub sort_order: i64,
    /// Optional icon identifier.
    pub icon_id: Option<String>,
    /// Optimistic concurrency / version counter; also the history PK component.
    pub row_version: u64,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Soft-delete (trash) timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Whether the secret is administratively disabled.
    pub disabled: bool,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor identifier.
    pub created_by_id: Option<Id>,
    /// Last updater actor kind.
    pub updated_by_kind: ActorKind,
    /// Last updater actor identifier.
    pub updated_by_id: Option<Id>,
    /// `VG01` envelope wrapping the `VGPM2` tag-`1` primary value bytes.
    pub value_cipher: Vec<u8>,
    /// Fresh seal identifier for `value_cipher`.
    pub value_seal_id: Id,
    /// Inner DEK epoch key for `value_cipher` (`vault_key_epoch.id`).
    pub value_key_id: Id,
    /// Outer DEK epoch key for `value_cipher` (`client_e2ee_double` server rows).
    pub value_outer_key_id: Option<Id>,
    /// `VG01` envelope wrapping the `VGPM2` tag-`2` notes bytes (`None` across all `notes_*` when absent).
    pub notes_cipher: Option<Vec<u8>>,
    /// Seal identifier for `notes_cipher`.
    pub notes_seal_id: Option<Id>,
    /// Inner DEK epoch key for `notes_cipher`.
    pub notes_key_id: Option<Id>,
    /// Outer DEK epoch key for `notes_cipher`.
    pub notes_outer_key_id: Option<Id>,
}

impl VaultSecret {
    /// Return the non-null `group_slot` for an optional group.
    #[must_use]
    pub const fn slot_for_optional(group_id: Option<Id>) -> Id {
        slot_for_optional(group_id)
    }

    /// Assemble the full canonical [`SecretKey`] from this row and its group prefix.
    ///
    /// # Errors
    /// Returns [`crate::uri::UriError::InvalidPath`] if the joined key exceeds its byte bound.
    pub fn key(
        &self,
        group_prefix: Option<&GroupPrefix>,
    ) -> Result<SecretKey, crate::uri::UriError> {
        SecretKey::from_parts(group_prefix, &self.leaf_key)
    }

    /// Whether this secret is trashed.
    #[must_use]
    pub const fn is_trashed(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Validate the `group_slot` invariant, notes-envelope completeness, and the
    /// SQL invariants mirrored from the schema (`id != ROOT_UUID`,
    /// `template_revision >= 1`, `url`/`url_origin` consistency, non-empty ciphers).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if `group_slot != slot_for_optional(group_id)`,
    /// the username exceeds [`MAX_USERNAME_BYTES`], only part of the `notes_*` envelope
    /// is present, or any mirrored SQL invariant fails.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.id == ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        if self.template_revision < 1 {
            return Err(StoreError::Invalid);
        }
        if self.value_cipher.is_empty() {
            return Err(StoreError::Invalid);
        }
        if self
            .notes_cipher
            .as_ref()
            .is_some_and(std::vec::Vec::is_empty)
        {
            return Err(StoreError::Invalid);
        }
        let derived_origin = match &self.url {
            Some(url) => validate_plaintext_url(url).map_err(|_| StoreError::Invalid)?,
            None => None,
        };
        if derived_origin != self.url_origin {
            return Err(StoreError::Invalid);
        }
        if self.group_slot != slot_for_optional(self.group_id) {
            return Err(StoreError::Invalid);
        }
        if self
            .username
            .as_ref()
            .is_some_and(|u| u.len() > MAX_USERNAME_BYTES)
        {
            return Err(StoreError::Invalid);
        }
        let notes_present = self.notes_cipher.is_some()
            && self.notes_seal_id.is_some()
            && self.notes_key_id.is_some();
        let notes_absent = self.notes_cipher.is_none()
            && self.notes_seal_id.is_none()
            && self.notes_key_id.is_none()
            && self.notes_outer_key_id.is_none();
        if !notes_present && !notes_absent {
            return Err(StoreError::Invalid);
        }
        if let Some(icon_id) = &self.icon_id {
            validate_icon_id(icon_id)?;
        }
        Ok(())
    }
}

/// Immutable history snapshot row (`vault_secret_version`): every `vault_secret`
/// data column plus `recorded_at`, keyed by `(vault_id, id, row_version)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretVersion {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Secret identifier (the live `vault_secret.id` at snapshot time).
    pub id: Id,
    /// Optional parent group identifier at snapshot time.
    pub group_id: Option<Id>,
    /// Stored non-null group slot at snapshot time.
    pub group_slot: Id,
    /// Leaf path segment at snapshot time.
    pub leaf_key: PathSegment,
    /// Template identifier at snapshot time.
    pub secret_type: String,
    /// Pinned template revision at snapshot time.
    pub template_revision: i64,
    /// Plaintext URL at snapshot time.
    pub url: Option<String>,
    /// Derived URL origin at snapshot time.
    pub url_origin: Option<UrlOrigin>,
    /// Plaintext username at snapshot time.
    pub username: Option<String>,
    /// Sibling ordering position at snapshot time.
    pub sort_order: i64,
    /// Icon identifier at snapshot time.
    pub icon_id: Option<String>,
    /// Snapshot version (`vault_secret.row_version` after the write).
    pub row_version: u64,
    /// Secret creation timestamp at snapshot time.
    pub created_at: Timestamp,
    /// Secret update timestamp at snapshot time.
    pub updated_at: Timestamp,
    /// Trash timestamp at snapshot time.
    pub deleted_at: Option<Timestamp>,
    /// Expiry timestamp at snapshot time.
    pub expires_at: Option<Timestamp>,
    /// Disabled flag at snapshot time.
    pub disabled: bool,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor identifier.
    pub created_by_id: Option<Id>,
    /// Updater actor kind.
    pub updated_by_kind: ActorKind,
    /// Updater actor identifier.
    pub updated_by_id: Option<Id>,
    /// Sealed primary value bytes (copied byte-for-byte when unchanged).
    pub value_cipher: Vec<u8>,
    /// Seal identifier for `value_cipher`.
    pub value_seal_id: Id,
    /// Inner DEK epoch key for `value_cipher`.
    pub value_key_id: Id,
    /// Outer DEK epoch key for `value_cipher`.
    pub value_outer_key_id: Option<Id>,
    /// Sealed notes bytes, when present.
    pub notes_cipher: Option<Vec<u8>>,
    /// Seal identifier for `notes_cipher`.
    pub notes_seal_id: Option<Id>,
    /// Inner DEK epoch key for `notes_cipher`.
    pub notes_key_id: Option<Id>,
    /// Outer DEK epoch key for `notes_cipher`.
    pub notes_outer_key_id: Option<Id>,
    /// Snapshot recording timestamp.
    pub recorded_at: Timestamp,
}

impl VaultSecretVersion {
    /// Snapshot a live [`VaultSecret`] row, copying sealed cells byte-for-byte.
    #[must_use]
    pub fn from_secret(secret: &VaultSecret, recorded_at: Timestamp) -> Self {
        Self {
            vault_id: secret.vault_id,
            id: secret.id,
            group_id: secret.group_id,
            group_slot: secret.group_slot,
            leaf_key: secret.leaf_key.clone(),
            secret_type: secret.secret_type.clone(),
            template_revision: secret.template_revision,
            url: secret.url.clone(),
            url_origin: secret.url_origin.clone(),
            username: secret.username.clone(),
            sort_order: secret.sort_order,
            icon_id: secret.icon_id.clone(),
            row_version: secret.row_version,
            created_at: secret.created_at,
            updated_at: secret.updated_at,
            deleted_at: secret.deleted_at,
            expires_at: secret.expires_at,
            disabled: secret.disabled,
            created_by_kind: secret.created_by_kind,
            created_by_id: secret.created_by_id,
            updated_by_kind: secret.updated_by_kind,
            updated_by_id: secret.updated_by_id,
            value_cipher: secret.value_cipher.clone(),
            value_seal_id: secret.value_seal_id,
            value_key_id: secret.value_key_id,
            value_outer_key_id: secret.value_outer_key_id,
            notes_cipher: secret.notes_cipher.clone(),
            notes_seal_id: secret.notes_seal_id,
            notes_key_id: secret.notes_key_id,
            notes_outer_key_id: secret.notes_outer_key_id,
            recorded_at,
        }
    }
}

/// Non-ciphertext version-history projection (`vault_secret_version` without sealed cells).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretVersionMeta {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Secret identifier.
    pub id: Id,
    /// Snapshot version (`row_version`).
    pub row_version: u64,
    /// Template identifier at snapshot time.
    pub secret_type: String,
    /// Pinned template revision at snapshot time.
    pub template_revision: i64,
    /// Group identifier at snapshot time.
    pub group_id: Option<Id>,
    /// Leaf path segment at snapshot time.
    pub leaf_key: PathSegment,
    /// Disabled flag at snapshot time.
    pub disabled: bool,
    /// Trash timestamp at snapshot time.
    pub deleted_at: Option<Timestamp>,
    /// Snapshot recording timestamp.
    pub recorded_at: Timestamp,
}

impl From<&VaultSecretVersion> for VaultSecretVersionMeta {
    fn from(version: &VaultSecretVersion) -> Self {
        Self {
            vault_id: version.vault_id,
            id: version.id,
            row_version: version.row_version,
            secret_type: version.secret_type.clone(),
            template_revision: version.template_revision,
            group_id: version.group_id,
            leaf_key: version.leaf_key.clone(),
            disabled: version.disabled,
            deleted_at: version.deleted_at,
            recorded_at: version.recorded_at,
        }
    }
}

/// Unified custom field row (`vault_secret_field`).
///
/// Exactly one storage side is populated: `plain` rows carry `plain_value`
/// (plus an optional SHA-256 `plain_digest` index key) and null every sealed
/// column; `sealed` rows carry `sealed_value` / `seal_id` / `key_id` and null
/// both plain columns. Mandatory-sealed `type_hint`s are always `sealed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretField {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Immutable `UUIDv7` field identifier (durable `vg://` / policy binding).
    pub field_id: Id,
    /// Immutable field key (`[a-z][a-z0-9_]{0,63}`).
    pub field_key: FieldKey,
    /// Optional human display label.
    pub label: Option<String>,
    /// Value type hint (closed set in [`crate::templates::FieldTypeHint`]).
    pub type_hint: FieldTypeHint,
    /// Ordering position.
    pub sort_order: i64,
    /// Storage mode (`plain` or `sealed`).
    pub storage: FieldStorage,
    /// Plaintext value (`plain` rows only).
    pub plain_value: Option<String>,
    /// `SHA-256(plain_value)` exact-match index key (`plain` rows, optional; never on sealed rows).
    pub plain_digest: Option<[u8; 32]>,
    /// `VG01` envelope wrapping the `VGPM2` tag-`3` field bytes (`sealed` rows only).
    pub sealed_value: Option<Vec<u8>>,
    /// Seal identifier for `sealed_value`.
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `sealed_value`.
    pub key_id: Option<Id>,
    /// Outer DEK epoch key for `sealed_value`.
    pub outer_key_id: Option<Id>,
}

impl VaultSecretField {
    /// Build a `plain` field row, computing `plain_digest = SHA-256(plain_value)`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn plain(
        vault_id: Id,
        secret_id: Id,
        field_id: Id,
        field_key: FieldKey,
        label: Option<String>,
        type_hint: FieldTypeHint,
        sort_order: i64,
        plain_value: String,
    ) -> Self {
        let plain_digest: [u8; 32] = Sha256::digest(plain_value.as_bytes()).into();
        Self {
            vault_id,
            secret_id,
            field_id,
            field_key,
            label,
            type_hint,
            sort_order,
            storage: FieldStorage::Plain,
            plain_value: Some(plain_value),
            plain_digest: Some(plain_digest),
            sealed_value: None,
            seal_id: None,
            key_id: None,
            outer_key_id: None,
        }
    }

    /// Build a `sealed` field row.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn sealed(
        vault_id: Id,
        secret_id: Id,
        field_id: Id,
        field_key: FieldKey,
        label: Option<String>,
        type_hint: FieldTypeHint,
        sort_order: i64,
        sealed_value: Vec<u8>,
        seal_id: Id,
        key_id: Id,
        outer_key_id: Option<Id>,
    ) -> Self {
        Self {
            vault_id,
            secret_id,
            field_id,
            field_key,
            label,
            type_hint,
            sort_order,
            storage: FieldStorage::Sealed,
            plain_value: None,
            plain_digest: None,
            sealed_value: Some(sealed_value),
            seal_id: Some(seal_id),
            key_id: Some(key_id),
            outer_key_id,
        }
    }

    /// Whether this field is stored sealed.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        matches!(self.storage, FieldStorage::Sealed)
    }

    /// Validate storage-side exclusivity and the mandatory-sealed rule.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if the populated columns do not match `storage`,
    /// or a mandatory-sealed `type_hint` is stored `plain`.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.type_hint.must_be_sealed() && self.storage != FieldStorage::Sealed {
            return Err(StoreError::Invalid);
        }
        match self.storage {
            FieldStorage::Plain => {
                if self.plain_value.is_none()
                    || self.sealed_value.is_some()
                    || self.seal_id.is_some()
                    || self.key_id.is_some()
                    || self.outer_key_id.is_some()
                {
                    return Err(StoreError::Invalid);
                }
            }
            FieldStorage::Sealed => {
                if self.plain_value.is_some()
                    || self.plain_digest.is_some()
                    || self.sealed_value.is_none()
                    || self.seal_id.is_none()
                    || self.key_id.is_none()
                {
                    return Err(StoreError::Invalid);
                }
            }
        }
        Ok(())
    }
}

/// Historical custom-field snapshot row (`vault_secret_version_field`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretVersionField {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Snapshot version (`vault_secret_version.row_version`).
    pub row_version: u64,
    /// Immutable field identifier.
    pub field_id: Id,
    /// Immutable field key.
    pub field_key: FieldKey,
    /// Optional human display label.
    pub label: Option<String>,
    /// Value type hint.
    pub type_hint: FieldTypeHint,
    /// Ordering position.
    pub sort_order: i64,
    /// Storage mode.
    pub storage: FieldStorage,
    /// Plaintext value (`plain` snapshots only).
    pub plain_value: Option<String>,
    /// `SHA-256(plain_value)` index key.
    pub plain_digest: Option<[u8; 32]>,
    /// Sealed field bytes (`sealed` snapshots only).
    pub sealed_value: Option<Vec<u8>>,
    /// Seal identifier for `sealed_value`.
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `sealed_value`.
    pub key_id: Option<Id>,
    /// Outer DEK epoch key for `sealed_value`.
    pub outer_key_id: Option<Id>,
}

impl From<&VaultSecretField> for VaultSecretVersionField {
    fn from(field: &VaultSecretField) -> Self {
        // `row_version` is filled by the snapshot writer; this conversion is only
        // used inside the store transaction that knows the new version.
        Self {
            vault_id: field.vault_id,
            secret_id: field.secret_id,
            row_version: 0,
            field_id: field.field_id,
            field_key: field.field_key.clone(),
            label: field.label.clone(),
            type_hint: field.type_hint,
            sort_order: field.sort_order,
            storage: field.storage,
            plain_value: field.plain_value.clone(),
            plain_digest: field.plain_digest,
            sealed_value: field.sealed_value.clone(),
            seal_id: field.seal_id,
            key_id: field.key_id,
            outer_key_id: field.outer_key_id,
        }
    }
}

impl VaultSecretVersionField {
    /// Stamp this snapshot row with its owning `row_version`.
    #[must_use]
    pub const fn with_row_version(mut self, row_version: u64) -> Self {
        self.row_version = row_version;
        self
    }
}

/// Strict `key=value` secret tag (`vault_secret_tag`).
///
/// Bare tags without `=` are rejected; parsing splits on the first `=`, trims both
/// sides, and requires a lowercase ASCII key and an NFC value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VaultSecretTag {
    /// Owning vault identifier (`ROOT_UUID` on an unscoped pair from [`Self::parse_pair`]).
    pub vault_id: Id,
    /// Owning secret identifier (`ROOT_UUID` on an unscoped pair from [`Self::parse_pair`]).
    pub secret_id: Id,
    /// Tag key (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub tag_key: String,
    /// Tag value (`1..=128` NFC UTF-8 bytes, no controls; internal `=` allowed).
    pub tag_value: String,
}

impl VaultSecretTag {
    /// Parse an unscoped `key=value` pair (e.g. `"env=prod"`).
    ///
    /// Splits on the first `=`, trims both sides, then validates the key
    /// (`[a-z0-9][a-z0-9._-]{0,63}`) and value (`1..=128` NFC bytes, no controls).
    /// Bare tags without `=` are rejected. The resulting pair carries
    /// [`ROOT_UUID`] vault/secret identifiers; use [`Self::parse_scoped_pair`] or
    /// [`Self::scoped`] before persistence.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] for a bare tag or any key/value violation.
    pub fn parse_pair(raw: &str) -> Result<Self, StoreError> {
        let (key, value) = parse_tag_pair(raw)?;
        Ok(Self {
            vault_id: ROOT_UUID,
            secret_id: ROOT_UUID,
            tag_key: key,
            tag_value: value,
        })
    }

    /// Parse a scoped `key=value` pair for `(vault_id, secret_id)`.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] for a bare tag or any key/value violation.
    pub fn parse_scoped_pair(vault_id: Id, secret_id: Id, raw: &str) -> Result<Self, StoreError> {
        let (key, value) = parse_tag_pair(raw)?;
        Ok(Self {
            vault_id,
            secret_id,
            tag_key: key,
            tag_value: value,
        })
    }

    /// Validate and build a scoped tag from already-split parts.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] on any key/value violation.
    pub fn new(
        vault_id: Id,
        secret_id: Id,
        tag_key: impl Into<String>,
        tag_value: impl Into<String>,
    ) -> Result<Self, StoreError> {
        let tag = Self {
            vault_id,
            secret_id,
            tag_key: tag_key.into(),
            tag_value: tag_value.into(),
        };
        tag.validate()?;
        Ok(tag)
    }

    /// Return this (possibly unscoped) pair bound to `(vault_id, secret_id)`.
    #[must_use]
    pub const fn scoped(mut self, vault_id: Id, secret_id: Id) -> Self {
        self.vault_id = vault_id;
        self.secret_id = secret_id;
        self
    }

    /// Canonical `key=value` rendering.
    #[must_use]
    pub fn as_pair(&self) -> String {
        format!("{}={}", self.tag_key, self.tag_value)
    }

    /// Validate tag key and value bounds and characters.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] on any violation.
    pub fn validate(&self) -> Result<(), StoreError> {
        validate_tag_key(&self.tag_key)?;
        validate_tag_value(&self.tag_value)
    }
}

impl fmt::Display for VaultSecretTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.tag_key, self.tag_value)
    }
}

impl FromStr for VaultSecretTag {
    type Err = StoreError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse_pair(raw)
    }
}

/// Parse a strict `key=value` tag pair: split on the first `=`, trim both sides,
/// require key `[a-z0-9][a-z0-9._-]{0,63}` and NFC value `1..=128` bytes with no
/// controls. Bare tags without `=` are rejected.
///
/// # Errors
/// Returns [`StoreError::Invalid`] on any violation.
pub fn parse_tag_pair(raw: &str) -> Result<(String, String), StoreError> {
    let (key, value) = raw.split_once('=').ok_or(StoreError::Invalid)?;
    let key = key.trim();
    let value = value.trim();
    validate_tag_key(key)?;
    validate_tag_value(value)?;
    Ok((key.to_owned(), value.to_owned()))
}

/// Validate a tag key (`[a-z0-9][a-z0-9._-]{0,63}`, `1..=64` bytes).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on violation.
pub fn validate_tag_key(key: &str) -> Result<(), StoreError> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_TAG_KEY_BYTES
        || !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        || !bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Validate a tag value (`1..=128` NFC UTF-8 bytes, no controls).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on violation.
pub fn validate_tag_value(val: &str) -> Result<(), StoreError> {
    if val.is_empty() || val.len() > MAX_TAG_VALUE_BYTES || !is_nfc(val) || has_control_or_nul(val)
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Historical tag snapshot row (`vault_secret_version_tag`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VaultSecretVersionTag {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Snapshot version (`vault_secret_version.row_version`).
    pub row_version: u64,
    /// Tag key.
    pub tag_key: String,
    /// Tag value.
    pub tag_value: String,
}

/// Attachment manifest row (`vault_attachment`), without ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAttachmentMeta {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Attachment identifier (`UUIDv7`).
    pub attachment_id: Id,
    /// Stable selector name (`[a-z0-9][a-z0-9._-]{0,63}`, rejecting `.`, `..`, trailing `.`).
    pub name: AttachmentKey,
    /// Optional sanitized download basename (`<= 255` UTF-8 bytes).
    pub filename: Option<String>,
    /// Advisory media type.
    pub media_type: Option<String>,
    /// Ordering position.
    pub sort_order: i64,
    /// Plaintext byte length (`<= 16 MiB`).
    pub byte_len: u64,
    /// Seal identifier referencing the deduplicated blob row.
    pub seal_id: Id,
}

/// Sealed attachment blob row (`vault_attachment_blob`); deduplicated by `seal_id` across history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAttachmentBlob {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Attachment identifier.
    pub attachment_id: Id,
    /// Seal identifier (dedupe key across live and historical manifests).
    pub seal_id: Id,
    /// Inner DEK epoch key (`vault_key_epoch.id`).
    pub key_id: Id,
    /// Outer DEK epoch key, when double-encrypted.
    pub outer_key_id: Option<Id>,
    /// `VG01` attachment envelope ciphertext (raw attachment bytes, no `VGPM2` framing).
    pub ciphertext: Vec<u8>,
}

/// Full encrypted attachment: manifest ([`VaultAttachmentMeta`]) plus sealed blob ([`VaultAttachmentBlob`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAttachment {
    /// Attachment manifest projection.
    pub meta: VaultAttachmentMeta,
    /// Sealed blob row.
    pub blob: VaultAttachmentBlob,
}

impl VaultAttachment {
    /// Borrow the sealed ciphertext bytes.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.blob.ciphertext
    }

    /// Validate manifest/blob identity agreement.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if vault/secret/attachment/seal identifiers disagree.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.meta.vault_id != self.blob.vault_id
            || self.meta.secret_id != self.blob.secret_id
            || self.meta.attachment_id != self.blob.attachment_id
            || self.meta.seal_id != self.blob.seal_id
        {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }
}

/// Historical attachment manifest snapshot (`vault_secret_version_attachment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretVersionAttachment {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Snapshot version (`vault_secret_version.row_version`).
    pub row_version: u64,
    /// Attachment identifier.
    pub attachment_id: Id,
    /// Stable selector name.
    pub name: AttachmentKey,
    /// Optional sanitized download basename.
    pub filename: Option<String>,
    /// Advisory media type.
    pub media_type: Option<String>,
    /// Ordering position.
    pub sort_order: i64,
    /// Plaintext byte length.
    pub byte_len: u64,
    /// Seal identifier referencing the blob row.
    pub seal_id: Id,
}

/// Non-secret certificate metadata projection (`vault_cert` without sealed cells).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCertMeta {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Per-vault cert label (`1..=128` NFC bytes).
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Certificate encoding (`pem`, `der`, `openssh_cert`).
    pub encoding: CertEncoding,
    /// SHA-256 hex fingerprint (`S(64)`).
    pub fingerprint: String,
    /// Certificate subject (`S(512)`).
    pub subject: String,
    /// Certificate issuer (`S(512)`).
    pub issuer: String,
    /// Certificate serial (`S(128)`).
    pub serial: String,
    /// Validity start (UTC Unix microseconds).
    pub not_before: Timestamp,
    /// Validity end (UTC Unix microseconds).
    pub not_after: Timestamp,
    /// Optional paired standalone key (`vault_key.id` in the same vault).
    pub key_id: Option<Id>,
    /// Whether the cert is administratively disabled.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Soft-delete timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Standalone certificate row (`vault_cert`); a fixed domain, never a secret template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCert {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Per-vault cert label (`1..=128` NFC bytes).
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Certificate encoding (`pem`, `der`, `openssh_cert`).
    pub encoding: CertEncoding,
    /// SHA-256 hex fingerprint (`S(64)`).
    pub fingerprint: String,
    /// Certificate subject (`S(512)`).
    pub subject: String,
    /// Certificate issuer (`S(512)`).
    pub issuer: String,
    /// Certificate serial (`S(128)`).
    pub serial: String,
    /// Validity start (UTC Unix microseconds).
    pub not_before: Timestamp,
    /// Validity end (UTC Unix microseconds).
    pub not_after: Timestamp,
    /// Optional paired standalone key (`vault_key.id` in the same vault).
    pub key_id: Option<Id>,
    /// `VG01` envelope wrapping the `VGPM2` tag-`4` `CertificateBody`.
    pub cert_cipher: Vec<u8>,
    /// Seal identifier for `cert_cipher`.
    pub seal_id: Id,
    /// Inner DEK epoch key for `cert_cipher`.
    pub key_id_dek: Id,
    /// Outer DEK epoch key for `cert_cipher`.
    pub outer_key_id: Option<Id>,
    /// Whether the cert is administratively disabled.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Soft-delete timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

impl VaultCert {
    /// Project the non-secret metadata columns.
    #[must_use]
    pub fn meta(&self) -> VaultCertMeta {
        VaultCertMeta {
            vault_id: self.vault_id,
            id: self.id,
            name: self.name.clone(),
            description: self.description.clone(),
            encoding: self.encoding,
            fingerprint: self.fingerprint.clone(),
            subject: self.subject.clone(),
            issuer: self.issuer.clone(),
            serial: self.serial.clone(),
            not_before: self.not_before,
            not_after: self.not_after,
            key_id: self.key_id,
            disabled: self.disabled,
            expires_at: self.expires_at,
            deleted_at: self.deleted_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            row_version: self.row_version,
        }
    }

    /// Validate name bounds, the validity window, and the SQL invariants mirrored
    /// from the schema (`id != ROOT_UUID`, non-empty `cert_cipher`).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] on a bad name, `not_after < not_before`, a
    /// root identifier, or an empty certificate cipher.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.id == ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        if self.cert_cipher.is_empty() {
            return Err(StoreError::Invalid);
        }
        validate_domain_name(&self.name)?;
        if self.not_after < self.not_before {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }
}

/// Non-secret key metadata projection (`vault_key` without sealed private cells).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyMeta {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Per-vault key label (`1..=128` NFC bytes).
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Optional concrete key algorithm and bit-width.
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm label (`S(64)`).
    pub algorithm: String,
    /// SHA-256 hex fingerprint (`S(64)`).
    pub fingerprint: String,
    /// Optional public key blob.
    pub public_blob: Option<Vec<u8>>,
    /// Optional non-secret comment.
    pub comment: Option<String>,
    /// Revocation timestamp; once set, private material reads fail with [`StoreError::Revoked`].
    pub revoked_at: Option<Timestamp>,
    /// Whether the key is administratively disabled.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Soft-delete timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

impl VaultKeyMeta {
    /// Lifecycle status derived from revocation / expiry / disable flags.
    #[must_use]
    pub fn status(&self, now: Timestamp) -> KeyStatus {
        if self.revoked_at.is_some() {
            KeyStatus::Revoked
        } else if self.disabled {
            KeyStatus::Disabled
        } else if self.expires_at.is_some_and(|exp| exp <= now) {
            KeyStatus::Expired
        } else {
            KeyStatus::Active
        }
    }
}

/// Standalone key row (`vault_key`); a fixed domain, never a secret template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKey {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Per-vault key label (`1..=128` NFC bytes).
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Optional concrete key algorithm and bit-width.
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm label (`S(64)`).
    pub algorithm: String,
    /// SHA-256 hex fingerprint (`S(64)`).
    pub fingerprint: String,
    /// Optional public key blob.
    pub public_blob: Option<Vec<u8>>,
    /// Optional non-secret comment.
    pub comment: Option<String>,
    /// `VG01` envelope wrapping the `VGPM2` tag-`5` `KeyBody` (required when `visibility = 'private'`).
    pub private_cipher: Option<Vec<u8>>,
    /// Seal identifier for `private_cipher`.
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `private_cipher`.
    pub key_id_dek: Option<Id>,
    /// Outer DEK epoch key for `private_cipher`.
    pub outer_key_id: Option<Id>,
    /// Revocation timestamp; once set, private material reads fail with [`StoreError::Revoked`].
    pub revoked_at: Option<Timestamp>,
    /// Whether the key is administratively disabled.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Soft-delete timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

impl VaultKey {
    /// Project the non-secret metadata columns.
    #[must_use]
    pub fn meta(&self) -> VaultKeyMeta {
        VaultKeyMeta {
            vault_id: self.vault_id,
            id: self.id,
            name: self.name.clone(),
            description: self.description.clone(),
            key_usage: self.key_usage,
            key_kind: self.key_kind,
            visibility: self.visibility,
            algorithm: self.algorithm.clone(),
            fingerprint: self.fingerprint.clone(),
            public_blob: self.public_blob.clone(),
            comment: self.comment.clone(),
            revoked_at: self.revoked_at,
            disabled: self.disabled,
            expires_at: self.expires_at,
            deleted_at: self.deleted_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            row_version: self.row_version,
        }
    }

    /// Whether this key has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// Validate name bounds, the private-material requirement, and the SQL invariants
    /// mirrored from the schema (`id != ROOT_UUID`; a `public` key carries no private
    /// envelope columns at all).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] on a bad name, a root identifier, a `private`
    /// key lacking `private_cipher` / `seal_id` / `key_id_dek`, or a `public` key with
    /// any of `private_cipher` / `seal_id` / `key_id_dek` / `outer_key_id` present.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.id == ROOT_UUID {
            return Err(StoreError::Invalid);
        }
        validate_domain_name(&self.name)?;
        if self.visibility == KeyVisibility::Private
            && (self.private_cipher.is_none()
                || self.seal_id.is_none()
                || self.key_id_dek.is_none())
        {
            return Err(StoreError::Invalid);
        }
        if self.visibility == KeyVisibility::Public
            && (self.private_cipher.is_some()
                || self.seal_id.is_some()
                || self.key_id_dek.is_some()
                || self.outer_key_id.is_some())
        {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }
}

/// Single-instance scope member (`vault_member`): one row per `(scope_id, principal_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMember {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Member principal identifier (never a `vault_*` FK into `auth_*`).
    pub principal_id: Id,
    /// Member role (`owner`, `admin`, `member`).
    pub role: MemberRole,
    /// Member lifecycle state; only `active` members may be granted access.
    pub state: MemberState,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Member group (`vault_member_group`): the single sharing engine for `family` and `business`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMemberGroup {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Group name (`S(128)`).
    pub name: String,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Member-group membership edge (`vault_member_group_member`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMemberGroupMember {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Member group identifier.
    pub group_id: Id,
    /// Member principal identifier.
    pub principal_id: Id,
}

/// Data-plane ACL grant row (`vault_grant`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultGrant {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` grant identifier.
    pub id: Id,
    /// Grant scope (`vault`, `group`, or `secret`).
    pub grant_scope: GrantScopeKind,
    /// Target group identifier when `grant_scope == Group`.
    pub group_id: Option<Id>,
    /// Target secret identifier when `grant_scope == Secret`.
    pub secret_id: Option<Id>,
    /// Subject principal kind.
    pub principal_kind: GrantPrincipalKind,
    /// Subject principal identifier.
    pub principal_id: Id,
    /// Effect (`allow` or `deny`).
    pub effect: GrantEffect,
    /// Canonical granted / denied capabilities.
    pub permissions: Vec<VaultCapability>,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Grantor actor kind.
    pub granted_by_kind: ActorKind,
    /// Grantor actor identifier.
    pub granted_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

impl VaultGrant {
    /// Grant scope (alias accessor for the `grant_scope` column).
    #[must_use]
    pub const fn scope_kind(&self) -> GrantScopeKind {
        self.grant_scope
    }

    /// Target group identifier (alias accessor for the `group_id` column).
    #[must_use]
    pub const fn folder_id(&self) -> Option<Id> {
        self.group_id
    }
}

/// Expiring member-share link record (`vault_member_share`, server-sealed items only).
///
/// The bearer token itself is never persisted; only `token_digest = SHA-256(token)`
/// is stored, and `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultMemberShare {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// `UUIDv7` share identifier.
    pub id: Id,
    /// `SHA-256` digest of the opaque bearer token (32 bytes; redacted in `Debug`).
    pub token_digest: [u8; 32],
    /// Issuing member principal identifier.
    pub issuer_principal_id: Id,
    /// Named recipient member principal identifier.
    pub recipient_principal_id: Id,
    /// Target vault identifier.
    pub vault_id: Id,
    /// Target domain (`secret`, `cert`, or `key`).
    pub domain: ShareDomain,
    /// Target item identifier within `domain`.
    pub item_id: Id,
    /// Pinned item `row_version`; any mutation invalidates the link.
    pub pinned_row_version: u64,
    /// JSON projection (fixed `value` and/or named fields, or public material).
    pub projection_json: String,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Expiry timestamp (`created_at < expires_at <= created_at + MAX_MEMBER_SHARE_TTL_SECS`).
    pub expires_at: Timestamp,
    /// Optional maximum view count (`1..=MAX_MEMBER_SHARE_VIEWS`).
    pub max_views: Option<u64>,
    /// Atomic view counter.
    pub view_count: u64,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
}

impl fmt::Debug for VaultMemberShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultMemberShare")
            .field("scope_id", &self.scope_id)
            .field("id", &self.id)
            .field("token_digest", &"[redacted]")
            .field("issuer_principal_id", &self.issuer_principal_id)
            .field("recipient_principal_id", &self.recipient_principal_id)
            .field("vault_id", &self.vault_id)
            .field("domain", &self.domain)
            .field("item_id", &self.item_id)
            .field("pinned_row_version", &self.pinned_row_version)
            .field("projection_json", &self.projection_json)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("max_views", &self.max_views)
            .field("view_count", &self.view_count)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
}

/// Caller input for appending one tamper-evident `vault_audit` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAuditInput {
    /// `UUIDv7` audit row identifier.
    pub id: Id,
    /// Optional scope identifier (`None` uses the all-zero chain scope).
    pub scope_id: Option<Id>,
    /// Optional vault identifier.
    pub vault_id: Option<Id>,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Optional actor identifier.
    pub actor_id: Option<Id>,
    /// Optional session/token identifier.
    pub token_id: Option<Id>,
    /// Action name (`1..=128` bytes).
    pub action: String,
    /// Optional subject entity kind (`<= 64` bytes).
    pub subject_kind: Option<String>,
    /// Optional subject entity identifier.
    pub subject_id: Option<Id>,
    /// Event outcome.
    pub outcome: AuditOutcome,
    /// Optional client IP (`<= 64` bytes).
    pub ip: Option<String>,
    /// Optional user agent (`<= 512` bytes).
    pub user_agent: Option<String>,
    /// Optional stable detail code (`<= 64` bytes).
    pub detail_code: Option<String>,
    /// Event timestamp (floored to microseconds on write and hash computation).
    pub created_at: Timestamp,
}

impl VaultAuditInput {
    /// Canonical chain scope: `scope_id` when present, or [`ROOT_UUID`] for node-level events.
    #[must_use]
    pub fn chain_scope(&self) -> Id {
        self.scope_id.unwrap_or(ROOT_UUID)
    }

    /// Validate string bounds and forbid NUL/control characters before persisting.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if any field exceeds schema bounds or contains NUL/control bytes.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.action.is_empty() || self.action.len() > 128 || has_control_or_nul(&self.action) {
            return Err(StoreError::Invalid);
        }
        if self
            .subject_kind
            .as_ref()
            .is_some_and(|s| s.len() > 64 || has_control_or_nul(s))
        {
            return Err(StoreError::Invalid);
        }
        if self
            .ip
            .as_ref()
            .is_some_and(|s| s.len() > 64 || has_control_or_nul(s))
        {
            return Err(StoreError::Invalid);
        }
        if self
            .user_agent
            .as_ref()
            .is_some_and(|s| s.len() > 512 || has_control_or_nul(s))
        {
            return Err(StoreError::Invalid);
        }
        if self
            .detail_code
            .as_ref()
            .is_some_and(|s| s.len() > 64 || has_control_or_nul(s))
        {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }
}

/// Persisted append-only hash-chained `vault_audit` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAudit {
    /// `UUIDv7` audit row identifier.
    pub id: Id,
    /// Chain partition (`scope_id` or [`ROOT_UUID`]).
    pub chain_scope: Id,
    /// Strictly increasing per-scope sequence (`>= 1`).
    pub chain_seq: u64,
    /// Optional scope identifier.
    pub scope_id: Option<Id>,
    /// Optional vault identifier.
    pub vault_id: Option<Id>,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Optional actor identifier.
    pub actor_id: Option<Id>,
    /// Optional token identifier.
    pub token_id: Option<Id>,
    /// Action name.
    pub action: String,
    /// Optional subject kind.
    pub subject_kind: Option<String>,
    /// Optional subject identifier.
    pub subject_id: Option<Id>,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Optional IP.
    pub ip: Option<String>,
    /// Optional user agent.
    pub user_agent: Option<String>,
    /// Optional detail code.
    pub detail_code: Option<String>,
    /// Preceding entry hash (`[0; 32]` for `chain_seq == 1`).
    pub prev_hash: [u8; 32],
    /// SHA-256 entry hash computed by [`Self::compute_entry_hash`].
    pub entry_hash: [u8; 32],
    /// Microsecond-floored UTC timestamp.
    pub created_at: Timestamp,
}

impl VaultAudit {
    /// Compute the canonical `entry_hash` over the hash-chained audit fields.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if any string length exceeds `u16::MAX` or the
    /// timestamp is out of range.
    pub fn compute_entry_hash(
        input: &VaultAuditInput,
        chain_scope: Id,
        chain_seq: u64,
        prev_hash: &[u8; 32],
    ) -> Result<[u8; 32], StoreError> {
        let mut hasher = Sha256::new();
        hasher.update(b"vaelguard-audit-v1\0");
        hasher.update(prev_hash);
        hasher.update(chain_scope.as_bytes());
        hasher.update(chain_seq.to_le_bytes());
        hasher.update(input.id.as_bytes());
        let micros = timestamp_to_unix_micros(input.created_at)?;
        hasher.update(micros.to_le_bytes());
        hash_opt_uuid(&mut hasher, input.scope_id);
        hash_opt_uuid(&mut hasher, input.vault_id);
        hash_len_u16_str(&mut hasher, input.actor_kind.as_str())?;
        hash_opt_uuid(&mut hasher, input.actor_id);
        hash_opt_uuid(&mut hasher, input.token_id);
        hash_len_u16_str(&mut hasher, &input.action)?;
        hash_opt_len_u16_str(&mut hasher, input.subject_kind.as_deref())?;
        hash_opt_uuid(&mut hasher, input.subject_id);
        hash_len_u16_str(&mut hasher, input.outcome.as_str())?;
        hash_opt_len_u16_str(&mut hasher, input.ip.as_deref())?;
        hash_opt_len_u16_str(&mut hasher, input.user_agent.as_deref())?;
        hash_opt_len_u16_str(&mut hasher, input.detail_code.as_deref())?;
        Ok(hasher.finalize().into())
    }

    /// Recompute and verify this row's `entry_hash` against `expected_prev_hash`.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] if `prev_hash` or `entry_hash` fails verification.
    pub fn verify_hash(&self, expected_prev_hash: &[u8; 32]) -> Result<(), StoreError> {
        if &self.prev_hash != expected_prev_hash {
            return Err(StoreError::Corrupt);
        }
        let input = VaultAuditInput {
            id: self.id,
            scope_id: self.scope_id,
            vault_id: self.vault_id,
            actor_kind: self.actor_kind,
            actor_id: self.actor_id,
            token_id: self.token_id,
            action: self.action.clone(),
            subject_kind: self.subject_kind.clone(),
            subject_id: self.subject_id,
            outcome: self.outcome,
            ip: self.ip.clone(),
            user_agent: self.user_agent.clone(),
            detail_code: self.detail_code.clone(),
            created_at: self.created_at,
        };
        let computed =
            Self::compute_entry_hash(&input, self.chain_scope, self.chain_seq, expected_prev_hash)
                .map_err(|_| StoreError::Corrupt)?;
        if computed != self.entry_hash {
            return Err(StoreError::Corrupt);
        }
        Ok(())
    }
}

fn hash_opt_uuid(hasher: &mut Sha256, id: Option<Id>) {
    match id {
        Some(u) => {
            hasher.update([1u8]);
            hasher.update(u.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn hash_len_u16_str(hasher: &mut Sha256, s: &str) -> Result<(), StoreError> {
    let len = u16::try_from(s.len()).map_err(|_| StoreError::Invalid)?;
    hasher.update(len.to_le_bytes());
    hasher.update(s.as_bytes());
    Ok(())
}

fn hash_opt_len_u16_str(hasher: &mut Sha256, s: Option<&str>) -> Result<(), StoreError> {
    if let Some(val) = s {
        hasher.update([1u8]);
        hash_len_u16_str(hasher, val)
    } else {
        hasher.update([0u8]);
        Ok(())
    }
}

/// Metadata-only incremental sync / tombstone record (`vault_change_log`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultChangeLog {
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Monotonic per-vault sync sequence.
    pub sync_seq: u64,
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Optional group identifier for group-scoped changes.
    pub group_id: Option<Id>,
    /// Mutated entity kind.
    pub entity_kind: ChangeEntityKind,
    /// Mutated entity identifier.
    pub entity_id: Id,
    /// Operation (`upsert`, `trash`, `restore`, `delete`).
    pub op: ChangeOp,
    /// Timestamp.
    pub created_at: Timestamp,
}

/// Per-device incremental sync cursor (`vault_sync_cursor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSyncCursor {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Client device identifier.
    pub device_id: Id,
    /// Highest synced `sync_seq` observed by this device.
    pub last_sync_seq: u64,
    /// Timestamp of last sync.
    pub last_synced_at: Timestamp,
}

/// Scoped agent authorization policy row (`vault_agent_policy`).
#[allow(clippy::struct_excessive_bools)] // Independent SQL policy flags map 1:1 to schema columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAgentPolicy {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` policy identifier.
    pub id: Id,
    /// Policy name (`1..=128` bytes).
    pub name: String,
    /// Optional policy description (`<= 512` bytes).
    pub description: Option<String>,
    /// Evaluation effect (`allow` or `deny`; `deny` always overrides `allow`).
    pub effect: GrantEffect,
    /// Optional group scope.
    pub group_id: Option<Id>,
    /// When `group_id` is `Some`, whether descendant groups are also matched.
    pub include_subgroups: bool,
    /// Optional specific secret scope.
    pub secret_id: Option<Id>,
    /// Optional non-regex secret-key glob pattern (`<= 1024` bytes).
    pub path_pattern: Option<String>,
    /// Optional tag key scope (`1..=64` bytes).
    pub tag_key: Option<String>,
    /// Optional tag value scope (`1..=128` bytes; requires `tag_key.is_some()`).
    pub tag_value: Option<String>,
    /// Allowed field names (`<= 64` entries; `"*"` excludes `"private_key"`).
    pub allowed_fields: Vec<String>,
    /// Permits `vg x` secret injection without revealing plaintext to caller.
    pub can_use: bool,
    /// Permits reading non-secret item/group metadata.
    pub can_read_meta: bool,
    /// Permits revealing decrypted secret values.
    pub can_reveal: bool,
    /// Permits creating/updating items.
    pub can_write: bool,
    /// Allowed canonical absolute executable paths (`<= 64` entries; shells/wildcards banned).
    pub allowed_commands: Vec<String>,
    /// Policy priority hint.
    pub priority: i64,
    /// Administrative disable flag (disabled `Allow` never grants; disabled `Deny` fails closed when bound).
    pub disabled: bool,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Revocation timestamp (revoked policies fail closed on bound tokens).
    pub revoked_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Persisted agent bearer token metadata (`vault_agent_token`).
///
/// `token_hash` is stored in a zeroizing [`KeyBytes`] wrapper and redacted in [`fmt::Debug`];
/// plaintext `vgc_*` tokens are never persisted.
#[derive(PartialEq, Eq)]
pub struct VaultAgentToken {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// `UUIDv7` token identifier.
    pub id: Id,
    /// Human-readable token label (`1..=128` bytes).
    pub label: String,
    /// Public 16-character token lookup prefix (`"vgc_"` + 12 base64url chars).
    pub token_prefix: String,
    /// SHA-256 digest of the full `vgc_*` token.
    pub token_hash: KeyBytes,
    /// Bound `vault_agent_policy.id` list (`1..=32` policies).
    pub policy_ids: Vec<Id>,
    /// Optional expiry timestamp (`expires_at > created_at`).
    pub expires_at: Option<Timestamp>,
    /// Optional maximum invocation cap (`>= 1`).
    pub max_uses: Option<u64>,
    /// Atomic invocation counter (`0 <= used_count <= max_uses`).
    pub used_count: u64,
    /// Timestamp of last accepted use.
    pub last_used_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

impl fmt::Debug for VaultAgentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultAgentToken")
            .field("scope_id", &self.scope_id)
            .field("vault_id", &self.vault_id)
            .field("id", &self.id)
            .field("label", &self.label)
            .field("token_prefix", &self.token_prefix)
            .field("token_hash", &"[redacted]")
            .field("policy_ids", &self.policy_ids)
            .field("expires_at", &self.expires_at)
            .field("max_uses", &self.max_uses)
            .field("used_count", &self.used_count)
            .field("last_used_at", &self.last_used_at)
            .field("created_at", &self.created_at)
            .field("revoked_at", &self.revoked_at)
            .field("row_version", &self.row_version)
            .finish()
    }
}

/// Validate a `vgc_<12_base64url>` agent token prefix (16 ASCII bytes).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if length, prefix, or base64url characters are invalid.
pub fn validate_token_prefix(prefix: &str) -> Result<(), StoreError> {
    let bytes = prefix.as_bytes();
    if bytes.len() != 16 || !bytes.starts_with(b"vgc_") {
        return Err(StoreError::Invalid);
    }
    if !bytes[4..]
        .iter()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Parse `vault_agent_token.policy_ids` JSON array (`1..=32` unique `UUIDv7` IDs, `<= 2048` bytes).
///
/// # Errors
/// Returns [`StoreError::CorruptAcl`] on malformed JSON or invalid/duplicate/empty policy IDs.
pub fn parse_agent_policy_ids(json: &str) -> Result<Vec<Id>, StoreError> {
    if json.len() < 38 || json.len() > 2048 {
        return Err(StoreError::CorruptAcl);
    }
    let raw: Vec<String> = serde_json::from_str(json).map_err(|_| StoreError::CorruptAcl)?;
    if raw.is_empty() || raw.len() > 32 {
        return Err(StoreError::CorruptAcl);
    }
    let mut ids = Vec::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    for s in raw {
        let id = Uuid::parse_str(&s).map_err(|_| StoreError::CorruptAcl)?;
        if !validate_uuid_v7(id) || !seen.insert(id) {
            return Err(StoreError::CorruptAcl);
        }
        ids.push(id);
    }
    Ok(ids)
}

/// Serialize `vault_agent_token.policy_ids` into canonical JSON (`1..=32` unique `UUIDv7` IDs).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if empty, oversized, duplicated, or non-`UUIDv7`.
pub fn encode_agent_policy_ids(ids: &[Id]) -> Result<String, StoreError> {
    if ids.is_empty() || ids.len() > 32 {
        return Err(StoreError::Invalid);
    }
    let mut seen = BTreeSet::new();
    let mut strs = Vec::with_capacity(ids.len());
    for id in ids {
        if !validate_uuid_v7(*id) || !seen.insert(*id) {
            return Err(StoreError::Invalid);
        }
        strs.push(id.hyphenated().to_string());
    }
    let json = serde_json::to_string(&strs).map_err(|_| StoreError::Invalid)?;
    if json.len() > 2048 {
        return Err(StoreError::Invalid);
    }
    Ok(json)
}

/// Mutually exclusive write addressing for a secret (Tree view vs Flat Key/Value view).
///
/// Exactly one arm is used per write: `ByGroup` names an existing group (or the root)
/// plus a leaf segment, while `ByKey` names the full key and may auto-create missing
/// ancestor groups atomically inside the same authorized transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretAddressWrite {
    /// Tree view addressing: explicit group (or root) plus leaf segment.
    ByGroup {
        /// Target group identifier (`None` = vault root).
        group_id: Option<Id>,
        /// Leaf path segment.
        leaf_key: PathSegment,
    },
    /// Flat Key/Value addressing: full canonical key.
    ByKey {
        /// Full canonical secret key.
        key: SecretKey,
        /// Whether missing ancestor groups are created atomically in the same transaction.
        create_missing_groups: bool,
    },
}

impl SecretAddressWrite {
    /// Leaf segment of this address.
    #[must_use]
    pub fn leaf_key(&self) -> &PathSegment {
        match self {
            Self::ByGroup { leaf_key, .. } => leaf_key,
            Self::ByKey { key, .. } => key.leaf_key(),
        }
    }

    /// Explicit group identifier for `ByGroup` addressing (`None` for root `ByGroup` and for `ByKey`).
    #[must_use]
    pub const fn explicit_group_id(&self) -> Option<Id> {
        match self {
            Self::ByGroup { group_id, .. } => *group_id,
            Self::ByKey { .. } => None,
        }
    }

    /// Full key for `ByKey` addressing (`None` for `ByGroup` addressing).
    #[must_use]
    pub fn secret_key(&self) -> Option<&SecretKey> {
        match self {
            Self::ByGroup { .. } => None,
            Self::ByKey { key, .. } => Some(key),
        }
    }

    /// Whether this address may auto-create missing ancestor groups.
    #[must_use]
    pub const fn create_missing_groups(&self) -> bool {
        match self {
            Self::ByGroup { .. } => false,
            Self::ByKey {
                create_missing_groups,
                ..
            } => *create_missing_groups,
        }
    }

    /// Whether this is `ByKey` (flat) addressing.
    #[must_use]
    pub const fn is_by_key(&self) -> bool {
        matches!(self, Self::ByKey { .. })
    }
}

/// Parse and validate `vault_local_unlock_slot` factor hint JSON against CLI/hardware safety rules.
///
/// Rejects control chars, non-object JSON, oversized values (`> 1024` bytes), and
/// leading `'-'` in string values (flag-injection guard). Retained for
/// `vaelguard-seal` `VGDB1` local-factor compatibility.
///
/// # Errors
/// Returns [`StoreError::Invalid`] if validation fails.
pub fn validate_local_factor_hint_json(
    kind: LocalFactorKind,
    hint_json: &str,
) -> Result<(), StoreError> {
    if hint_json.len() < 2 || hint_json.len() > 1024 || has_control_or_nul(hint_json) {
        return Err(StoreError::Invalid);
    }
    let val: serde_json::Value =
        serde_json::from_str(hint_json).map_err(|_| StoreError::Invalid)?;
    let obj = val.as_object().ok_or(StoreError::Invalid)?;

    for (k, v) in obj {
        if k.is_empty() || k.len() > 64 || has_control_or_nul(k) {
            return Err(StoreError::Invalid);
        }
        match v {
            serde_json::Value::String(s) => {
                if s.len() > 512 || has_control_or_nul(s) || s.starts_with('-') {
                    return Err(StoreError::Invalid);
                }
            }
            serde_json::Value::Number(n) => {
                if n.as_u64().is_none() {
                    return Err(StoreError::Invalid);
                }
            }
            serde_json::Value::Null => {}
            _ => return Err(StoreError::Invalid),
        }
    }

    match kind {
        LocalFactorKind::Fido2HmacSecret => {
            let rp_id = obj
                .get("rp_id")
                .and_then(serde_json::Value::as_str)
                .ok_or(StoreError::Invalid)?;
            validate_rp_id(rp_id)?;
            let cred = obj
                .get("credential_id")
                .and_then(serde_json::Value::as_str)
                .ok_or(StoreError::Invalid)?;
            if cred.is_empty() || cred.len() > 512 || !cred.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(StoreError::Invalid);
            }
        }
        LocalFactorKind::YubiKeyChallenge => {
            if let Some(serial) = obj.get("serial")
                && serial
                    .as_u64()
                    .is_none_or(|n| n == 0 || n > u64::from(u32::MAX))
            {
                return Err(StoreError::Invalid);
            }
        }
        LocalFactorKind::OsKeyring => {
            let service = obj
                .get("service")
                .and_then(serde_json::Value::as_str)
                .ok_or(StoreError::Invalid)?;
            let account = obj
                .get("account")
                .and_then(serde_json::Value::as_str)
                .ok_or(StoreError::Invalid)?;
            if service.is_empty()
                || service.len() > 128
                || account.is_empty()
                || account.len() > 128
            {
                return Err(StoreError::Invalid);
            }
        }
        _ => return Err(StoreError::Invalid),
    }

    Ok(())
}

/// Validate a canonical WebAuthn Relying Party ID (`rp_id`) domain string (`1..=253` ASCII bytes,
/// lowercase DNS hostname labels `1..=63`, no leading/trailing `.` or `-`, no `..`, no whitespace).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if `rp_id` is not a canonical domain.
pub fn validate_rp_id(rp_id: &str) -> Result<(), StoreError> {
    let bytes = rp_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 || bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return Err(StoreError::Invalid);
    }
    if rp_id.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(StoreError::Invalid);
    }
    for label in rp_id.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty()
            || lb.len() > 63
            || lb[0] == b'-'
            || lb[lb.len() - 1] == b'-'
            || !lb
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(StoreError::Invalid);
        }
    }
    if rp_id
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_slot_invariant() {
        assert_eq!(ROOT_UUID, Id::nil());
        assert_eq!(slot_for_optional(None), ROOT_UUID);
        let id = Id::from_u128(42);
        assert_eq!(slot_for_optional(Some(id)), id);
        assert_eq!(VaultGroup::slot_for_optional(None), ROOT_UUID);
        assert_eq!(VaultSecret::slot_for_optional(Some(id)), id);
    }

    #[test]
    fn tag_pair_is_strict() {
        assert_eq!(
            parse_tag_pair("env=prod"),
            Ok(("env".to_owned(), "prod".to_owned()))
        );
        assert_eq!(
            parse_tag_pair(" env = prod=eu "),
            Ok(("env".to_owned(), "prod=eu".to_owned()))
        );
        for bad in [
            "prod",
            "Env=prod",
            "-env=prod",
            "env=",
            "=prod",
            "e nv=prod",
            "env=pro\nd",
        ] {
            assert_eq!(parse_tag_pair(bad), Err(StoreError::Invalid), "{bad:?}");
        }
        let tag = VaultSecretTag::parse_pair("env=prod").expect("tag");
        assert_eq!(tag.tag_key, "env");
        assert_eq!(tag.tag_value, "prod");
        assert_eq!(tag.to_string(), "env=prod");
    }

    #[test]
    fn capability_strings_round_trip() {
        for cap in VaultCapability::ALL {
            assert_eq!(VaultCapability::parse(cap.as_str()), Ok(cap));
        }
        assert_eq!(
            VaultCapability::parse("vault:read_meta"),
            Ok(VaultCapability::ReadMetadata)
        );
        assert_eq!(
            VaultCapability::parse("vault:ssh_sign"),
            Ok(VaultCapability::SshSign)
        );
        assert_eq!(
            VaultCapability::parse("vault:unknown"),
            Err(StoreError::CorruptAcl)
        );
    }

    #[test]
    fn group_and_field_validation() {
        let now = Timestamp::from_unix_timestamp(1_700_000_000).expect("ts");
        let group = VaultGroup {
            id: Id::from_u128(10),
            vault_id: Id::from_u128(2),
            parent_id: None,
            parent_slot: ROOT_UUID,
            name: "Prod".to_owned(),
            slug: PathSegment::parse("prod").expect("slug"),
            icon_id: None,
            sort_order: 0,
            full_prefix: GroupPrefix::parse("prod").expect("prefix"),
            created_at: now,
            updated_at: now,
            row_version: 0,
        };
        assert_eq!(group.validate(), Ok(()));
        let mut bad = group.clone();
        bad.parent_slot = Id::from_u128(9);
        assert_eq!(bad.validate(), Err(StoreError::Invalid));

        let field = VaultSecretField::plain(
            Id::from_u128(2),
            Id::from_u128(3),
            Id::from_u128(4),
            FieldKey::parse("host").expect("key"),
            None,
            FieldTypeHint::Text,
            0,
            "db.example.com".to_owned(),
        );
        assert_eq!(field.validate(), Ok(()));
        let mut mandatory_plain = field.clone();
        mandatory_plain.type_hint = FieldTypeHint::Password;
        assert_eq!(mandatory_plain.validate(), Err(StoreError::Invalid));
    }

    #[test]
    fn key_kind_serde_canonical_kebab_with_legacy_aliases() {
        for kind in [
            KeyKind::Rsa2048,
            KeyKind::Rsa3072,
            KeyKind::Rsa4096,
            KeyKind::EcP256,
            KeyKind::EcP384,
            KeyKind::EcP521,
            KeyKind::Ed25519,
            KeyKind::X25519,
            KeyKind::Symmetric128,
            KeyKind::Symmetric192,
            KeyKind::Symmetric256,
        ] {
            // Canonical wire JSON matches as_str() / algorithm exactly.
            assert_eq!(
                serde_json::to_string(&kind).expect("serialize"),
                format!("\"{}\"", kind.as_str()),
                "{kind:?}"
            );
            assert_eq!(
                serde_json::from_str::<KeyKind>(&format!("\"{}\"", kind.as_str()))
                    .expect("canonical deserialize"),
                kind
            );
        }
        // Legacy snake_case spellings deserialize to the same variants.
        for (legacy, expected) in [
            ("rsa2048", KeyKind::Rsa2048),
            ("rsa_2048", KeyKind::Rsa2048),
            ("rsa3072", KeyKind::Rsa3072),
            ("rsa4096", KeyKind::Rsa4096),
            ("ec_p256", KeyKind::EcP256),
            ("ec_p384", KeyKind::EcP384),
            ("ec_p521", KeyKind::EcP521),
            ("symmetric128", KeyKind::Symmetric128),
            ("symmetric_128", KeyKind::Symmetric128),
            ("symmetric192", KeyKind::Symmetric192),
            ("symmetric256", KeyKind::Symmetric256),
            ("symmetric_256", KeyKind::Symmetric256),
            ("age_x25519", KeyKind::X25519),
            ("age-x25519", KeyKind::X25519),
        ] {
            assert_eq!(
                serde_json::from_str::<KeyKind>(&format!("\"{legacy}\""))
                    .unwrap_or_else(|e| panic!("legacy {legacy}: {e}")),
                expected,
                "{legacy}"
            );
        }
    }

    #[test]
    fn secret_address_write_accessors() {
        let by_key = SecretAddressWrite::ByKey {
            key: SecretKey::parse("prod/api/key").expect("key"),
            create_missing_groups: true,
        };
        assert!(by_key.is_by_key());
        assert!(by_key.create_missing_groups());
        assert_eq!(by_key.leaf_key().as_str(), "key");
        assert_eq!(by_key.explicit_group_id(), None);

        let by_group = SecretAddressWrite::ByGroup {
            group_id: None,
            leaf_key: PathSegment::parse("root-key").expect("leaf"),
        };
        assert!(!by_group.is_by_key());
        assert_eq!(by_group.leaf_key().as_str(), "root-key");
        assert_eq!(by_group.secret_key(), None);
    }
}
