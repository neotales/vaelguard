//! Domain types, closed enums, policy resolution, ACL capability parsing, and audit hashing.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::codec::CodecError;
use crate::secret::KeyBytes;
use crate::store::StoreError;
use crate::uri::{VaultPath, VaultSlug};

/// Canonical UTC timestamp alias.
pub type Timestamp = OffsetDateTime;
/// Canonical 16-byte `UUIDv7` identifier alias.
pub type Id = Uuid;
/// Maximum folder nesting depth (`8`).
pub const MAX_FOLDER_DEPTH: usize = crate::uri::MAX_FOLDER_DEPTH;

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

/// Database store operating topology stored in `vault_meta.store_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    /// Multi-tenant or shared server database (`server_sealed` + double-layer `client_e2ee_double`).
    Server,
    /// Client-side offline SQLite replica (`inner_env` only, `outer_dek_*` always `NULL`).
    OfflineReplica,
    /// Local single-user standalone SQLite database with composite local unlock slots and sync remotes.
    LocalSingleUser,
}

impl StoreKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::OfflineReplica => "offline_replica",
            Self::LocalSingleUser => "local_single_user",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::CorruptSchema`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "server" => Ok(Self::Server),
            "offline_replica" => Ok(Self::OfflineReplica),
            "local_single_user" => Ok(Self::LocalSingleUser),
            _ => Err(StoreError::CorruptSchema),
        }
    }

    /// Whether this store carries server-side outer at-rest encryption envelopes.
    #[must_use]
    pub const fn uses_outer_server_layer(self) -> bool {
        matches!(self, Self::Server)
    }
}

/// Logical category of a vault.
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

impl VaultKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Shared => "shared",
            Self::Service => "service",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "personal" => Ok(Self::Personal),
            "shared" => Ok(Self::Shared),
            "service" => Ok(Self::Service),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Immutable owner principal kind for a [`Vault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultOwnerKind {
    /// Organization / tenant-owned vault (`owner_id == tenant_id`).
    Tenant,
    /// Human user-owned vault.
    User,
    /// Service-account-owned vault.
    ServiceAccount,
}

impl VaultOwnerKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::User => "user",
            Self::ServiceAccount => "service_account",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "tenant" => Ok(Self::Tenant),
            "user" => Ok(Self::User),
            "service_account" => Ok(Self::ServiceAccount),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Principal kind stored in `vault_key_slot.principal_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Human user holding an X25519 principal key.
    User,
    /// Service account holding an X25519 principal key.
    ServiceAccount,
    /// Organization escrow public key (`principal_id == tenant_id`).
    OrgEscrow,
    /// Server master KEK (`VAELGUARD_VAULT_KEK`).
    ServerKek,
    /// Passphrase/Argon2id recovery slot.
    Recovery,
    /// Local single-user master key (`local_mk`).
    LocalMk,
}

impl PrincipalKind {
    /// Stable SQL and AAD domain string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ServiceAccount => "service_account",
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
            "org_escrow" => Ok(Self::OrgEscrow),
            "server_kek" => Ok(Self::ServerKek),
            "recovery" => Ok(Self::Recovery),
            "local_mk" => Ok(Self::LocalMk),
            _ => Err(StoreError::Corrupt),
        }
    }

    /// Whether this principal kind requires a `recipient_key_id` (`vault_principal_key.id`).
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

impl ActorKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ServiceAccount => "service_account",
            Self::System => "system",
            Self::Anonymous => "anonymous",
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
            "anonymous" => Ok(Self::Anonymous),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Option C dual encryption mode per vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMode {
    /// Single-layer encryption under `server_dek` wrapped by `VAELGUARD_VAULT_KEK`.
    ServerSealed,
    /// Client E2EE inner `VG01(client_vault_dek, payload)` wrapped at rest by `VG01(server_dek, inner_env)` on server stores.
    ClientE2eeDouble,
}

impl EncryptionMode {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerSealed => "server_sealed",
            Self::ClientE2eeDouble => "client_e2ee_double",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "server_sealed" => Ok(Self::ServerSealed),
            "client_e2ee_double" => Ok(Self::ClientE2eeDouble),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Tenant or user encryption policy constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModePolicy {
    /// Callers may pick either mode; defaults apply when omitted.
    AllowChoice,
    /// Only `client_e2ee_double` is permitted.
    RequireClientE2ee,
    /// Only `server_sealed` is permitted.
    RequireServerSealed,
}

impl ModePolicy {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowChoice => "allow_choice",
            Self::RequireClientE2ee => "require_client_e2ee",
            Self::RequireServerSealed => "require_server_sealed",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "allow_choice" => Ok(Self::AllowChoice),
            "require_client_e2ee" => Ok(Self::RequireClientE2ee),
            "require_server_sealed" => Ok(Self::RequireServerSealed),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Scope kind for `vault_encryption_policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeKind {
    /// Tenant-wide policy (`scope_id == tenant_id`).
    Tenant,
    /// User personal preference policy (`scope_id == user_id`).
    User,
}

impl PolicyScopeKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::User => "user",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "tenant" => Ok(Self::Tenant),
            "user" => Ok(Self::User),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Persisted tenant or user vault encryption policy row.
#[allow(clippy::struct_excessive_bools)] // Independent SQL policy flags map 1:1 to schema columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEncryptionPolicy {
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Policy scope (`tenant` or `user`).
    pub scope_kind: PolicyScopeKind,
    /// Tenant ID (if `Tenant`) or User ID (if `User`).
    pub scope_id: Id,
    /// Mode constraint.
    pub mode_policy: ModePolicy,
    /// Default encryption mode when caller omits explicit selection.
    pub default_mode: EncryptionMode,
    /// Enforce org `mode_policy` and `block_unmigrated_writes` on user-owned vaults.
    pub enforce_on_user_vaults: bool,
    /// Require an active `org_escrow` slot on tenant/SA `client_e2ee_double` vaults.
    pub require_org_escrow: bool,
    /// Extend escrow requirement to `user`-owned `client_e2ee_double` vaults.
    pub require_escrow_on_user_vaults: bool,
    /// Reject writes on `server_sealed` vaults when org requires `client_e2ee_double`.
    pub block_unmigrated_writes: bool,
    /// Reject writes while `vault.rekey_required == true`.
    pub block_dirty_epoch_writes: bool,
    /// Actor kind that last updated the policy.
    pub updated_by_kind: ActorKind,
    /// Optional actor ID that last updated the policy.
    pub updated_by_id: Option<Id>,
    /// Creation timestamp (UTC microsecond-floored).
    pub created_at: Timestamp,
    /// Last update timestamp (UTC microsecond-floored).
    pub updated_at: Timestamp,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// Error returned when a requested encryption mode violates tenant or user policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Org policy mandates `client_e2ee_double`.
    OrgRequiresClientE2ee,
    /// Org policy mandates `server_sealed`.
    OrgRequiresServerSealed,
    /// User policy mandates `client_e2ee_double`.
    UserPolicyRequiresClientE2ee,
    /// User policy mandates `server_sealed`.
    UserPolicyRequiresServerSealed,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OrgRequiresClientE2ee => {
                f.write_str("organization policy requires client_e2ee_double")
            }
            Self::OrgRequiresServerSealed => {
                f.write_str("organization policy requires server_sealed")
            }
            Self::UserPolicyRequiresClientE2ee => {
                f.write_str("user policy requires client_e2ee_double")
            }
            Self::UserPolicyRequiresServerSealed => {
                f.write_str("user policy requires server_sealed")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Deterministically resolve effective [`EncryptionMode`] from owner kind, optional request,
/// tenant policy, and optional user policy per `spec/encryption-modes.md` §2.2.
///
/// # Errors
/// Returns [`PolicyError`] if `requested` conflicts with an enforced org or user policy.
pub fn resolve_mode(
    owner_kind: VaultOwnerKind,
    requested: Option<EncryptionMode>,
    org_policy: Option<&VaultEncryptionPolicy>,
    user_policy: Option<&VaultEncryptionPolicy>,
) -> Result<EncryptionMode, PolicyError> {
    let org_mode_policy = org_policy.map_or(ModePolicy::AllowChoice, |p| p.mode_policy);
    let org_default = org_policy.map_or(EncryptionMode::ServerSealed, |p| p.default_mode);
    let enforce_on_user = org_policy.is_some_and(|p| p.enforce_on_user_vaults);

    match owner_kind {
        VaultOwnerKind::Tenant | VaultOwnerKind::ServiceAccount => match org_mode_policy {
            ModePolicy::RequireClientE2ee => match requested {
                Some(EncryptionMode::ServerSealed) => Err(PolicyError::OrgRequiresClientE2ee),
                _ => Ok(EncryptionMode::ClientE2eeDouble),
            },
            ModePolicy::RequireServerSealed => match requested {
                Some(EncryptionMode::ClientE2eeDouble) => Err(PolicyError::OrgRequiresServerSealed),
                _ => Ok(EncryptionMode::ServerSealed),
            },
            ModePolicy::AllowChoice => Ok(requested.unwrap_or(org_default)),
        },
        VaultOwnerKind::User => {
            if enforce_on_user && org_mode_policy != ModePolicy::AllowChoice {
                return match org_mode_policy {
                    ModePolicy::RequireClientE2ee => match requested {
                        Some(EncryptionMode::ServerSealed) => {
                            Err(PolicyError::OrgRequiresClientE2ee)
                        }
                        _ => Ok(EncryptionMode::ClientE2eeDouble),
                    },
                    ModePolicy::RequireServerSealed => match requested {
                        Some(EncryptionMode::ClientE2eeDouble) => {
                            Err(PolicyError::OrgRequiresServerSealed)
                        }
                        _ => Ok(EncryptionMode::ServerSealed),
                    },
                    ModePolicy::AllowChoice => unreachable!(),
                };
            }
            if let Some(up) = user_policy {
                return match up.mode_policy {
                    ModePolicy::RequireClientE2ee => match requested {
                        Some(EncryptionMode::ServerSealed) => {
                            Err(PolicyError::UserPolicyRequiresClientE2ee)
                        }
                        _ => Ok(EncryptionMode::ClientE2eeDouble),
                    },
                    ModePolicy::RequireServerSealed => match requested {
                        Some(EncryptionMode::ClientE2eeDouble) => {
                            Err(PolicyError::UserPolicyRequiresServerSealed)
                        }
                        _ => Ok(EncryptionMode::ServerSealed),
                    },
                    ModePolicy::AllowChoice => Ok(requested.unwrap_or(up.default_mode)),
                };
            }
            Ok(requested.unwrap_or(EncryptionMode::ClientE2eeDouble))
        }
    }
}

/// Vault header record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vault {
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Vault classification (`personal`, `shared`, `service`).
    pub vault_kind: VaultKind,
    /// Immutable owner principal kind (`tenant`, `user`, `service_account`).
    pub owner_kind: VaultOwnerKind,
    /// Immutable owner identifier.
    pub owner_id: Id,
    /// Unique live slug per tenant.
    pub slug: VaultSlug,
    /// Display name (1..=128 chars).
    pub name: String,
    /// Optional description (<= 512 chars).
    pub description: Option<String>,
    /// Active encryption mode (`server_sealed` or `client_e2ee_double`).
    pub encryption_mode: EncryptionMode,
    /// Current DEK `UUIDv7`.
    pub current_dek_id: Id,
    /// Current DEK epoch (`>= 1`).
    pub current_dek_epoch: u32,
    /// Current server outer DEK `UUIDv7` (only on server `client_e2ee_double`).
    pub outer_dek_id: Option<Id>,
    /// Current server outer DEK epoch (only on server `client_e2ee_double`).
    pub outer_dek_epoch: Option<u32>,
    /// True when member removal requires DEK rotation on `client_e2ee_double`.
    pub rekey_required: bool,
    /// Monotonic per-vault sync counter.
    pub sync_seq: u64,
    /// Lowest retained sync sequence before compaction reset.
    pub min_sync_seq: u64,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor ID.
    pub created_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Soft-delete timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Encrypted folder node inside a [`Vault`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFolder {
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Optional parent folder ID (same tenant and vault).
    pub parent_id: Option<Id>,
    /// Optional icon identifier (built-in slug or custom `UUIDv7` string).
    pub icon_id: Option<String>,
    /// Self-contained `VG01` envelope encrypting `FolderLabelBody` (`0x11`).
    pub label_cipher: Vec<u8>,
    /// DEK epoch used to encrypt `label_cipher` (inner DEK in E2EE mode).
    pub dek_epoch: u32,
    /// Outer server DEK epoch when stored on a server in `client_e2ee_double`.
    pub outer_dek_epoch: Option<u32>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Soft-delete timestamp.
    pub deleted_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Closed set of secret kinds supported by `vault_secrets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultSecretKind {
    /// Arbitrary secret bytes or up to 32 named KV fields (`0x01`).
    Secret,
    /// Website/application login credential (`0x02`).
    Login,
    /// Cryptographic / SSH key (`0x04`).
    Key,
    /// X.509 / OpenSSH certificate (`0x03`).
    Certificate,
    /// Secure UTF-8 note (`0x05`).
    Note,
    /// WebAuthn / FIDO2 passkey credential (`0x06`).
    Passkey,
}

impl VaultSecretKind {
    /// Stable SQL and AAD string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Login => "login",
            Self::Key => "key",
            Self::Certificate => "certificate",
            Self::Note => "note",
            Self::Passkey => "passkey",
        }
    }

    /// Canonical plural path segment used in [`crate::uri::VgUri`].
    #[must_use]
    pub const fn uri_segment(self) -> &'static str {
        match self {
            Self::Secret => "secrets",
            Self::Login => "logins",
            Self::Key => "keys",
            Self::Certificate => "certificates",
            Self::Note => "notes",
            Self::Passkey => "passkeys",
        }
    }

    /// Expected `PayloadCodec` profile tag byte for this secret kind.
    #[must_use]
    pub const fn profile_tag(self) -> u8 {
        match self {
            Self::Secret => 0x01,
            Self::Login => 0x02,
            Self::Certificate => 0x03,
            Self::Key => 0x04,
            Self::Note => 0x05,
            Self::Passkey => 0x06,
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "secret" => Ok(Self::Secret),
            "login" => Ok(Self::Login),
            "key" => Ok(Self::Key),
            "certificate" => Ok(Self::Certificate),
            "note" => Ok(Self::Note),
            "passkey" => Ok(Self::Passkey),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Vault secret header row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecret {
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Optional parent folder ID.
    pub folder_id: Option<Id>,
    /// Closed secret kind.
    pub secret_kind: VaultSecretKind,
    /// Validated hierarchical secret path.
    pub path: VaultPath,
    /// Optional plaintext title (`NULL` in `client_e2ee_double` mode).
    pub title: Option<String>,
    /// Optional icon identifier (built-in slug or custom `UUIDv7` string).
    pub icon_id: Option<String>,
    /// Self-contained `VG01` envelope encrypting `SecretMetadataBody` (`0x10`).
    pub metadata_cipher: Vec<u8>,
    /// Active version ID (`NULL` only before first version).
    pub current_version_id: Option<Id>,
    /// Active version number (`0` before first version).
    pub current_version_num: u64,
    /// DEK epoch used for `metadata_cipher`.
    pub dek_epoch: u32,
    /// Outer server DEK epoch when stored on a server in `client_e2ee_double`.
    pub outer_dek_epoch: Option<u32>,
    /// Whether the secret is administratively disabled.
    pub disabled: bool,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Soft-delete timestamp (Trash).
    pub deleted_at: Option<Timestamp>,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor ID.
    pub created_by_id: Option<Id>,
    /// Last updater actor kind.
    pub updated_by_kind: ActorKind,
    /// Last updater actor ID.
    pub updated_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Immutable ciphertext version row for a [`VaultSecret`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretVersion {
    /// `UUIDv7` identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Secret kind matching `vault_secrets.item_kind`.
    pub secret_kind: VaultSecretKind,
    /// Strictly increasing per-secret version number (`>= 1`).
    pub version_num: u64,
    /// Inner DEK `UUIDv7`.
    pub dek_id: Id,
    /// Inner DEK epoch (`>= 1`).
    pub dek_epoch: u32,
    /// Outer server DEK `UUIDv7` (only on server `client_e2ee_double`).
    pub outer_dek_id: Option<Id>,
    /// Outer server DEK epoch (only on server `client_e2ee_double`).
    pub outer_dek_epoch: Option<u32>,
    /// Self-contained `VG01` envelope bytes.
    pub ciphertext: Vec<u8>,
    /// Optional field-name manifest for `server_sealed` `Secret` KV entries (`NULL` in E2EE).
    pub field_manifest: Option<Vec<String>>,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor ID.
    pub created_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Non-ciphertext metadata projection for listing [`VaultSecretVersion`] history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretVersionMeta {
    /// `UUIDv7` version identifier.
    pub id: Id,
    /// Secret identifier.
    pub secret_id: Id,
    /// Version number.
    pub version_num: u64,
    /// Inner DEK ID.
    pub dek_id: Id,
    /// Inner DEK epoch.
    pub dek_epoch: u32,
    /// Outer DEK ID, if double-encrypted.
    pub outer_dek_id: Option<Id>,
    /// Outer DEK epoch, if double-encrypted.
    pub outer_dek_epoch: Option<u32>,
    /// Optional field-name manifest (`server_sealed` KV secrets only).
    pub field_manifest: Option<Vec<String>>,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor ID.
    pub created_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Key-slot layer (`vault_dek` vs `outer_server_dek`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotLayer {
    /// Inner or single-layer vault DEK slot.
    VaultDek,
    /// Server-side outer at-rest DEK slot (`client_e2ee_double` on `server` only).
    OuterServerDek,
}

impl SlotLayer {
    /// Stable SQL and AAD string representation.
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
            "vault_dek" => Ok(Self::VaultDek),
            "outer_server_dek" => Ok(Self::OuterServerDek),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Key slot / principal key lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// Active key or slot usable for encryption and decryption.
    Active,
    /// Superseded key or slot retained for decrypting historical epochs.
    Rotated,
    /// Revoked key or slot; never usable.
    Revoked,
}

impl KeyStatus {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "active" => Ok(Self::Active),
            "rotated" => Ok(Self::Rotated),
            "revoked" => Ok(Self::Revoked),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Wrapped DEK slot row (`vault_key_slot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeySlot {
    /// `UUIDv7` slot identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Layer (`vault_dek` or `outer_server_dek`).
    pub slot_layer: SlotLayer,
    /// Target DEK `UUIDv7`.
    pub dek_id: Id,
    /// Target DEK epoch.
    pub dek_epoch: u32,
    /// Authorized principal kind.
    pub principal_kind: PrincipalKind,
    /// Authorized principal ID.
    pub principal_id: Id,
    /// Recipient `vault_principal_key.id` when `principal_kind` is `User | ServiceAccount | OrgEscrow`.
    pub recipient_key_id: Option<Id>,
    /// Self-contained `VG01` envelope wrapping `WrappedDekBody` (`0x12`).
    pub wrapped_dek: Vec<u8>,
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

/// Usage classification for a `key` item (`vault_key_meta.key_usage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsage {
    /// SSH key (`body_format = 0x02` parsed components mandatory).
    Ssh,
    /// TLS key.
    Tls,
    /// Code/artifact signing key.
    Signing,
    /// Symmetric secret key.
    Symmetric,
    /// Age key stored as a vault item (excluded from `VG01` slots).
    Age,
    /// PGP/OpenPGP key.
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

    /// Binary tag used inside `KeyBody` (`0x04`).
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
}

/// Key visibility (`public` vs `private`).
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

    /// Binary tag used inside `KeyBody` (`0x04`).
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
}

/// Concrete cryptographic key algorithm and bit-width (`vault_key_meta.key_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    /// 2048-bit RSA key (`rsa-2048`).
    Rsa2048,
    /// 3072-bit RSA key (`rsa-3072`).
    Rsa3072,
    /// 4096-bit RSA key (`rsa-4096`).
    Rsa4096,
    /// NIST P-256 EC key (`ec-p256`).
    EcP256,
    /// NIST P-384 EC key (`ec-p384`).
    EcP384,
    /// NIST P-521 EC key (`ec-p521`).
    EcP521,
    /// Ed25519 signing/SSH/PGP key (`ed25519`).
    Ed25519,
    /// X25519 key-agreement/age/PGP key (`x25519`).
    X25519,
    /// 128-bit symmetric key (`symmetric-128`).
    Symmetric128,
    /// 192-bit symmetric key (`symmetric-192`).
    Symmetric192,
    /// 256-bit symmetric key (`symmetric-256`).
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

/// Non-secret metadata for a `key` entry (`vault_key_meta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyMeta {
    /// Linked `vault_secrets.id` (`item_kind = 'key'`).
    pub secret_id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Optional concrete key algorithm and bit-width.
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm name (1..=64 chars).
    pub algorithm: String,
    /// Lowercase 64-hex SHA-256 fingerprint.
    pub fingerprint: String,
    /// Optional public key blob (<= 8192 bytes).
    pub public_blob: Option<Vec<u8>>,
    /// Optional non-secret comment (<= 256 bytes).
    pub comment: Option<String>,
    /// Revocation timestamp; once set, private-material reads fail with [`StoreError::Revoked`].
    pub revoked_at: Option<Timestamp>,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Certificate wire/text encoding (`vault_cert_meta.encoding`).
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

    /// Binary tag used inside `CertificateBody` (`0x03`).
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
}

/// Non-secret metadata for a `certificate` entry (`vault_cert_meta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCertMeta {
    /// Linked `vault_secrets.id` (`item_kind = 'certificate'`).
    pub secret_id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Certificate encoding.
    pub encoding: CertEncoding,
    /// Lowercase 64-hex SHA-256 fingerprint.
    pub fingerprint: String,
    /// Certificate subject (<= 512 bytes).
    pub subject: String,
    /// Certificate issuer (<= 512 bytes).
    pub issuer: String,
    /// Certificate serial (1..=128 bytes).
    pub serial: String,
    /// Validity start timestamp.
    pub not_before: Timestamp,
    /// Validity expiry timestamp.
    pub not_after: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Keyed blind origin index match kind (`vault_login_index.match_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginMatchKind {
    /// Exact scheme+host+port origin HMAC.
    Origin,
    /// Registrable eTLD+1 domain HMAC.
    Etld1,
}

impl LoginMatchKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::Etld1 => "etld1",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "origin" => Ok(Self::Origin),
            "etld1" => Ok(Self::Etld1),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Keyed blind login origin index row (`vault_login_index`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultLoginIndex {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Linked `vault_secrets.id` (`item_kind = 'login'`).
    pub secret_id: Id,
    /// DEK epoch under which `origin_hmac` was derived.
    pub dek_epoch: u32,
    /// Match kind (`origin` or `etld1`).
    pub match_kind: LoginMatchKind,
    /// 32-byte domain-separated HMAC-SHA256 digest.
    pub origin_hmac: [u8; 32],
}

/// Relationship type between two secrets (`vault_secret_links.link_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretLinkKind {
    /// Certificate (`source_id`) paired with private key (`target_id`).
    CertKey,
    /// Login (`source_id`) paired with SSH key (`target_id`).
    LoginSshKey,
    /// Rotation pair link (`source_id` rotates with `target_id`).
    RotatesWith,
    /// Key or Certificate (`source_id`) linked to a passphrase `Secret` (`target_id`).
    Passphrase,
    /// Login (`source_id`) linked to a `Passkey` (`target_id`).
    LoginPasskey,
}

impl SecretLinkKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CertKey => "cert_key",
            Self::LoginSshKey => "login_ssh_key",
            Self::RotatesWith => "rotates_with",
            Self::Passphrase => "passphrase",
            Self::LoginPasskey => "login_passkey",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "cert_key" => Ok(Self::CertKey),
            "login_ssh_key" => Ok(Self::LoginSshKey),
            "rotates_with" => Ok(Self::RotatesWith),
            "passphrase" => Ok(Self::Passphrase),
            "login_passkey" => Ok(Self::LoginPasskey),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Directional link between two secrets in the same vault (`vault_secret_links`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretLink {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Relationship kind.
    pub link_kind: SecretLinkKind,
    /// Source secret ID.
    pub source_id: Id,
    /// Source secret kind.
    pub source_kind: VaultSecretKind,
    /// Target secret ID.
    pub target_id: Id,
    /// Target secret kind.
    pub target_kind: VaultSecretKind,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Scope level for a [`VaultGrant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScopeKind {
    /// Whole-vault grant.
    Vault,
    /// Folder-subtree grant (inherited by descendants).
    Folder,
    /// Individual item grant.
    Item,
}

impl GrantScopeKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Folder => "folder",
            Self::Item => "item",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "vault" => Ok(Self::Vault),
            "folder" => Ok(Self::Folder),
            "item" => Ok(Self::Item),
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
    /// Group (fans out to member slots in E2EE vaults).
    Group,
    /// Service account.
    ServiceAccount,
}

impl GrantPrincipalKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
            Self::ServiceAccount => "service_account",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "user" => Ok(Self::User),
            "group" => Ok(Self::Group),
            "service_account" => Ok(Self::ServiceAccount),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Grant evaluation effect (`deny` unconditionally overrides `allow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantEffect {
    /// Permits listed capabilities unless overridden by a matching `Deny`.
    Allow,
    /// Denies listed capabilities unconditionally.
    Deny,
}

impl GrantEffect {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Closed set of 9 data-plane capabilities permitted in `vault_grant.permissions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VaultCapability {
    /// Read item/folder metadata and non-secret fields.
    #[serde(rename = "vault:read_meta")]
    ReadMeta,
    /// Read decrypted secret/login/key/note payloads.
    #[serde(rename = "vault:read_secret")]
    ReadSecret,
    /// Unwrap/read wrapped DEK slots for this principal.
    #[serde(rename = "vault:unwrap_dek")]
    UnwrapDek,
    /// Create or update folders, items, versions, and links.
    #[serde(rename = "vault:write")]
    Write,
    /// Soft-delete (Trash) items and folders.
    #[serde(rename = "vault:delete")]
    Delete,
    /// Hard-purge ciphertext rows permanently.
    #[serde(rename = "vault:purge")]
    Purge,
    /// Manage `vault_grant` ACL entries.
    #[serde(rename = "vault:grant")]
    Grant,
    /// Rotate vault DEKs and key slots.
    #[serde(rename = "vault:rotate")]
    Rotate,
    /// Sign SSH challenges via an agent/server without exporting raw private key material.
    #[serde(rename = "vault:ssh_sign")]
    SshSign,
}

impl VaultCapability {
    /// Stable canonical permission string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadMeta => "vault:read_meta",
            Self::ReadSecret => "vault:read_secret",
            Self::UnwrapDek => "vault:unwrap_dek",
            Self::Write => "vault:write",
            Self::Delete => "vault:delete",
            Self::Purge => "vault:purge",
            Self::Grant => "vault:grant",
            Self::Rotate => "vault:rotate",
            Self::SshSign => "vault:ssh_sign",
        }
    }

    /// Parse a single capability string from the closed set.
    ///
    /// # Errors
    /// Returns [`StoreError::CorruptAcl`] for any unknown capability string.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "vault:read_meta" => Ok(Self::ReadMeta),
            "vault:read_secret" => Ok(Self::ReadSecret),
            "vault:unwrap_dek" => Ok(Self::UnwrapDek),
            "vault:write" => Ok(Self::Write),
            "vault:delete" => Ok(Self::Delete),
            "vault:purge" => Ok(Self::Purge),
            "vault:grant" => Ok(Self::Grant),
            "vault:rotate" => Ok(Self::Rotate),
            "vault:ssh_sign" => Ok(Self::SshSign),
            _ => Err(StoreError::CorruptAcl),
        }
    }
}

/// Parse `vault_grant.permissions` JSON array strictly, failing closed on malformed JSON,
/// non-array values, duplicates/unsorted inputs, or unknown capability strings.
///
/// # Errors
/// Returns [`StoreError::CorruptAcl`] on any parse or validation failure.
pub fn parse_canonical_permissions(json: &str) -> Result<Vec<VaultCapability>, StoreError> {
    if json.len() < 2 || json.len() > 1024 {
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

/// Serialize a capability slice into canonical sorted, deduplicated JSON (`<= 1024` bytes).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if the encoded JSON exceeds 1024 bytes.
pub fn encode_canonical_permissions(caps: &[VaultCapability]) -> Result<String, StoreError> {
    let mut set = BTreeSet::new();
    for cap in caps {
        set.insert(*cap);
    }
    let strs: Vec<&'static str> = set.into_iter().map(VaultCapability::as_str).collect();
    let json = serde_json::to_string(&strs).map_err(|_| StoreError::Invalid)?;
    if json.len() > 1024 {
        return Err(StoreError::Invalid);
    }
    Ok(json)
}

/// Validate a slice of secret KV field names for `vault_item_version.field_manifest`.
///
/// Enforces at most 32 entries, each `1..=128` UTF-8 bytes with no NUL or control characters.
///
/// # Errors
/// Returns [`StoreError::Invalid`] if any entry violates count, length, or character bounds.
pub fn validate_field_manifest(fields: &[String]) -> Result<(), StoreError> {
    if fields.len() > 32 {
        return Err(StoreError::Invalid);
    }
    for name in fields {
        if name.is_empty() || name.len() > 128 || has_control_or_nul(name) {
            return Err(StoreError::Invalid);
        }
    }
    Ok(())
}

/// Encode a validated `vault_item_version.field_manifest` slice into JSON (`<= 8192` bytes).
///
/// # Errors
/// Returns [`StoreError::Invalid`] if validation fails or serialized JSON exceeds 8192 bytes.
pub fn encode_field_manifest(fields: &[String]) -> Result<String, StoreError> {
    validate_field_manifest(fields)?;
    let json = serde_json::to_string(fields).map_err(|_| StoreError::Invalid)?;
    if json.len() > 8192 {
        return Err(StoreError::Invalid);
    }
    Ok(json)
}

/// Parse and validate `vault_item_version.field_manifest` JSON (`<= 32` entries, `1..=128` byte
/// names, no NUL or control characters).
///
/// # Errors
/// Returns [`StoreError::Corrupt`] on malformed JSON or bound/character violations.
pub fn parse_field_manifest(json: &str) -> Result<Vec<String>, StoreError> {
    if json.len() < 2 || json.len() > 8192 {
        return Err(StoreError::Corrupt);
    }
    let fields: Vec<String> = serde_json::from_str(json).map_err(|_| StoreError::Corrupt)?;
    validate_field_manifest(&fields).map_err(|_| StoreError::Corrupt)?;
    Ok(fields)
}

fn has_control_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F) || s.chars().any(char::is_control)
}

/// Data-plane ACL grant row (`vault_grant`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultGrant {
    /// `UUIDv7` grant identifier.
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Grant scope (`vault`, `folder`, `item`).
    pub scope_kind: GrantScopeKind,
    /// Target folder ID when `scope_kind == Folder`.
    pub folder_id: Option<Id>,
    /// Target secret ID when `scope_kind == Item`.
    pub secret_id: Option<Id>,
    /// Subject principal kind.
    pub principal_kind: GrantPrincipalKind,
    /// Subject principal ID.
    pub principal_id: Id,
    /// Effect (`allow` or `deny`).
    pub effect: GrantEffect,
    /// Canonical list of granted/denied capabilities.
    pub permissions: Vec<VaultCapability>,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Grantor actor kind.
    pub granted_by_kind: ActorKind,
    /// Grantor actor ID.
    pub granted_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
}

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

impl AuditOutcome {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "ok" => Ok(Self::Ok),
            "denied" => Ok(Self::Denied),
            "error" => Ok(Self::Error),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Caller input for appending one tamper-evident `vault_audit` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAuditInput {
    /// `UUIDv7` audit row identifier.
    pub id: Id,
    /// Optional tenant ID (`None` uses all-zero `chain_scope`).
    pub tenant_id: Option<Id>,
    /// Optional vault ID.
    pub vault_id: Option<Id>,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Optional actor ID.
    pub actor_id: Option<Id>,
    /// Optional session/token ID.
    pub token_id: Option<Id>,
    /// Action name (1..=128 bytes).
    pub action: String,
    /// Optional subject entity kind (<= 64 bytes).
    pub subject_kind: Option<String>,
    /// Optional subject entity ID.
    pub subject_id: Option<Id>,
    /// Event outcome.
    pub outcome: AuditOutcome,
    /// Optional client IP (<= 64 bytes).
    pub ip: Option<String>,
    /// Optional user agent (<= 512 bytes).
    pub user_agent: Option<String>,
    /// Optional stable detail code (<= 64 bytes).
    pub detail_code: Option<String>,
    /// Event timestamp (floored to microseconds on write and hash computation).
    pub created_at: Timestamp,
}

impl VaultAuditInput {
    /// Canonical chain scope: `tenant_id` when present, or `Uuid::nil()` for node-level events.
    #[must_use]
    pub fn chain_scope(&self) -> Id {
        self.tenant_id.unwrap_or_else(Uuid::nil)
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
    /// Chain partition (`tenant_id` or `Uuid::nil()`).
    pub chain_scope: Id,
    /// Strictly increasing per-scope sequence (`>= 1`).
    pub chain_seq: u64,
    /// Optional tenant ID.
    pub tenant_id: Option<Id>,
    /// Optional vault ID.
    pub vault_id: Option<Id>,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Optional actor ID.
    pub actor_id: Option<Id>,
    /// Optional token ID.
    pub token_id: Option<Id>,
    /// Action name.
    pub action: String,
    /// Optional subject kind.
    pub subject_kind: Option<String>,
    /// Optional subject ID.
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
    /// Compute canonical `entry_hash` per `spec/vault-schema.md` §3.6.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if any string length exceeds `u16::MAX` or timestamp
    /// is out of range.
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
        hash_opt_uuid(&mut hasher, input.tenant_id);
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
            tenant_id: self.tenant_id,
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

/// Entity kind recorded in `vault_change_log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeEntityKind {
    /// Vault metadata or mode transition.
    Vault,
    /// Folder create/move/trash.
    Folder,
    /// Key slot upsert/rotation/revocation.
    KeySlot,
    /// Item create/update/trash/restore/purge.
    Item,
    /// Item version write.
    ItemVersion,
    /// Item link create/delete.
    ItemLink,
    /// Grant create/revoke.
    Grant,
    /// Encrypted item attachment create/delete.
    Attachment,
    /// Vault icon upsert/delete.
    Icon,
    /// Item tag set update.
    Tag,
    /// Agent authorization policy upsert/revoke.
    AgentPolicy,
}

impl ChangeEntityKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Folder => "folder",
            Self::KeySlot => "key_slot",
            Self::Item => "item",
            Self::ItemVersion => "item_version",
            Self::ItemLink => "item_link",
            Self::Grant => "grant",
            Self::Attachment => "file",
            Self::Icon => "icon",
            Self::Tag => "tag",
            Self::AgentPolicy => "agent_policy",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "vault" => Ok(Self::Vault),
            "folder" => Ok(Self::Folder),
            "key_slot" => Ok(Self::KeySlot),
            "item" => Ok(Self::Item),
            "item_version" => Ok(Self::ItemVersion),
            "item_link" => Ok(Self::ItemLink),
            "grant" => Ok(Self::Grant),
            "file" | "item_file" | "attachment" => Ok(Self::Attachment),
            "icon" => Ok(Self::Icon),
            "tag" => Ok(Self::Tag),
            "agent_policy" => Ok(Self::AgentPolicy),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Mutation operation recorded in `vault_change_log`.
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

impl ChangeOp {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upsert => "upsert",
            Self::Trash => "trash",
            Self::Restore => "restore",
            Self::Delete => "delete",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "upsert" => Ok(Self::Upsert),
            "trash" => Ok(Self::Trash),
            "restore" => Ok(Self::Restore),
            "delete" => Ok(Self::Delete),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Metadata-only incremental sync / tombstone record (`vault_change_log`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultChangeLog {
    /// Owning vault ID.
    pub vault_id: Id,
    /// Monotonic per-vault sync sequence.
    pub sync_seq: u64,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Optional folder ID.
    pub folder_id: Option<Id>,
    /// Mutated entity kind.
    pub entity_kind: ChangeEntityKind,
    /// Mutated entity ID.
    pub entity_id: Id,
    /// Optional secret kind.
    pub secret_kind: Option<VaultSecretKind>,
    /// Operation (`upsert`, `trash`, `restore`, `delete`).
    pub op: ChangeOp,
    /// Timestamp.
    pub created_at: Timestamp,
}

/// Per-device incremental sync cursor (`vault_sync_cursor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSyncCursor {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Client device ID.
    pub device_id: Id,
    /// Highest synced `sync_seq` observed by this device.
    pub last_sync_seq: u64,
    /// Timestamp of last sync.
    pub last_synced_at: Timestamp,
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

/// Non-secret persisted local unlock slot (`vault_local_unlock_slot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultLocalUnlockSlot {
    /// `UUIDv7` slot identifier.
    pub id: Id,
    /// Human-readable slot label (1..=128 bytes).
    pub slot_label: String,
    /// Canonical binary factor manifest bytes (non-secret salts, Argon2id params, factor kinds).
    pub factor_manifest: Vec<u8>,
    /// `VG01` envelope wrapping `WrappedLocalMkBody` (`0x14`) under the derived composite `slot_kek`.
    pub wrapped_local_mk: Vec<u8>,
    /// Active or revoked status.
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

/// Remote sync configuration and watermarks for a local single-user vault (`vault_sync_remote`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSyncRemote {
    /// `UUIDv7` remote binding identifier.
    pub id: Id,
    /// Local vault ID.
    pub vault_id: Id,
    /// Remote server URL (1..=512 bytes).
    pub remote_url: String,
    /// Remote tenant `UUIDv7`.
    pub remote_tenant_id: Id,
    /// Remote vault `UUIDv7`.
    pub remote_vault_id: Id,
    /// Highest local sequence pushed to this remote.
    pub last_pushed_seq: u64,
    /// Highest remote sequence pulled from this remote.
    pub last_pulled_seq: u64,
    /// Timestamp of last completed sync.
    pub last_synced_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Org CA hierarchy level (`vault_org_ca.ca_level`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaLevel {
    /// Root CA (`parent_ca_id = NULL`).
    Root,
    /// Intermediate CA (`parent_ca_id != NULL`).
    Intermediate,
}

impl CaLevel {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Intermediate => "intermediate",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "root" => Ok(Self::Root),
            "intermediate" => Ok(Self::Intermediate),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Organization CA record (`vault_org_ca`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultOrgCa {
    /// `UUIDv7` CA identifier.
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// CA hierarchy level.
    pub ca_level: CaLevel,
    /// Optional parent CA ID.
    pub parent_ca_id: Option<Id>,
    /// Ed25519 CA public key bytes.
    pub ca_pub_ed25519: [u8; 32],
    /// X.509 v3 DER certificate bytes.
    pub cert_der: Vec<u8>,
    /// SHA-256 of `cert_der`.
    pub cert_sha256: [u8; 32],
    /// Lowercase hex serial number.
    pub serial: String,
    /// Certificate subject string.
    pub subject: String,
    /// Validity start.
    pub not_before: Timestamp,
    /// Validity end.
    pub not_after: Timestamp,
    /// Optional cross-signing root CA ID.
    pub cross_signed_by_ca_id: Option<Id>,
    /// Optional cross-signed DER certificate bytes.
    pub cross_cert_der: Option<Vec<u8>>,
    /// Highest monotonic CRL sequence published for this CA.
    pub latest_crl_seq: u64,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor ID.
    pub created_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Append-only CRL record (`vault_org_ca_crl`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultOrgCaCrl {
    /// `UUIDv7` CRL record identifier.
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Issuing CA ID.
    pub ca_id: Id,
    /// Strictly monotonic CRL sequence (`>= 1`).
    pub crl_seq: u64,
    /// Signed RFC 5280 X.509 v2 CRL DER bytes.
    pub crl_der: Vec<u8>,
    /// SHA-256 of `crl_der`.
    pub crl_sha256: [u8; 32],
    /// CRL `thisUpdate` timestamp.
    pub this_update: Timestamp,
    /// CRL `nextUpdate` timestamp.
    pub next_update: Timestamp,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Principal public/backup key directory record (`vault_principal_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPrincipalKey {
    /// `UUIDv7` key record identifier.
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Principal kind (`user`, `service_account`, `org_escrow`).
    pub principal_kind: PrincipalKind,
    /// Principal ID.
    pub principal_id: Id,
    /// Monotonic key epoch (`>= 1`).
    pub key_epoch: u32,
    /// Optional device label (<= 128 bytes).
    pub device_label: Option<String>,
    /// Ed25519 identity public key.
    pub identity_pub: [u8; 32],
    /// X25519 encryption public key.
    pub encryption_pub: [u8; 32],
    /// Ed25519 self-signature (`vaelguard-key-bind-v1`).
    pub self_sig: [u8; 64],
    /// Optional prior key ID in rotation chain.
    pub prev_key_id: Option<Id>,
    /// Optional prior key Ed25519 rotation signature.
    pub prev_key_sig: Option<[u8; 64]>,
    /// Optional delegating active key ID for multi-device key delegation.
    pub delegating_key_id: Option<Id>,
    /// Optional delegating signature.
    pub delegating_sig: Option<[u8; 64]>,
    /// Optional issuing Org CA ID.
    pub ca_id: Option<Id>,
    /// Optional lowercase hex cert serial.
    pub cert_serial: Option<String>,
    /// Optional end-entity X.509 certificate DER.
    pub cert_der: Option<Vec<u8>>,
    /// Optional SHA-256 of `cert_der`.
    pub cert_sha256: Option<[u8; 32]>,
    /// Optional certificate validity start.
    pub cert_not_before: Option<Timestamp>,
    /// Optional certificate validity end.
    pub cert_not_after: Option<Timestamp>,
    /// Optional Argon2id-wrapped `0x13` `PrincipalKeyBackupBody` (`user` only).
    pub encrypted_private_bundle: Option<Vec<u8>>,
    /// Optional expiry timestamp.
    pub expires_at: Option<Timestamp>,
    /// Lifecycle status.
    pub status: KeyStatus,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Revocation timestamp.
    pub revoked_at: Option<Timestamp>,
    /// Optional revocation reason (<= 128 bytes).
    pub revoked_reason: Option<String>,
    /// Optimistic concurrency counter.
    pub row_version: u64,
}

/// Classification of a [`VaultIcon`] entry (`vault_icons.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultIconKind {
    /// Curated built-in icon referenced by slug (`bytes` = `None`).
    BuiltIn,
    /// Validated, stripped canonical RGBA8 PNG custom icon (`<= 128 KiB`, `<= 256x256`).
    CustomPng,
}

impl VaultIconKind {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltIn => "built_in",
            Self::CustomPng => "custom_png",
        }
    }

    /// Parse from SQL column text.
    ///
    /// # Errors
    /// Returns [`StoreError::Corrupt`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "built_in" => Ok(Self::BuiltIn),
            "custom_png" => Ok(Self::CustomPng),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Persisted icon entry (`vault_icons`).
#[derive(Clone, PartialEq, Eq)]
pub struct VaultIcon {
    /// Built-in slug (e.g. `"dragon"`) or canonical lowercase `UUIDv7` string.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Built-in or custom PNG kind.
    pub kind: VaultIconKind,
    /// Optional validated slug (`Some` for built-in, optional alias for custom).
    pub slug: Option<VaultSlug>,
    /// SHA-256 digest of canonical PNG bytes (`Some` for `CustomPng`, `None` for `BuiltIn`).
    pub sha256: Option<[u8; 32]>,
    /// Pixel width (`1..=256`, `Some` for `CustomPng`).
    pub width: Option<u16>,
    /// Pixel height (`1..=256`, `Some` for `CustomPng`).
    pub height: Option<u16>,
    /// Canonical stripped PNG bytes (`1..=131_072`, `Some` for `CustomPng`).
    pub bytes: Option<Vec<u8>>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl fmt::Debug for VaultIcon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultIcon")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("vault_id", &self.vault_id)
            .field("kind", &self.kind)
            .field("slug", &self.slug)
            .field("sha256", &self.sha256)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bytes_len", &self.bytes.as_ref().map(Vec::len))
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl VaultIcon {
    /// Construct a built-in [`VaultIcon`] entry for `slug` (must be in [`crate::icon::BUILTIN_ICONS`]).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if `slug` is not a recognized built-in icon.
    pub fn built_in(
        tenant_id: Id,
        vault_id: Id,
        slug: &str,
        created_at: Timestamp,
    ) -> Result<Self, StoreError> {
        if !crate::icon::is_builtin_icon(slug) {
            return Err(StoreError::Invalid);
        }
        let parsed_slug = VaultSlug::parse(slug).map_err(|_| StoreError::Invalid)?;
        Ok(Self {
            id: slug.to_owned(),
            tenant_id,
            vault_id,
            kind: VaultIconKind::BuiltIn,
            slug: Some(parsed_slug),
            sha256: None,
            width: None,
            height: None,
            bytes: None,
            created_at,
        })
    }

    /// Construct a validated `CustomPng` [`VaultIcon`] entry from [`crate::icon::NormalizedIcon`].
    #[must_use]
    pub fn custom_png(
        id: Id,
        tenant_id: Id,
        vault_id: Id,
        slug: Option<VaultSlug>,
        normalized: crate::icon::NormalizedIcon,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id: id.hyphenated().to_string(),
            tenant_id,
            vault_id,
            kind: VaultIconKind::CustomPng,
            slug,
            sha256: Some(normalized.sha256),
            width: Some(normalized.width),
            height: Some(normalized.height),
            bytes: Some(normalized.png_bytes),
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
                    || self.slug.as_ref().map(VaultSlug::as_str) != Some(self.id.as_str())
                    || self.sha256.is_some()
                    || self.width.is_some()
                    || self.height.is_some()
                    || self.bytes.is_some()
                {
                    return Err(StoreError::Invalid);
                }
            }
            VaultIconKind::CustomPng => {
                let parsed_id = Uuid::parse_str(&self.id).map_err(|_| StoreError::Invalid)?;
                if !validate_uuid_v7(parsed_id) || parsed_id.hyphenated().to_string() != self.id {
                    return Err(StoreError::Invalid);
                }
                let Some(bytes) = &self.bytes else {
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

/// Validate `VaultSecret.icon_id` or `VaultFolder.icon_id`: either a curated built-in slug or a
/// canonical lowercase `UUIDv7` string.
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

/// Indexed item tag (`vault_secret_tags`).
///
/// Plain tags use `tag_value: None` (persisted as `has_value = 0, tag_value = ''`).
/// Key-value tags use `tag_value: Some(val)` (`has_value = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VaultSecretTag {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Owning secret ID.
    pub secret_id: Id,
    /// Tag key (`1..=64` UTF-8 bytes, no NUL, control characters, or `=`).
    pub tag_key: String,
    /// Optional tag value (`0..=128` UTF-8 bytes, no NUL or control characters).
    pub tag_value: Option<String>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl VaultSecretTag {
    /// Validate tag key and optional value bounds and characters.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] if any bound or character check fails.
    pub fn validate(&self) -> Result<(), StoreError> {
        validate_tag_key(&self.tag_key)?;
        if let Some(val) = &self.tag_value {
            validate_tag_value(val)?;
        }
        Ok(())
    }
}

/// Validate a tag key (`1..=64` UTF-8 bytes, no NUL, control chars, or `=`).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on violation.
pub fn validate_tag_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() || key.len() > 64 || key.contains('=') || has_control_or_nul(key) {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Validate a tag value (`0..=128` UTF-8 bytes, no NUL or control chars).
///
/// # Errors
/// Returns [`StoreError::Invalid`] on violation.
pub fn validate_tag_value(val: &str) -> Result<(), StoreError> {
    if val.len() > 128 || has_control_or_nul(val) {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

/// Non-blob attachment metadata projection (`vault_attachments` without `ciphertext`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAttachmentMeta {
    /// `UUIDv7` attachment identifier.
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Owning secret ID.
    pub secret_id: Id,
    /// Inner DEK `UUIDv7`.
    pub dek_id: Id,
    /// Inner DEK epoch (`>= 1`).
    pub dek_epoch: u32,
    /// Outer server DEK `UUIDv7` (only on server `client_e2ee_double`).
    pub outer_dek_id: Option<Id>,
    /// Outer server DEK epoch (only on server `client_e2ee_double`).
    pub outer_dek_epoch: Option<u32>,
    /// Self-contained `VG01` envelope encrypting `AttachmentMetaBody` (`0x15`).
    pub meta_cipher: Vec<u8>,
    /// Plaintext byte length (`0..=16_777_216`).
    pub plaintext_size: u64,
    /// Creator actor kind.
    pub created_by_kind: ActorKind,
    /// Creator actor ID.
    pub created_by_id: Option<Id>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Full encrypted attachment row (`vault_attachments`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAttachment {
    /// Attachment metadata projection.
    pub meta: VaultAttachmentMeta,
    /// Self-contained `VG01` envelope encrypting raw attachment bytes (`73..=16_779_400`).
    pub ciphertext: Vec<u8>,
}

/// Keyed blind passkey RP / credential index row (`vault_passkey_index`).
#[derive(Clone, PartialEq, Eq)]
pub struct VaultPasskeyIndex {
    /// Linked `vault_secrets.id` (`item_kind = 'passkey'`).
    pub secret_id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// DEK epoch under which `rp_id_hmac` and `cred_id_hmac` were derived.
    pub dek_epoch: u32,
    /// 32-byte keyed HMAC-SHA256 of canonical `rp_id`.
    pub rp_id_hmac: [u8; 32],
    /// 32-byte keyed HMAC-SHA256 of `credential_id`.
    pub cred_id_hmac: [u8; 32],
}

impl fmt::Debug for VaultPasskeyIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPasskeyIndex")
            .field("secret_id", &self.secret_id)
            .field("tenant_id", &self.tenant_id)
            .field("vault_id", &self.vault_id)
            .field("dek_epoch", &self.dek_epoch)
            .field("rp_id_hmac", &"[redacted]")
            .field("cred_id_hmac", &"[redacted]")
            .finish()
    }
}

/// Scoped agent authorization policy row (`vault_agent_policy`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAgentPolicy {
    /// `UUIDv7` policy identifier.
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Policy name (`1..=128` bytes).
    pub name: String,
    /// Optional policy description (`<= 512` bytes).
    pub description: Option<String>,
    /// Evaluation effect (`allow` or `deny`; `deny` always overrides `allow`).
    pub effect: GrantEffect,
    /// Optional folder scope.
    pub folder_id: Option<Id>,
    /// When `folder_id` is `Some`, whether descendant folders are also matched.
    pub include_subfolders: bool,
    /// Optional specific secret scope.
    pub secret_id: Option<Id>,
    /// Optional non-regex path glob pattern (`<= 1024` bytes).
    pub path_pattern: Option<String>,
    /// Optional tag key scope (`1..=64` bytes).
    pub tag_key: Option<String>,
    /// Optional tag value scope (`0..=128` bytes; requires `tag_key.is_some()`).
    pub tag_value: Option<String>,
    /// Allowed field names (`<= 64` entries; `"*"` excludes `"private_key"`).
    pub allowed_fields: Vec<String>,
    /// Permits `vg x` secret injection without revealing plaintext to caller.
    pub can_use: bool,
    /// Permits reading non-secret item/folder metadata.
    pub can_read_meta: bool,
    /// Permits revealing decrypted secret values.
    pub can_reveal: bool,
    /// Permits creating/updating items.
    pub can_write: bool,
    /// Allowed canonical absolute executable paths (`<= 64` entries; shells/wildcards banned).
    pub allowed_commands: Vec<String>,
    /// Policy priority hint.
    pub priority: i32,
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
    /// `UUIDv7` token identifier.
    pub id: Id,
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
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
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("vault_id", &self.vault_id)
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

/// Non-secret hardware/keyring discovery metadata (`vault_local_factor_hint`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultLocalFactorHint {
    /// Owning `vault_local_unlock_slot.id`.
    pub slot_id: Id,
    /// Factor index within the slot (`0..=7`).
    pub factor_idx: u8,
    /// Factor kind (`Fido2HmacSecret`, `YubiKeyChallenge`, or `OsKeyring`).
    pub factor_kind: LocalFactorKind,
    /// Validated JSON object (`2..=1024` bytes, zero secret material or control chars).
    pub hint_json: String,
}

impl VaultLocalFactorHint {
    /// Validate `factor_idx`, `factor_kind`, and `hint_json`.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] on out-of-range index, disallowed kind, or unsafe JSON.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.factor_idx > 7 {
            return Err(StoreError::Invalid);
        }
        if !matches!(
            self.factor_kind,
            LocalFactorKind::Fido2HmacSecret
                | LocalFactorKind::YubiKeyChallenge
                | LocalFactorKind::OsKeyring
        ) {
            return Err(StoreError::Invalid);
        }
        validate_local_factor_hint_json(self.factor_kind, &self.hint_json)
    }
}

/// Parse and validate `vault_local_factor_hint.hint_json` against CLI/hardware safety rules.
///
/// Rejects control chars (`\r`, `\n`, `\0`), non-object JSON, oversized values (`> 1024` bytes),
/// and leading `'-'` in `rp_id` / `credential_id` / `service` / `account` (flag-injection guard).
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
