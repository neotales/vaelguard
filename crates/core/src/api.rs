//! Shared JSON wire DTOs for the `vaelguard` HTTP API and client SDK.
//!
//! Secret, key, and token payloads use redacted zeroizing wrappers ([`WireSecretText`],
//! [`WireSecretBytes`], [`WireKeyBytes`]) so no bare `String` ever holds secret material.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::codec::{
    CertificateBody, CodecError, CustomField, CustomFieldKind, HotpConfig, KeyBody, KeyBodyFormat,
    LoginBody, NoteBody, Payload, SecretBody, SecretField, SshKeyAlg, SshPrivateKey, TotpAlg,
    TotpConfig, UnifiedKeyMaterial,
};
use crate::secret::{KeyBytes, SecretBytes, SecretText};
use crate::types::{
    ActorKind, AuditOutcome, CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, Id, KeyKind, KeyUsage, KeyVisibility, LoginMatchKind,
    SecretLinkKind, VaultCapability, VaultKind, VaultOwnerKind, VaultSecretKind,
};

/// Maximum decoded byte length accepted by [`WireSecretBytes`] and [`Base64Bytes`] (`256 KiB`).
pub const MAX_WIRE_BYTES: usize = 256 * 1024;
const MAX_WIRE_B64_CHARS: usize = MAX_WIRE_BYTES.div_ceil(3) * 4;

/// Redacted, zeroizing UTF-8 secret wrapper for JSON wire serialization.
#[derive(Default, PartialEq, Eq, ZeroizeOnDrop)]
pub struct WireSecretText(SecretText);

impl WireSecretText {
    /// Wrap a [`SecretText`].
    #[must_use]
    pub fn new(text: SecretText) -> Self {
        Self(text)
    }

    /// Wrap a plain string slice into a zeroizing [`WireSecretText`].
    #[must_use]
    pub fn from_str_slice(s: &str) -> Self {
        Self(SecretText::new(s))
    }

    /// Borrow the inner [`SecretText`].
    #[must_use]
    pub fn as_secret(&self) -> &SecretText {
        &self.0
    }

    /// Consume into the inner [`SecretText`].
    #[must_use]
    pub fn into_inner(self) -> SecretText {
        self.0.clone()
    }

    /// Explicit clone helper (avoids accidental implicit copies of secrets).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

impl fmt::Debug for WireSecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireSecretText([redacted])")
    }
}

impl Serialize for WireSecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for WireSecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretTextVisitor;
        impl Visitor<'_> for SecretTextVisitor {
            type Value = WireSecretText;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a UTF-8 secret string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(WireSecretText(SecretText::new(v)))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(WireSecretText(SecretText::new(v)))
            }
        }
        deserializer.deserialize_string(SecretTextVisitor)
    }
}

/// Redacted, zeroizing arbitrary-byte secret wrapper encoded as standard base64 on the wire.
#[derive(PartialEq, Eq)]
pub struct WireSecretBytes(SecretBytes);

impl WireSecretBytes {
    /// Wrap a [`SecretBytes`] buffer.
    #[must_use]
    pub fn new(bytes: SecretBytes) -> Self {
        Self(bytes)
    }

    /// Borrow the inner [`SecretBytes`].
    #[must_use]
    pub fn as_secret(&self) -> &SecretBytes {
        &self.0
    }

    /// Consume into the inner [`SecretBytes`].
    #[must_use]
    pub fn into_inner(self) -> SecretBytes {
        self.0
    }

    /// Explicit copy into a new zeroizing buffer.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(SecretBytes::from_slice(self.0.expose()))
    }
}

impl fmt::Debug for WireSecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireSecretBytes([redacted])")
    }
}

impl Serialize for WireSecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = Zeroizing::new(B64.encode(self.0.expose()));
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for WireSecretBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Base64SecretVisitor;
        impl Visitor<'_> for Base64SecretVisitor {
            type Value = WireSecretBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64-encoded secret byte string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > MAX_WIRE_B64_CHARS {
                    return Err(E::custom("base64 payload exceeds 256 KiB limit"));
                }
                let mut decoded = Zeroizing::new(Vec::new());
                B64.decode_vec(v, &mut decoded)
                    .map_err(|_| E::custom("invalid base64"))?;
                if decoded.len() > MAX_WIRE_BYTES {
                    return Err(E::custom("decoded payload exceeds 256 KiB limit"));
                }
                Ok(WireSecretBytes(SecretBytes::from_zeroizing(decoded)))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                let wrapped = Zeroizing::new(v);
                self.visit_str(&wrapped)
            }
        }
        deserializer.deserialize_string(Base64SecretVisitor)
    }
}

/// Redacted, zeroizing 32-byte cryptographic key wrapper encoded as standard base64 on the wire.
#[derive(PartialEq, Eq)]
pub struct WireKeyBytes(KeyBytes);

impl WireKeyBytes {
    /// Wrap a [`KeyBytes`].
    #[must_use]
    pub fn new(key: KeyBytes) -> Self {
        Self(key)
    }

    /// Borrow the inner [`KeyBytes`].
    #[must_use]
    pub fn as_key(&self) -> &KeyBytes {
        &self.0
    }

    /// Consume into the inner [`KeyBytes`].
    #[must_use]
    pub fn into_inner(self) -> KeyBytes {
        self.0
    }

    /// Explicit copy into a new zeroizing [`WireKeyBytes`].
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(KeyBytes::new(*self.0.expose()))
    }
}

impl fmt::Debug for WireKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireKeyBytes([redacted])")
    }
}

impl Serialize for WireKeyBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = Zeroizing::new(B64.encode(self.0.expose()));
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for WireKeyBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl Visitor<'_> for KeyVisitor {
            type Value = WireKeyBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64-encoded 32-byte key")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > 64 {
                    return Err(E::custom("expected 32-byte base64 key"));
                }
                let mut decoded = Zeroizing::new(Vec::new());
                B64.decode_vec(v, &mut decoded)
                    .map_err(|_| E::custom("invalid base64"))?;
                let key = KeyBytes::from_slice(&decoded)
                    .ok_or_else(|| E::custom("expected exactly 32 bytes"))?;
                Ok(WireKeyBytes(key))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                let wrapped = Zeroizing::new(v);
                self.visit_str(&wrapped)
            }
        }
        deserializer.deserialize_string(KeyVisitor)
    }
}

/// Non-secret binary bytes encoded as standard base64 on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Base64Bytes(pub Vec<u8>);

impl Serialize for Base64Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&B64.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Base64Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Base64Visitor;
        impl Visitor<'_> for Base64Visitor {
            type Value = Base64Bytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64-encoded byte string (<= 256 KiB decoded)")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > MAX_WIRE_B64_CHARS {
                    return Err(E::custom("base64 payload exceeds 256 KiB limit"));
                }
                let decoded = B64.decode(v).map_err(|_| E::custom("invalid base64"))?;
                if decoded.len() > MAX_WIRE_BYTES {
                    return Err(E::custom("decoded payload exceeds 256 KiB limit"));
                }
                Ok(Base64Bytes(decoded))
            }
        }
        deserializer.deserialize_str(Base64Visitor)
    }
}

// ---------------------------------------------------------------------------
// Health & System Lock / Unlock DTOs
// ---------------------------------------------------------------------------

/// `GET /health` response when vault routes are mounted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHealthDto {
    /// Always `"ok"`.
    pub status: String,
    /// `true` when vault routes are mounted, `false` on bare `router()`.
    pub vault: bool,
    /// Present when `vault == true`: whether the server KEK is currently locked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
}

/// Database topology reported by `GET /api/v1/system/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbModeDto {
    /// Auth and vault tables share a single SQLite file.
    Shared,
    /// Vault tables live in a dedicated SQLite file (`VAELGUARD_VAULT_DB`).
    Separate,
}

/// `GET /api/v1/system/status` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemStatusDto {
    /// Whether the server KEK is currently locked.
    pub locked: bool,
    /// Active KEK identifier when unlocked.
    pub kek_id: Option<String>,
    /// Shared vs separate database deployment mode.
    pub db_mode: DbModeDto,
}

/// `POST /api/v1/system/unlock` request body.
///
/// Supply either `kek_hex` (64 hex chars) OR `passphrase` (Argon2id-derived), never both.
#[derive(Deserialize, Serialize)]
pub struct UnlockRequestDto {
    /// Optional 64-character hex server KEK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_hex: Option<WireSecretText>,
    /// Optional passphrase to deterministically derive the server KEK via Argon2id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<WireSecretText>,
    /// Optional KEK label (defaults to `"kek-v1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_id: Option<String>,
}

impl fmt::Debug for UnlockRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockRequestDto")
            .field("has_kek_hex", &self.kek_hex.is_some())
            .field("has_passphrase", &self.passphrase.is_some())
            .field("kek_id", &self.kek_id)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Identity, API Keys, Roles, Members DTOs
// ---------------------------------------------------------------------------

/// Authentication channel used for `/api/v1/**` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthChannelKind {
    /// Browser session cookie (`neotales.session` / `__Host-neotales.session`).
    Session,
    /// Bearer / `x-api-key` API key.
    ApiKey,
}

/// `GET /api/v1/me` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeResponseDto {
    /// Tenant UUID.
    pub tenant_id: Id,
    /// User or service account UUID.
    pub user_id: Id,
    /// Principal kind (`user` or `service_account`).
    pub principal_kind: ActorKind,
    /// Assigned tenant role names.
    pub roles: Vec<String>,
    /// Active group UUIDs.
    pub group_ids: Vec<Id>,
    /// API key ID when authenticated via API key.
    pub token_id: Option<Id>,
    /// Whether caller has `owner` or `admin` role.
    pub is_admin: bool,
    /// Auth channel used on this request.
    pub channel: AuthChannelKind,
}

/// Non-secret metadata for an API key (`GET /api/v1/api-keys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyMetaDto {
    /// API key UUID.
    pub id: Id,
    /// Tenant UUID.
    pub tenant_id: Id,
    /// Owning user UUID (if user-owned).
    pub user_id: Option<Id>,
    /// Owning service account UUID (if service-account-owned).
    pub service_account_id: Option<Id>,
    /// Descriptive name.
    pub name: String,
    /// Key prefix (`vg`).
    pub prefix: String,
    /// Attached scopes.
    pub scopes: Vec<String>,
    /// Expiry timestamp (RFC3339).
    pub expires_at: String,
    /// Last used timestamp (RFC3339), if ever used.
    pub last_used_at: Option<String>,
    /// Revocation timestamp (RFC3339), if revoked.
    pub revoked_at: Option<String>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
}

/// `GET /api/v1/api-keys` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListApiKeysResponseDto {
    /// API keys visible to the caller.
    pub api_keys: Vec<ApiKeyMetaDto>,
}

/// `POST /api/v1/api-keys` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateApiKeyRequestDto {
    /// Descriptive key name.
    pub name: String,
    /// Optional target user UUID (defaults to caller; admin/owner required for other users).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Id>,
    /// Optional scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional RFC3339 expiry timestamp (defaults to 90 days from now).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `POST /api/v1/api-keys` response (returns raw secret key once).
#[derive(Serialize, Deserialize)]
pub struct CreateApiKeyResponseDto {
    /// API key metadata.
    pub api_key: ApiKeyMetaDto,
    /// Raw API key secret shown once.
    pub key: WireSecretText,
}

impl fmt::Debug for CreateApiKeyResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateApiKeyResponseDto")
            .field("api_key", &self.api_key)
            .field("key", &"[redacted]")
            .finish()
    }
}

/// Role metadata entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDto {
    /// Role UUID.
    pub id: Id,
    /// Role name (`owner`, `admin`, `member`, ...).
    pub name: String,
}

/// `GET /api/v1/roles` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRolesResponseDto {
    /// Tenant roles.
    pub roles: Vec<RoleDto>,
}

/// Member summary entry (`GET /api/v1/members`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberDto {
    /// Membership UUID.
    pub membership_id: Id,
    /// User UUID.
    pub user_id: Id,
    /// User email.
    pub email: String,
    /// Membership status (`invited`, `active`, `suspended`).
    pub status: String,
    /// Assigned role names.
    pub roles: Vec<String>,
}

/// `GET /api/v1/members` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMembersResponseDto {
    /// Tenant members.
    pub members: Vec<MemberDto>,
}

/// `POST /api/v1/members/{user_id}/roles` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignMemberRoleRequestDto {
    /// Role name (`owner`, `admin`, `member`, or custom role).
    pub role: String,
}

// ---------------------------------------------------------------------------
// Vault, Folder, Secret, Payload, Link, Grant, Sync, Audit DTOs
// ---------------------------------------------------------------------------

/// Summary of a vault returned by vault endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDto {
    /// Vault UUID.
    pub id: Id,
    /// Owning tenant UUID.
    pub tenant_id: Id,
    /// Classification (`personal`, `shared`, `service`).
    pub vault_kind: VaultKind,
    /// Owner kind (`tenant`, `user`, `service_account`).
    pub owner_kind: VaultOwnerKind,
    /// Owner UUID.
    pub owner_id: Id,
    /// Unique live slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Encryption mode (`server_sealed` or `client_e2ee_double`).
    pub encryption_mode: EncryptionMode,
    /// Active inner DEK UUID.
    pub current_dek_id: Id,
    /// Active inner DEK epoch.
    pub current_dek_epoch: u32,
    /// Outer server DEK UUID (only on `server` + `client_e2ee_double`).
    pub outer_dek_id: Option<Id>,
    /// Outer server DEK epoch.
    pub outer_dek_epoch: Option<u32>,
    /// Whether DEK rotation is pending.
    pub rekey_required: bool,
    /// Current monotonic sync sequence.
    pub sync_seq: u64,
    /// Minimum retained sync sequence.
    pub min_sync_seq: u64,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Last update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// `GET /api/v1/vaults` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListVaultsResponseDto {
    /// Accessible vaults.
    pub vaults: Vec<VaultDto>,
}

/// Client-supplied initial `VaultDek` slot for `client_e2ee_double` vault creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialKeySlotInputDto {
    /// Slot UUID (optional; generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Authorized principal kind (`user`, `service_account`, `org_escrow`, `recovery`).
    pub principal_kind: crate::types::PrincipalKind,
    /// Authorized principal UUID.
    pub principal_id: Id,
    /// Recipient principal key ID (required for `user`/`service_account`/`org_escrow`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_key_id: Option<Id>,
    /// `VG01` envelope wrapping `WrappedDekBody` (`0x12`).
    pub wrapped_dek: Base64Bytes,
}

/// `POST /api/v1/vaults` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateVaultRequestDto {
    /// Optional vault UUID (generated if omitted; useful when pre-sealing `ClientE2eeDouble` slots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Vault slug (`1..=64` lowercase `[a-z0-9-]`).
    pub slug: String,
    /// Display name (`1..=128` chars).
    pub name: String,
    /// Optional description (`<= 512` chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Vault kind (defaults to `shared` for tenant/admin or `personal` for user).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_kind: Option<VaultKind>,
    /// Owner kind (defaults to `user` for non-admins or `tenant` for admins if shared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_kind: Option<VaultOwnerKind>,
    /// Requested encryption mode (defaults to `server_sealed` when allowed by policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_mode: Option<EncryptionMode>,
    /// Client DEK ID (required when `encryption_mode == client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_id: Option<Id>,
    /// Initial `VaultDek` slots (required when `encryption_mode == client_e2ee_double`).
    #[serde(default)]
    pub initial_slots: Vec<InitialKeySlotInputDto>,
}

/// Folder metadata returned by folder endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDto {
    /// Folder UUID.
    pub id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Parent folder UUID.
    pub parent_id: Option<Id>,
    /// Decrypted name (`server_sealed` or local unlocked). `None` on server `client_e2ee_double`.
    pub name: Option<String>,
    /// Decrypted icon.
    pub icon: Option<String>,
    /// Decrypted notes.
    pub notes: Option<String>,
    /// Raw `VG01` inner `label_cipher` (returned for `client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_cipher: Option<Base64Bytes>,
    /// Inner DEK epoch.
    pub dek_epoch: u32,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Update timestamp (RFC3339).
    pub updated_at: String,
    /// Trash timestamp (RFC3339).
    pub deleted_at: Option<String>,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// `GET /api/v1/vaults/{vault_id}/folders` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListFoldersResponseDto {
    /// Vault folders.
    pub folders: Vec<FolderDto>,
}

/// `POST /api/v1/vaults/{vault_id}/folders` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateFolderRequestDto {
    /// Optional folder ID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Optional parent folder UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<Id>,
    /// Plaintext folder name (required for `server_sealed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional icon identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Optional folder notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Pre-sealed inner `VG01` `FolderLabelBody` envelope (required for `client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_label_cipher: Option<Base64Bytes>,
    /// Inner DEK epoch (defaults to vault `current_dek_epoch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_epoch: Option<u32>,
}

/// Tri-state patch for a folder's `parent_id` in `PUT /api/v1/vaults/{vault_id}/folders/{folder_id}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ParentIdPatch {
    /// Leave `parent_id` unchanged (omitted in JSON).
    #[default]
    Keep,
    /// Set `parent_id` to `Some(id)` (move under folder) or `None` (`null`, move to vault root).
    Set(Option<Id>),
}

impl ParentIdPatch {
    /// Returns `true` when `self` is [`ParentIdPatch::Keep`].
    #[must_use]
    pub const fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}

impl<'de> Deserialize<'de> for ParentIdPatch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<Id>::deserialize(deserializer).map(Self::Set)
    }
}

impl Serialize for ParentIdPatch {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Keep => serializer.serialize_none(),
            Self::Set(opt) => opt.serialize(serializer),
        }
    }
}

/// Per-descendant item path/metadata update inside [`UpdateFolderRequestDto`]
/// (`client_e2ee_double` mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFolderCascadeItemDto {
    /// Target secret UUID.
    pub secret_id: Id,
    /// Updated canonical path after folder move/rename.
    pub new_path: String,
    /// Pre-sealed inner `VG01` `SecretMetadataBody` envelope.
    pub inner_metadata_cipher: Base64Bytes,
    /// Expected `vault_secrets.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
}

/// `PUT /api/v1/vaults/{vault_id}/folders/{folder_id}` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFolderRequestDto {
    /// Expected `vault_folder.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Optional parent folder patch (omitted = keep, `null` = move to root, UUID = move under parent).
    #[serde(default, skip_serializing_if = "ParentIdPatch::is_keep")]
    pub parent_id: ParentIdPatch,
    /// Updated folder name (`server_sealed` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Updated non-secret folder icon ID (`server_sealed` or `client_e2ee_double` mode; empty string clears icon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Updated folder notes (`server_sealed` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Pre-sealed inner `VG01` `FolderLabelBody` envelope (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_label_cipher: Option<Base64Bytes>,
    /// Pre-sealed descendant item path/metadata updates (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub descendant_items: Vec<UpdateFolderCascadeItemDto>,
}

/// Non-secret key metadata (`vault_key_meta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetaDto {
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Specific unified key kind (`rsa-2048`, `ed25519`, `symmetric-256`, ...), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm label.
    pub algorithm: String,
    /// Lowercase 64-hex SHA-256 fingerprint.
    pub fingerprint: String,
    /// Optional public key blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_blob: Option<Base64Bytes>,
    /// Optional non-secret comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Revocation timestamp (RFC3339), if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// Key metadata row version (required for `POST .../revoke`).
    #[serde(default)]
    pub row_version: u64,
}

/// Non-secret certificate metadata (`vault_cert_meta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertMetaDto {
    /// Certificate encoding.
    pub encoding: CertEncoding,
    /// Lowercase 64-hex SHA-256 fingerprint.
    pub fingerprint: String,
    /// Certificate subject.
    pub subject: String,
    /// Certificate issuer.
    pub issuer: String,
    /// Certificate serial.
    pub serial: String,
    /// Validity start (RFC3339).
    pub not_before: String,
    /// Validity end (RFC3339).
    pub not_after: String,
}

/// Caller input for certificate metadata on item creation/update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertMetaInputDto {
    /// Certificate encoding (optional when `CertificatePayloadDto` is supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<CertEncoding>,
    /// Optional fingerprint override (64 lowercase hex; computed from leaf if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Certificate subject (`<= 512` bytes).
    pub subject: String,
    /// Certificate issuer (`<= 512` bytes).
    pub issuer: String,
    /// Certificate serial (`1..=128` bytes).
    pub serial: String,
    /// Validity start (RFC3339).
    pub not_before: String,
    /// Validity end (RFC3339).
    pub not_after: String,
}

/// Blind login origin HMAC entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginIndexInputDto {
    /// DEK epoch under which `origin_hmac` was derived.
    pub dek_epoch: u32,
    /// Match kind (`origin` or `etld1`).
    pub match_kind: LoginMatchKind,
    /// 32-byte HMAC digest (base64).
    pub origin_hmac: Base64Bytes,
}

/// Directional link DTO (`vault_secret_links`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretLinkDto {
    /// Relationship kind.
    pub link_kind: SecretLinkKind,
    /// Source secret UUID.
    pub source_id: Id,
    /// Source secret kind.
    pub source_kind: VaultSecretKind,
    /// Target secret UUID.
    pub target_id: Id,
    /// Target secret kind.
    pub target_kind: VaultSecretKind,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
}

impl SecretLinkDto {
    /// Canonical composite identifier `<link_kind>:<source_id>:<target_id>` for `DELETE .../links/{link_id}`.
    #[must_use]
    pub fn composite_id(&self) -> String {
        format!(
            "{}:{}:{}",
            self.link_kind.as_str(),
            self.source_id,
            self.target_id
        )
    }
}

/// Secret metadata projection (NEVER carries secret payload plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSummaryDto {
    /// Secret UUID.
    pub id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Optional parent folder UUID.
    pub folder_id: Option<Id>,
    /// Secret kind.
    pub secret_kind: VaultSecretKind,
    /// Key usage classification (populated for `secret_kind == key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_usage: Option<KeyUsage>,
    /// Concrete key algorithm kind (populated for `secret_kind == key` when known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_kind: Option<KeyKind>,
    /// Validated hierarchical path.
    pub path: String,
    /// Title (`None` in `client_e2ee_double`).
    pub title: Option<String>,
    /// Tags decrypted from `metadata_cipher` (`server_sealed` / local only).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Summary decrypted from `metadata_cipher` (`server_sealed` / local only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Raw inner `VG01` `metadata_cipher` (returned for `client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_cipher: Option<Base64Bytes>,
    /// Active version UUID.
    pub current_version_id: Option<Id>,
    /// Active version number.
    pub current_version_num: u64,
    /// Inner DEK epoch.
    pub dek_epoch: u32,
    /// Whether secret is disabled.
    pub disabled: bool,
    /// Optional expiry timestamp (RFC3339).
    pub expires_at: Option<String>,
    /// Soft-delete timestamp (RFC3339).
    pub deleted_at: Option<String>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// Detailed metadata response for typed `GET /api/v1/vaults/{vault_id}/{kind}/{name_or_id}` (NEVER plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDetailDto {
    /// Secret header metadata.
    pub secret: SecretSummaryDto,
    /// Optional field names manifest (`server_sealed` KV secrets only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_manifest: Option<Vec<String>>,
    /// Key metadata when `secret_kind == key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_meta: Option<KeyMetaDto>,
    /// Certificate metadata when `secret_kind == certificate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_meta: Option<CertMetaDto>,
    /// Links involving this secret.
    #[serde(default)]
    pub links: Vec<SecretLinkDto>,
}

/// `GET /api/v1/vaults/{vault_id}/items` (generic cross-kind list) and typed list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListItemsResponseDto {
    /// Matching entries (metadata only).
    pub items: Vec<SecretSummaryDto>,
}

/// Non-ciphertext version history entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersionMetaDto {
    /// Version UUID.
    pub id: Id,
    /// Secret UUID.
    pub secret_id: Id,
    /// Version number (`>= 1`).
    pub version_num: u64,
    /// Inner DEK UUID.
    pub dek_id: Id,
    /// Inner DEK epoch.
    pub dek_epoch: u32,
    /// Optional KV field manifest (`server_sealed` secrets only).
    pub field_manifest: Option<Vec<String>>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
}

/// `GET /api/v1/vaults/{vault_id}/{kind}/{name_or_id}/versions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSecretVersionsResponseDto {
    /// Version history entries, newest first.
    pub versions: Vec<SecretVersionMetaDto>,
}

/// Named KV secret field DTO.
#[derive(Serialize, Deserialize)]
pub struct SecretFieldDto {
    /// Field name (`1..=128` bytes).
    pub name: String,
    /// Secret field value.
    pub value: WireSecretBytes,
}

impl fmt::Debug for SecretFieldDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretFieldDto")
            .field("name", &"[redacted]")
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Secret body DTO (`0x01`, or `v2`/`v3` extended with `urls`/`notes`/`custom_fields`).
#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SecretPayloadDto {
    /// Opaque secret bytes.
    Opaque {
        /// Secret bytes.
        value: WireSecretBytes,
        /// Optional associated URLs (`0..=32`).
        #[serde(default)]
        urls: Vec<WireSecretText>,
        /// Optional UTF-8 notes.
        #[serde(default)]
        notes: WireSecretText,
        /// Optional custom fields (`0..=32`).
        #[serde(default)]
        custom_fields: Vec<CustomFieldDto>,
    },
    /// Named KV fields.
    KvFields {
        /// Named fields.
        fields: Vec<SecretFieldDto>,
        /// Optional associated URLs (`0..=32`).
        #[serde(default)]
        urls: Vec<WireSecretText>,
        /// Optional UTF-8 notes.
        #[serde(default)]
        notes: WireSecretText,
        /// Optional custom fields (`0..=32`).
        #[serde(default)]
        custom_fields: Vec<CustomFieldDto>,
    },
}

impl fmt::Debug for SecretPayloadDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Opaque {
                urls,
                custom_fields,
                ..
            } => f
                .debug_struct("SecretPayloadDto::Opaque")
                .field("value", &"[redacted]")
                .field("url_count", &urls.len())
                .field("notes", &"[redacted]")
                .field("custom_count", &custom_fields.len())
                .finish(),
            Self::KvFields {
                fields,
                urls,
                custom_fields,
                ..
            } => f
                .debug_struct("SecretPayloadDto::KvFields")
                .field("count", &fields.len())
                .field("url_count", &urls.len())
                .field("notes", &"[redacted]")
                .field("custom_count", &custom_fields.len())
                .finish(),
        }
    }
}

/// TOTP hash algorithm DTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotpAlgDto {
    /// HMAC-SHA1.
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

/// TOTP config DTO.
#[derive(Serialize, Deserialize)]
pub struct TotpConfigDto {
    /// Hash algorithm.
    pub alg: TotpAlgDto,
    /// Code digits (`6` or `8`).
    pub digits: u8,
    /// Step period in seconds (`15..=300`).
    pub period_secs: u16,
    /// Raw TOTP secret bytes.
    pub secret: WireSecretBytes,
}

impl fmt::Debug for TotpConfigDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfigDto")
            .field("alg", &self.alg)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// HOTP config DTO.
#[derive(Serialize, Deserialize)]
pub struct HotpConfigDto {
    /// Hash algorithm.
    pub alg: TotpAlgDto,
    /// Code digits (`6` or `8`).
    pub digits: u8,
    /// Counter value.
    pub counter: u64,
    /// Raw HOTP secret bytes.
    pub secret: WireSecretBytes,
}

impl fmt::Debug for HotpConfigDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HotpConfigDto")
            .field("alg", &self.alg)
            .field("digits", &self.digits)
            .field("counter", &self.counter)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// Custom field display hint DTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKindDto {
    /// Plaintext display hint.
    Text,
    /// Hidden/masked display hint.
    Hidden,
}

/// Custom field DTO.
#[derive(Serialize, Deserialize)]
pub struct CustomFieldDto {
    /// Field name.
    pub name: String,
    /// Display hint.
    pub kind: CustomFieldKindDto,
    /// Field value.
    pub value: WireSecretBytes,
}

impl fmt::Debug for CustomFieldDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomFieldDto")
            .field("name", &"[redacted]")
            .field("kind", &self.kind)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Login payload DTO (`0x02`).
#[derive(Serialize, Deserialize)]
pub struct LoginPayloadDto {
    /// Non-empty username.
    pub username: WireSecretText,
    /// Password.
    pub password: WireSecretText,
    /// Optional TOTP config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpConfigDto>,
    /// Optional HOTP config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotp: Option<HotpConfigDto>,
    /// Associated URLs.
    #[serde(default)]
    pub urls: Vec<WireSecretText>,
    /// Recovery codes.
    #[serde(default)]
    pub recovery_codes: Vec<WireSecretBytes>,
    /// Custom fields.
    #[serde(default)]
    pub custom_fields: Vec<CustomFieldDto>,
    /// Notes.
    #[serde(default)]
    pub notes: WireSecretText,
}

impl fmt::Debug for LoginPayloadDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginPayloadDto")
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .field("has_totp", &self.totp.is_some())
            .field("has_hotp", &self.hotp.is_some())
            .field("url_count", &self.urls.len())
            .finish_non_exhaustive()
    }
}

/// Certificate payload DTO (`0x03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePayloadDto {
    /// Wire/text encoding.
    pub encoding: CertEncoding,
    /// Leaf certificate bytes.
    pub leaf: Base64Bytes,
    /// Intermediate/root chain entries.
    #[serde(default)]
    pub chain: Vec<Base64Bytes>,
}

/// SSH key algorithm DTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyAlgDto {
    /// `ssh-ed25519`.
    Ed25519,
    /// `ecdsa-sha2-nistp256`.
    EcdsaNistP256,
    /// `ssh-rsa`.
    Rsa,
}

/// Parsed SSH private key components DTO.
#[derive(Serialize, Deserialize)]
#[serde(tag = "alg", rename_all = "snake_case")]
pub enum SshPrivateKeyDto {
    /// 32-byte Ed25519 seed.
    Ed25519 {
        /// 32-byte seed.
        seed: WireKeyBytes,
    },
    /// 32-byte NIST P-256 scalar.
    EcdsaNistP256 {
        /// 32-byte scalar.
        scalar: WireKeyBytes,
    },
    /// RSA private parameters (`e`, `p`, `q` big-endian).
    Rsa {
        /// Public exponent.
        e_be: WireSecretBytes,
        /// Prime `p`.
        p_be: WireSecretBytes,
        /// Prime `q`.
        q_be: WireSecretBytes,
    },
}

impl fmt::Debug for SshPrivateKeyDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519 { .. } => f.write_str("SshPrivateKeyDto::Ed25519([redacted])"),
            Self::EcdsaNistP256 { .. } => {
                f.write_str("SshPrivateKeyDto::EcdsaNistP256([redacted])")
            }
            Self::Rsa { .. } => f.write_str("SshPrivateKeyDto::Rsa([redacted])"),
        }
    }
}

/// Key material format DTO.
#[derive(Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum KeyFormatDto {
    /// Generic raw key bytes (forbidden for `KeyUsage::Ssh`).
    GenericRaw {
        /// Raw key bytes.
        bytes: WireSecretBytes,
    },
    /// Parsed SSH key components (mandatory for `KeyUsage::Ssh` in legacy v1/v2).
    SshParsed {
        /// SSH algorithm.
        alg: SshKeyAlgDto,
        /// Wire-format SSH public key blob.
        pub_blob: Base64Bytes,
        /// Key comment.
        #[serde(default)]
        comment: String,
        /// Private components (present when `visibility == private`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private: Option<SshPrivateKeyDto>,
    },
    /// Unified explicit public + private key material (`body_format = 0x03`).
    Unified {
        /// Concrete key algorithm and bit-width.
        key_kind: KeyKind,
        /// Optional canonical public key bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_key: Option<Base64Bytes>,
        /// Optional canonical private/symmetric key bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key: Option<WireSecretBytes>,
        /// Key comment.
        #[serde(default)]
        comment: String,
    },
}

impl fmt::Debug for KeyFormatDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GenericRaw { .. } => f.write_str("KeyFormatDto::GenericRaw([redacted])"),
            Self::SshParsed {
                alg,
                pub_blob,
                private,
                ..
            } => f
                .debug_struct("KeyFormatDto::SshParsed")
                .field("alg", alg)
                .field("pub_blob_len", &pub_blob.0.len())
                .field("has_private", &private.is_some())
                .finish(),
            Self::Unified {
                key_kind,
                public_key,
                private_key,
                ..
            } => f
                .debug_struct("KeyFormatDto::Unified")
                .field("key_kind", key_kind)
                .field("public_key_len", &public_key.as_ref().map(|b| b.0.len()))
                .field("private_key", &"[redacted]")
                .field("has_private", &private_key.is_some())
                .finish(),
        }
    }
}

/// Key payload DTO (`0x04`).
#[derive(Serialize, Deserialize)]
pub struct KeyPayloadDto {
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Public or private visibility.
    pub visibility: KeyVisibility,
    /// Algorithm label (`1..=64` chars).
    pub algorithm: String,
    /// Key format and material.
    pub body: KeyFormatDto,
}

impl fmt::Debug for KeyPayloadDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPayloadDto")
            .field("key_usage", &self.key_usage)
            .field("visibility", &self.visibility)
            .field("algorithm", &self.algorithm)
            .field("body", &"[redacted]")
            .finish()
    }
}

/// Note payload DTO (`0x05`).
#[derive(Serialize, Deserialize)]
pub struct NotePayloadDto {
    /// Note UTF-8 body.
    pub body: WireSecretText,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<WireSecretText>,
    /// Custom fields.
    #[serde(default)]
    pub custom_fields: Vec<CustomFieldDto>,
}

impl fmt::Debug for NotePayloadDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotePayloadDto")
            .field("body", &"[redacted]")
            .field("tag_count", &self.tags.len())
            .field("custom_count", &self.custom_fields.len())
            .finish()
    }
}

/// Tagged union of all 5 domain vault payload DTOs.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VaultPayloadDto {
    /// Secret (`0x01`).
    Secret(SecretPayloadDto),
    /// Login (`0x02`).
    Login(LoginPayloadDto),
    /// Certificate (`0x03`).
    Certificate(CertificatePayloadDto),
    /// Key (`0x04`).
    Key(KeyPayloadDto),
    /// Note (`0x05`).
    Note(NotePayloadDto),
}

impl fmt::Debug for VaultPayloadDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secret(b) => f.debug_tuple("VaultPayloadDto::Secret").field(b).finish(),
            Self::Login(b) => f.debug_tuple("VaultPayloadDto::Login").field(b).finish(),
            Self::Certificate(b) => f
                .debug_tuple("VaultPayloadDto::Certificate")
                .field(b)
                .finish(),
            Self::Key(b) => f.debug_tuple("VaultPayloadDto::Key").field(b).finish(),
            Self::Note(b) => f.debug_tuple("VaultPayloadDto::Note").field(b).finish(),
        }
    }
}

impl VaultPayloadDto {
    /// Corresponding [`VaultSecretKind`].
    #[must_use]
    pub const fn secret_kind(&self) -> VaultSecretKind {
        match self {
            Self::Secret(_) => VaultSecretKind::Secret,
            Self::Login(_) => VaultSecretKind::Login,
            Self::Certificate(_) => VaultSecretKind::Certificate,
            Self::Key(_) => VaultSecretKind::Key,
            Self::Note(_) => VaultSecretKind::Note,
        }
    }

    /// Convert to domain [`Payload`] for binary `PayloadCodec` encoding.
    ///
    /// # Errors
    /// Returns [`CodecError::Refused`] if UTF-8 or structural invariants fail.
    #[allow(clippy::too_many_lines)]
    pub fn into_payload(self) -> Result<Payload, CodecError> {
        match self {
            Self::Secret(s) => {
                let (secret_body, urls, notes, custom_fields) = match s {
                    SecretPayloadDto::Opaque {
                        value,
                        urls,
                        notes,
                        custom_fields,
                    } => (
                        SecretBody::Opaque(value.into_inner()),
                        urls,
                        notes,
                        custom_fields,
                    ),
                    SecretPayloadDto::KvFields {
                        fields,
                        urls,
                        notes,
                        custom_fields,
                    } => (
                        SecretBody::KvFields(
                            fields
                                .into_iter()
                                .map(|f| SecretField {
                                    name: f.name,
                                    value: f.value.into_inner(),
                                })
                                .collect(),
                        ),
                        urls,
                        notes,
                        custom_fields,
                    ),
                };
                if urls.is_empty() && notes.as_secret().is_empty() && custom_fields.is_empty() {
                    Ok(Payload::Secret(secret_body))
                } else {
                    Ok(Payload::Extended {
                        inner: Box::new(Payload::Secret(secret_body)),
                        custom_fields: convert_custom_fields_in(custom_fields),
                        hotp: None,
                        urls: urls.into_iter().map(WireSecretText::into_inner).collect(),
                        notes: SecretBytes::from_slice(notes.as_secret().as_bytes()),
                    })
                }
            }
            Self::Login(l) => {
                if l.username.as_secret().as_str().trim().is_empty()
                    || l.username.as_secret().len() > 1024
                {
                    return Err(CodecError::Refused);
                }
                let hotp_cfg = l.hotp.map(|h| HotpConfig {
                    alg: match h.alg {
                        TotpAlgDto::Sha1 => TotpAlg::Sha1,
                        TotpAlgDto::Sha256 => TotpAlg::Sha256,
                        TotpAlgDto::Sha512 => TotpAlg::Sha512,
                    },
                    digits: h.digits,
                    counter: h.counter,
                    secret: h.secret.into_inner(),
                });
                let login_body = LoginBody {
                    username: SecretBytes::from_slice(l.username.as_secret().as_bytes()),
                    password: SecretBytes::from_slice(l.password.as_secret().as_bytes()),
                    totp: l.totp.map(|t| TotpConfig {
                        alg: match t.alg {
                            TotpAlgDto::Sha1 => TotpAlg::Sha1,
                            TotpAlgDto::Sha256 => TotpAlg::Sha256,
                            TotpAlgDto::Sha512 => TotpAlg::Sha512,
                        },
                        digits: t.digits,
                        period_secs: t.period_secs,
                        secret: t.secret.into_inner(),
                    }),
                    urls: l.urls.into_iter().map(WireSecretText::into_inner).collect(),
                    recovery_codes: l
                        .recovery_codes
                        .into_iter()
                        .map(WireSecretBytes::into_inner)
                        .collect(),
                    custom_fields: convert_custom_fields_in(l.custom_fields),
                    notes: SecretBytes::from_slice(l.notes.as_secret().as_bytes()),
                };
                if let Some(hotp) = hotp_cfg {
                    Ok(Payload::Extended {
                        inner: Box::new(Payload::Login(login_body)),
                        custom_fields: Vec::new(),
                        hotp: Some(hotp),
                        urls: Vec::new(),
                        notes: SecretBytes::new(Vec::new()),
                    })
                } else {
                    Ok(Payload::Login(login_body))
                }
            }
            Self::Certificate(c) => Ok(Payload::Certificate(CertificateBody {
                encoding: c.encoding,
                leaf: c.leaf.0,
                chain: c.chain.into_iter().map(|b| b.0).collect(),
            })),
            Self::Key(k) => Ok(Payload::Key(KeyBody {
                key_usage: k.key_usage,
                visibility: k.visibility,
                algorithm: k.algorithm,
                format: match k.body {
                    KeyFormatDto::GenericRaw { bytes } => {
                        KeyBodyFormat::GenericRaw(bytes.into_inner())
                    }
                    KeyFormatDto::SshParsed {
                        alg,
                        pub_blob,
                        comment,
                        private,
                    } => KeyBodyFormat::SshParsed {
                        alg: match alg {
                            SshKeyAlgDto::Ed25519 => SshKeyAlg::Ed25519,
                            SshKeyAlgDto::EcdsaNistP256 => SshKeyAlg::EcdsaNistP256,
                            SshKeyAlgDto::Rsa => SshKeyAlg::Rsa,
                        },
                        pub_blob: pub_blob.0,
                        comment,
                        private: private.map(|p| match p {
                            SshPrivateKeyDto::Ed25519 { seed } => SshPrivateKey::Ed25519 {
                                seed: seed.into_inner(),
                            },
                            SshPrivateKeyDto::EcdsaNistP256 { scalar } => {
                                SshPrivateKey::EcdsaNistP256 {
                                    scalar: scalar.into_inner(),
                                }
                            }
                            SshPrivateKeyDto::Rsa { e_be, p_be, q_be } => SshPrivateKey::Rsa {
                                e_be: e_be.into_inner(),
                                p_be: p_be.into_inner(),
                                q_be: q_be.into_inner(),
                            },
                        }),
                    },
                    KeyFormatDto::Unified {
                        key_kind,
                        public_key,
                        private_key,
                        comment,
                    } => KeyBodyFormat::Unified(UnifiedKeyMaterial {
                        key_kind,
                        public_key: public_key.map(|b| b.0),
                        private_key: private_key.map(WireSecretBytes::into_inner),
                        comment,
                    }),
                },
            })),
            Self::Note(n) => Ok(Payload::Note(NoteBody {
                body: SecretBytes::from_slice(n.body.as_secret().as_bytes()),
                tags: n.tags.into_iter().map(WireSecretText::into_inner).collect(),
                custom_fields: convert_custom_fields_in(n.custom_fields),
            })),
        }
    }

    /// Convert a decoded domain [`Payload`] into a [`VaultPayloadDto`].
    ///
    /// # Errors
    /// Returns [`CodecError::Refused`] if text fields are invalid UTF-8 or payload is an internal
    /// metadata/wrapping profile.
    #[allow(clippy::too_many_lines)]
    pub fn from_payload(payload: Payload) -> Result<Self, CodecError> {
        match payload {
            Payload::Secret(s) => Ok(Self::Secret(secret_body_to_dto(
                s,
                Vec::new(),
                WireSecretText::default(),
                Vec::new(),
            ))),
            Payload::Login(l) => Ok(Self::Login(login_body_to_dto(l, None)?)),
            Payload::Certificate(c) => Ok(Self::Certificate(CertificatePayloadDto {
                encoding: c.encoding,
                leaf: Base64Bytes(c.leaf),
                chain: c.chain.into_iter().map(Base64Bytes).collect(),
            })),
            Payload::Key(k) => Ok(Self::Key(KeyPayloadDto {
                key_usage: k.key_usage,
                visibility: k.visibility,
                algorithm: k.algorithm,
                body: match k.format {
                    KeyBodyFormat::GenericRaw(bytes) => KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(bytes),
                    },
                    KeyBodyFormat::SshParsed {
                        alg,
                        pub_blob,
                        comment,
                        private,
                    } => KeyFormatDto::SshParsed {
                        alg: match alg {
                            SshKeyAlg::Ed25519 => SshKeyAlgDto::Ed25519,
                            SshKeyAlg::EcdsaNistP256 => SshKeyAlgDto::EcdsaNistP256,
                            SshKeyAlg::Rsa => SshKeyAlgDto::Rsa,
                        },
                        pub_blob: Base64Bytes(pub_blob),
                        comment,
                        private: private.map(|p| match p {
                            SshPrivateKey::Ed25519 { seed } => SshPrivateKeyDto::Ed25519 {
                                seed: WireKeyBytes::new(seed),
                            },
                            SshPrivateKey::EcdsaNistP256 { scalar } => {
                                SshPrivateKeyDto::EcdsaNistP256 {
                                    scalar: WireKeyBytes::new(scalar),
                                }
                            }
                            SshPrivateKey::Rsa { e_be, p_be, q_be } => SshPrivateKeyDto::Rsa {
                                e_be: WireSecretBytes::new(e_be),
                                p_be: WireSecretBytes::new(p_be),
                                q_be: WireSecretBytes::new(q_be),
                            },
                        }),
                    },
                    KeyBodyFormat::Unified(u) => KeyFormatDto::Unified {
                        key_kind: u.key_kind,
                        public_key: u.public_key.map(Base64Bytes),
                        private_key: u.private_key.map(WireSecretBytes::new),
                        comment: u.comment,
                    },
                },
            })),
            Payload::Note(n) => Ok(Self::Note(NotePayloadDto {
                body: WireSecretText::new(
                    SecretText::from_utf8(n.body.expose()).map_err(|_| CodecError::Refused)?,
                ),
                tags: n.tags.into_iter().map(WireSecretText::new).collect(),
                custom_fields: convert_custom_fields_out(n.custom_fields),
            })),
            Payload::Extended {
                inner,
                custom_fields,
                hotp,
                urls,
                notes,
            } => match *inner {
                Payload::Secret(s) => {
                    if hotp.is_some() {
                        return Err(CodecError::Refused);
                    }
                    let notes_dto = WireSecretText::new(
                        SecretText::from_utf8(notes.expose()).map_err(|_| CodecError::Refused)?,
                    );
                    Ok(Self::Secret(secret_body_to_dto(
                        s,
                        urls.into_iter().map(WireSecretText::new).collect(),
                        notes_dto,
                        convert_custom_fields_out(custom_fields),
                    )))
                }
                Payload::Login(l) => {
                    if !custom_fields.is_empty() || !urls.is_empty() || !notes.is_empty() {
                        return Err(CodecError::Refused);
                    }
                    Ok(Self::Login(login_body_to_dto(l, hotp)?))
                }
                other @ (Payload::Certificate(_) | Payload::Key(_)) => {
                    if !custom_fields.is_empty()
                        || hotp.is_some()
                        || !urls.is_empty()
                        || !notes.is_empty()
                    {
                        return Err(CodecError::Refused);
                    }
                    Self::from_payload(other)
                }
                _ => Err(CodecError::UnsupportedVersionOrTag),
            },
            Payload::SecretMetadata(_)
            | Payload::FolderLabel(_)
            | Payload::WrappedDek(_)
            | Payload::PrincipalKeyBackup(_)
            | Payload::WrappedLocalMk(_)
            | Payload::Passkey(_)
            | Payload::AttachmentMeta(_) => Err(CodecError::UnsupportedVersionOrTag),
        }
    }
}

fn secret_body_to_dto(
    s: SecretBody,
    urls: Vec<WireSecretText>,
    notes: WireSecretText,
    custom_fields: Vec<CustomFieldDto>,
) -> SecretPayloadDto {
    match s {
        SecretBody::Opaque(bytes) => SecretPayloadDto::Opaque {
            value: WireSecretBytes::new(bytes),
            urls,
            notes,
            custom_fields,
        },
        SecretBody::KvFields(fields) => SecretPayloadDto::KvFields {
            fields: fields
                .into_iter()
                .map(|f| SecretFieldDto {
                    name: f.name,
                    value: WireSecretBytes::new(f.value),
                })
                .collect(),
            urls,
            notes,
            custom_fields,
        },
    }
}

fn login_body_to_dto(
    l: LoginBody,
    hotp: Option<HotpConfig>,
) -> Result<LoginPayloadDto, CodecError> {
    Ok(LoginPayloadDto {
        username: WireSecretText::new(
            SecretText::from_utf8(l.username.expose()).map_err(|_| CodecError::Refused)?,
        ),
        password: WireSecretText::new(
            SecretText::from_utf8(l.password.expose()).map_err(|_| CodecError::Refused)?,
        ),
        totp: l.totp.map(|t| TotpConfigDto {
            alg: match t.alg {
                TotpAlg::Sha1 => TotpAlgDto::Sha1,
                TotpAlg::Sha256 => TotpAlgDto::Sha256,
                TotpAlg::Sha512 => TotpAlgDto::Sha512,
            },
            digits: t.digits,
            period_secs: t.period_secs,
            secret: WireSecretBytes::new(t.secret),
        }),
        hotp: hotp.map(|h| HotpConfigDto {
            alg: match h.alg {
                TotpAlg::Sha1 => TotpAlgDto::Sha1,
                TotpAlg::Sha256 => TotpAlgDto::Sha256,
                TotpAlg::Sha512 => TotpAlgDto::Sha512,
            },
            digits: h.digits,
            counter: h.counter,
            secret: WireSecretBytes::new(h.secret),
        }),
        urls: l.urls.into_iter().map(WireSecretText::new).collect(),
        recovery_codes: l
            .recovery_codes
            .into_iter()
            .map(WireSecretBytes::new)
            .collect(),
        custom_fields: convert_custom_fields_out(l.custom_fields),
        notes: WireSecretText::new(
            SecretText::from_utf8(l.notes.expose()).map_err(|_| CodecError::Refused)?,
        ),
    })
}

fn convert_custom_fields_in(fields: Vec<CustomFieldDto>) -> Vec<CustomField> {
    fields
        .into_iter()
        .map(|f| CustomField {
            name: f.name,
            kind: match f.kind {
                CustomFieldKindDto::Text => CustomFieldKind::Text,
                CustomFieldKindDto::Hidden => CustomFieldKind::Hidden,
            },
            value: f.value.into_inner(),
        })
        .collect()
}

fn convert_custom_fields_out(fields: Vec<CustomField>) -> Vec<CustomFieldDto> {
    fields
        .into_iter()
        .map(|f| CustomFieldDto {
            name: f.name,
            kind: match f.kind {
                CustomFieldKind::Text => CustomFieldKindDto::Text,
                CustomFieldKind::Hidden => CustomFieldKindDto::Hidden,
            },
            value: WireSecretBytes::new(f.value),
        })
        .collect()
}

/// Optional key metadata supplied when creating/updating a `Key` item in `client_e2ee_double`
/// (or overriding generic key metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetaInputDto {
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Optional specific unified key kind (`rsa-2048`, `ed25519`, `symmetric-256`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm label.
    pub algorithm: String,
    /// Lowercase 64-hex SHA-256 fingerprint.
    pub fingerprint: String,
    /// Optional public blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_blob: Option<Base64Bytes>,
    /// Optional comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// `POST /api/v1/vaults/{vault_id}/{kind}` request.
#[derive(Serialize, Deserialize)]
pub struct CreateSecretRequestDto {
    /// Optional secret UUID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Optional version UUID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<Id>,
    /// Secret kind.
    pub secret_kind: VaultSecretKind,
    /// Validated hierarchical secret path.
    pub path: String,
    /// Optional parent folder UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<Id>,
    /// Optional plaintext title (`server_sealed` / local only; forbidden in `client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional metadata tags (`server_sealed` / local only).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional metadata summary (`server_sealed` / local only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Whether secret starts disabled.
    #[serde(default)]
    pub disabled: bool,
    /// Optional expiry timestamp (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Plaintext payload DTO (`server_sealed` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<VaultPayloadDto>,
    /// Pre-sealed inner `VG01` secret payload envelope (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_ciphertext: Option<Base64Bytes>,
    /// Pre-sealed inner `VG01` `SecretMetadataBody` envelope (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_metadata_cipher: Option<Base64Bytes>,
    /// Inner DEK UUID (`client_e2ee_double` mode; defaults to vault `current_dek_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_id: Option<Id>,
    /// Inner DEK epoch (`client_e2ee_double` mode; defaults to vault `current_dek_epoch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_epoch: Option<u32>,
    /// Key metadata (required for `Key` in `client_e2ee_double`, optional override otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_meta: Option<KeyMetaInputDto>,
    /// Certificate metadata (required for `Certificate` entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_meta: Option<CertMetaInputDto>,
    /// Optional blind origin HMAC rows for `Login` entries.
    #[serde(default)]
    pub login_index: Vec<LoginIndexInputDto>,
}

impl fmt::Debug for CreateSecretRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSecretRequestDto")
            .field("secret_kind", &self.secret_kind)
            .field("path", &self.path)
            .field("folder_id", &self.folder_id)
            .field("has_payload", &self.payload.is_some())
            .field("has_inner_ciphertext", &self.inner_ciphertext.is_some())
            .finish_non_exhaustive()
    }
}

/// `PUT /api/v1/vaults/{vault_id}/{kind}/{name_or_id}` request.
#[derive(Serialize, Deserialize)]
pub struct UpdateSecretRequestDto {
    /// Expected `vault_secrets.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Optional new version UUID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<Id>,
    /// Updated path.
    pub path: String,
    /// Updated parent folder UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<Id>,
    /// Updated plaintext title (`server_sealed` / local only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Updated metadata tags (`server_sealed` / local only).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Updated metadata summary (`server_sealed` / local only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Plaintext payload DTO (`server_sealed` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<VaultPayloadDto>,
    /// Pre-sealed inner `VG01` payload envelope (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_ciphertext: Option<Base64Bytes>,
    /// Pre-sealed inner `VG01` metadata envelope (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_metadata_cipher: Option<Base64Bytes>,
    /// Inner DEK UUID (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_id: Option<Id>,
    /// Inner DEK epoch (`client_e2ee_double` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_epoch: Option<u32>,
    /// Optional key metadata update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_meta: Option<KeyMetaInputDto>,
    /// Optional certificate metadata update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_meta: Option<CertMetaInputDto>,
    /// Replacement blind origin HMAC rows (`Login`).
    #[serde(default)]
    pub login_index: Vec<LoginIndexInputDto>,
}

impl fmt::Debug for UpdateSecretRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateSecretRequestDto")
            .field("expected_row_version", &self.expected_row_version)
            .field("path", &self.path)
            .field("has_payload", &self.payload.is_some())
            .field("has_inner_ciphertext", &self.inner_ciphertext.is_some())
            .finish_non_exhaustive()
    }
}

/// Optional request body for `POST /api/v1/vaults/{vault_id}/{kind}/{name_or_id}/reveal`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealSecretRequestDto {
    /// Optional specific version number (defaults to current version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_num: Option<u64>,
}

/// Response from `POST /api/v1/vaults/{vault_id}/{kind}/{name_or_id}/reveal`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "encryption_mode", rename_all = "snake_case")]
pub enum RevealSecretResponseDto {
    /// Server-sealed secret decrypted to domain payload DTO.
    ServerSealed {
        /// Secret UUID.
        secret_id: Id,
        /// Revealed version UUID.
        version_id: Id,
        /// Revealed version number.
        version_num: u64,
        /// Decrypted domain payload.
        payload: VaultPayloadDto,
    },
    /// Client E2EE secret with outer layer unwrapped, returning inner `VG01` envelope.
    ClientE2eeDouble {
        /// Secret UUID.
        secret_id: Id,
        /// Revealed version UUID.
        version_id: Id,
        /// Revealed version number.
        version_num: u64,
        /// Secret kind.
        secret_kind: VaultSecretKind,
        /// Inner DEK UUID.
        dek_id: Id,
        /// Inner DEK epoch.
        dek_epoch: u32,
        /// Outer-unwrapped inner `VG01` envelope bytes.
        inner_ciphertext: Base64Bytes,
    },
}

impl fmt::Debug for RevealSecretResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServerSealed {
                secret_id,
                version_num,
                ..
            } => f
                .debug_struct("RevealSecretResponseDto::ServerSealed")
                .field("secret_id", secret_id)
                .field("version_num", version_num)
                .field("payload", &"[redacted]")
                .finish(),
            Self::ClientE2eeDouble {
                secret_id,
                version_num,
                dek_id,
                dek_epoch,
                ..
            } => f
                .debug_struct("RevealSecretResponseDto::ClientE2eeDouble")
                .field("secret_id", secret_id)
                .field("version_num", version_num)
                .field("dek_id", dek_id)
                .field("dek_epoch", dek_epoch)
                .finish(),
        }
    }
}

/// Request carrying expected `row_version` for trash/restore/purge/revoke actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowVersionRequestDto {
    /// Expected `row_version` for optimistic concurrency.
    pub expected_row_version: u64,
}

/// Sync sequence response returned by mutating vault endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSeqResponseDto {
    /// New per-vault `sync_seq`.
    pub sync_seq: u64,
}

/// `POST /api/v1/vaults/{vault_id}/links` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSecretLinkRequestDto {
    /// Link kind (`cert_key`, `login_ssh_key`, `rotates_with`).
    pub link_kind: SecretLinkKind,
    /// Source secret UUID.
    pub source_id: Id,
    /// Source secret kind.
    pub source_kind: VaultSecretKind,
    /// Target secret UUID.
    pub target_id: Id,
    /// Target secret kind.
    pub target_kind: VaultSecretKind,
}

/// `GET /api/v1/vaults/{vault_id}/links` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListLinksResponseDto {
    /// Secret links.
    pub links: Vec<SecretLinkDto>,
}

/// Grant DTO (`vault_grant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantDto {
    /// Grant UUID.
    pub id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Scope kind (`vault`, `folder`, `item`).
    pub scope_kind: GrantScopeKind,
    /// Folder UUID when `scope_kind == folder`.
    pub folder_id: Option<Id>,
    /// Secret UUID when `scope_kind == item`.
    pub secret_id: Option<Id>,
    /// Principal kind (`user`, `group`, `service_account`).
    pub principal_kind: GrantPrincipalKind,
    /// Principal UUID.
    pub principal_id: Id,
    /// Effect (`allow` or `deny`).
    pub effect: GrantEffect,
    /// Granted/denied capabilities.
    pub permissions: Vec<VaultCapability>,
    /// Optional expiry timestamp (RFC3339).
    pub expires_at: Option<String>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Revocation timestamp (RFC3339).
    pub revoked_at: Option<String>,
}

/// `GET /api/v1/vaults/{vault_id}/grants` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListGrantsResponseDto {
    /// Grants on the vault.
    pub grants: Vec<GrantDto>,
}

/// `POST /api/v1/vaults/{vault_id}/grants` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGrantRequestDto {
    /// Scope kind (`vault`, `folder`, `item`).
    pub scope_kind: GrantScopeKind,
    /// Folder UUID when `scope_kind == folder`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<Id>,
    /// Secret UUID when `scope_kind == item`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Id>,
    /// Principal kind (`user`, `group`, `service_account`).
    pub principal_kind: GrantPrincipalKind,
    /// Principal UUID.
    pub principal_id: Id,
    /// Effect (`allow` or `deny`).
    pub effect: GrantEffect,
    /// Capabilities to allow or deny.
    pub permissions: Vec<VaultCapability>,
    /// Optional RFC3339 expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Change log entry DTO (`vault_change_log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeLogEntryDto {
    /// Monotonic per-vault sync sequence.
    pub sync_seq: u64,
    /// Optional folder UUID.
    pub folder_id: Option<Id>,
    /// Mutated entity kind.
    pub entity_kind: ChangeEntityKind,
    /// Mutated entity UUID.
    pub entity_id: Id,
    /// Optional secret kind.
    pub secret_kind: Option<VaultSecretKind>,
    /// Operation (`upsert`, `trash`, `restore`, `delete`).
    pub op: ChangeOp,
    /// Timestamp (RFC3339).
    pub created_at: String,
}

/// `GET /api/v1/vaults/{vault_id}/changes` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListChangesResponseDto {
    /// Vault UUID.
    pub vault_id: Id,
    /// Current vault `sync_seq`.
    pub sync_seq: u64,
    /// Minimum retained `sync_seq`.
    pub min_sync_seq: u64,
    /// Ordered change log entries.
    pub changes: Vec<ChangeLogEntryDto>,
}

/// Audit log entry DTO (`vault_audit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntryDto {
    /// Audit row UUID.
    pub id: Id,
    /// Hash-chain sequence (`>= 1`).
    pub chain_seq: u64,
    /// Optional tenant UUID.
    pub tenant_id: Option<Id>,
    /// Optional vault UUID.
    pub vault_id: Option<Id>,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Optional actor UUID.
    pub actor_id: Option<Id>,
    /// Optional token/API-key UUID.
    pub token_id: Option<Id>,
    /// Action name.
    pub action: String,
    /// Optional subject entity kind.
    pub subject_kind: Option<String>,
    /// Optional subject entity UUID.
    pub subject_id: Option<Id>,
    /// Outcome (`ok`, `denied`, `error`).
    pub outcome: AuditOutcome,
    /// Optional detail code.
    pub detail_code: Option<String>,
    /// Event timestamp (RFC3339).
    pub created_at: String,
}

/// `GET /api/v1/audit` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListAuditResponseDto {
    /// Ordered audit entries.
    pub audit: Vec<AuditEntryDto>,
}
