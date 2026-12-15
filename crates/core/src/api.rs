//! Shared JSON wire DTOs for the Mark 2 `vaelguard` HTTP API (`/api/v1/**`) and client SDK.
//!
//! Secret, key, and token payloads use redacted zeroizing wrappers ([`WireSecretText`],
//! [`WireSecretBytes`], [`WireKeyBytes`]) so no bare `String` ever holds secret material,
//! and every secret-bearing DTO implements a redacted `Debug`.
//!
//! Timestamps on the wire are RFC3339 strings (UTC, microsecond-floored); identifiers are
//! hyphenated `UUIDv7` strings via [`crate::types::Id`].

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::secret::{KeyBytes, SecretBytes, SecretText};
use crate::store::StoreError;
pub use crate::store::{PatchField, SecretFieldPatch};
use crate::templates::{
    FieldStorage, FieldTypeHint, FieldValueRule, SecretTemplateManifest, TemplateAlias,
    TemplateFieldDef, TemplateFieldTarget, TemplateState,
};
use crate::types::{
    ActorKind, AuditOutcome, CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, Id, InstanceFlavor, KeyKind, KeyUsage, KeyVisibility,
    MemberRole, MemberState, PrincipalKind, SecretAddressWrite, ShareDomain, StoreFormat,
    VaultCapability, VaultKind,
};
use crate::uri::{FieldKey, PathSegment, SecretKey};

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

    /// Consume into the inner [`SecretText`] without duplicating the heap buffer.
    #[must_use]
    pub fn into_inner(mut self) -> SecretText {
        std::mem::take(&mut self.0)
    }

    /// Explicit clone helper (avoids accidental implicit copies of secrets).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }

    /// Wipe the secret text in place immediately (zeroizes and clears the buffer).
    pub fn wipe(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for WireSecretText {
    fn zeroize(&mut self) {
        self.0.zeroize();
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

    /// Wipe the secret bytes in place immediately (zeroizes and clears the buffer).
    pub fn wipe(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for WireSecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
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

    /// Wipe the key bytes in place immediately (all 32 bytes become zero).
    pub fn wipe(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for WireKeyBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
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
// Health, capabilities, identity & system DTOs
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
    /// Auth and vault tables share a single database.
    Shared,
    /// Vault tables live in a dedicated database.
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

/// `GET /api/v1/capabilities` response: single-instance flavor and supported domains.
#[allow(clippy::struct_excessive_bools)] // Independent capability flags map 1:1 to the wire surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesDto {
    /// Physical store topology (`local_sqlite` or `remote_server`).
    pub store_format: StoreFormat,
    /// Single-instance scope identifier, when known to the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<Id>,
    /// Instance flavor (`user`, `family`, or `business`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flavor: Option<InstanceFlavor>,
    /// Whether the Certs domain is enabled/visible by default.
    #[serde(default)]
    pub certs_enabled: bool,
    /// Whether the Keys domain is enabled/visible by default.
    #[serde(default)]
    pub keys_enabled: bool,
    /// Whether multiple vaults are addressable (`false` on `local/sqlite`).
    #[serde(default)]
    pub multi_vault: bool,
    /// Whether this deployment is multi-tenant (always `false` in Core).
    #[serde(default)]
    pub multi_tenant: bool,
    /// Whether expiring member-share links are supported (`remote_server` only).
    #[serde(default)]
    pub sharing_enabled: bool,
    /// Supported vault encryption modes.
    #[serde(default)]
    pub encryption_modes: Vec<EncryptionMode>,
    /// Authentication sources this deployment actually supports.
    #[serde(default)]
    pub auth_sources: Vec<String>,
}

/// Authentication channel used for `/api/v1/**` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthChannelKind {
    /// Browser session cookie.
    Session,
    /// Bearer / `x-api-key` API key.
    ApiKey,
}

/// `GET /api/v1/me` response (single-instance scope; no tenant switching in Core).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeDto {
    /// Single-instance `vault_scope.id`.
    pub scope_id: Id,
    /// Authenticated principal `UUIDv7`.
    pub principal_id: Id,
    /// Principal kind (`user` or `service_account`).
    pub principal_kind: ActorKind,
    /// Scope member role, when the principal is a vault member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<MemberRole>,
    /// Scope member state, when the principal is a vault member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<MemberState>,
    /// Active member-group `UUIDv7`s.
    #[serde(default)]
    pub group_ids: Vec<Id>,
    /// API key ID when authenticated via API key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<Id>,
    /// Whether caller holds the `owner` or `admin` role.
    pub is_admin: bool,
    /// Auth channel used on this request.
    pub channel: AuthChannelKind,
}

/// Alias retained for pre-Mark-2 callers of `GET /api/v1/me`.
pub type MeResponseDto = MeDto;

/// Non-secret metadata for an API key (`GET /api/v1/api-keys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyMetaDto {
    /// API key UUID.
    pub id: Id,
    /// Auth tenant UUID.
    pub tenant_id: Id,
    /// Single-instance vault scope, when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<Id>,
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

/// `POST /api/v1/api-keys` response (returns the raw secret key once).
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

// ---------------------------------------------------------------------------
// Vault & group DTOs
// ---------------------------------------------------------------------------

/// Summary of a vault returned by vault endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDto {
    /// Vault UUID.
    pub id: Id,
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Unique live slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Classification (`personal`, `shared`, `service`).
    pub vault_kind: VaultKind,
    /// Encryption mode (`server_sealed` or `client_e2ee_double`).
    pub encryption_mode: EncryptionMode,
    /// Active inner DEK epoch key UUID.
    pub current_inner_key_id: Id,
    /// Active outer DEK epoch key UUID (only on `remote_server` + `client_e2ee_double`).
    pub current_outer_key_id: Option<Id>,
    /// Whether DEK rotation is pending.
    pub rekey_required: bool,
    /// Current monotonic sync sequence.
    pub sync_seq: u64,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Last update timestamp (RFC3339).
    pub updated_at: String,
    /// Soft-delete timestamp (RFC3339), when trashed.
    pub deleted_at: Option<String>,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// `GET /api/v1/vaults` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListVaultsResponseDto {
    /// Accessible vaults.
    pub vaults: Vec<VaultDto>,
}

/// Client E2EE inner-key slot supplied during vault creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateKeySlotDto {
    /// Optional `UUIDv7` slot identifier (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Recipient principal category.
    pub principal_kind: PrincipalKind,
    /// Recipient principal identifier.
    pub principal_id: Id,
    /// Recipient public-key identifier (`None` for recovery slots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_key_id: Option<Id>,
    /// Client-wrapped DEK bytes (standard base64 on the wire).
    pub wrapped_key: Base64Bytes,
}

/// `POST /api/v1/vaults` request (server only; rejected on `local/sqlite`).
///
/// Client E2EE double-encryption requests provide the client-generated inner-key
/// identifier and its initial recipient-wrapped slots. The server never sees that key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateVaultDto {
    /// Optional vault UUID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Vault slug (`1..=64` lowercase `[a-z0-9-]`).
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Vault kind (defaults to `personal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_kind: Option<VaultKind>,
    /// Requested encryption mode (defaults to `server_sealed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_mode: Option<EncryptionMode>,
    /// Client-generated active inner key identifier for client E2EE double encryption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_inner_key_id: Option<Id>,
    /// Initial client-created inner-key recipient slots for client E2EE double encryption.
    #[serde(default)]
    pub initial_slots: Vec<CreateKeySlotDto>,
}

/// Alias retained for pre-Mark-2 callers.
pub type CreateVaultRequestDto = CreateVaultDto;

/// `PATCH /api/v1/vaults/{vault_id}` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateVaultDto {
    /// Expected `vault.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Updated slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Updated display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Updated description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Updated vault kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_kind: Option<VaultKind>,
    /// Updated encryption mode (explicit migration writes only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_mode: Option<EncryptionMode>,
    /// Updated rekey-required flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey_required: Option<bool>,
}

/// Group metadata returned by group endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDto {
    /// Group UUID.
    pub id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Parent group UUID (`None` = root; the stored `parent_slot` is `ROOT_UUID`).
    pub parent_id: Option<Id>,
    /// Human display label.
    pub name: String,
    /// Validated path segment.
    pub slug: String,
    /// Optional icon identifier.
    pub icon_id: Option<String>,
    /// Sibling ordering position.
    pub sort_order: i64,
    /// Canonical joined group prefix.
    pub full_prefix: String,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// Alias retained for pre-Mark-2 callers.
pub type FolderDto = GroupDto;

/// `GET /api/v1/vaults/{vault_id}/groups` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListGroupsResponseDto {
    /// Vault groups.
    pub groups: Vec<GroupDto>,
}

/// Alias retained for pre-Mark-2 callers.
pub type ListFoldersResponseDto = ListGroupsResponseDto;

/// `POST /api/v1/vaults/{vault_id}/groups` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGroupDto {
    /// Optional group ID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Optional parent group UUID (`None` / omitted = root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<Id>,
    /// Human display label (`1..=128` NFC bytes).
    pub name: String,
    /// Optional explicit slug segment (defaults to `name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Optional icon identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_id: Option<String>,
    /// Sibling ordering position.
    #[serde(default)]
    pub sort_order: i64,
}

/// Alias retained for pre-Mark-2 callers.
pub type CreateFolderRequestDto = CreateGroupDto;

/// Tri-state patch for a group's `parent_id` (omitted = keep, `null` = move to root).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ParentIdPatch {
    /// Leave `parent_id` unchanged (omitted in JSON).
    #[default]
    Keep,
    /// Set `parent_id` to `Some(id)` (move under parent) or `None` (`null`, move to root).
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

/// `PATCH /api/v1/vaults/{vault_id}/groups/{group_id}` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateGroupDto {
    /// Expected `vault_group.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Optional parent patch (omitted = keep, `null` = move to root, UUID = move).
    #[serde(default, skip_serializing_if = "ParentIdPatch::is_keep")]
    pub parent_id: ParentIdPatch,
    /// Updated display label (editing `name` alone preserves `slug` / `full_prefix`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Updated explicit slug segment (rewrites descendant prefixes; never reseals secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Updated icon identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_id: Option<String>,
    /// Updated sibling ordering position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<i64>,
}

/// Alias retained for pre-Mark-2 callers.
pub type UpdateFolderRequestDto = UpdateGroupDto;

/// `POST /api/v1/vaults/{vault_id}/groups/reorder` and `.../secrets/reorder` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorderRequest {
    /// Sibling identifiers in desired order (all must share the addressed parent/group).
    pub ordered_ids: Vec<Id>,
}

/// Alias for group reorder bodies.
pub type GroupReorderRequest = ReorderRequest;
/// Alias for secret reorder bodies.
pub type SecretReorderRequest = ReorderRequest;

// ---------------------------------------------------------------------------
// Secret field & tag DTOs
// ---------------------------------------------------------------------------

fn default_field_type_hint() -> FieldTypeHint {
    FieldTypeHint::Text
}

/// Unified custom-field DTO (template fields and user extras share one engine).
///
/// `name` is the immutable `field_key`. `encrypted = true` maps to `storage = 'sealed'`:
/// on `server_sealed` the server seals the plaintext `value`; on `client_e2ee_double`
/// the client supplies `sealed_value` plus envelope identifiers instead.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFieldDto {
    /// Immutable field identifier, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_id: Option<Id>,
    /// Field key (`[a-z][a-z0-9_]{0,63}`).
    pub name: String,
    /// Human display label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Value type hint.
    #[serde(default = "default_field_type_hint")]
    pub type_hint: FieldTypeHint,
    /// Whether this field is stored sealed.
    #[serde(default)]
    pub encrypted: bool,
    /// Ordering position.
    #[serde(default)]
    pub sort_order: i64,
    /// Plaintext value (plain storage, or a revealed sealed value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<WireSecretText>,
    /// Pre-sealed `VG01` field bytes (`client_e2ee_double` inputs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_value: Option<Base64Bytes>,
    /// Seal identifier for `sealed_value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `sealed_value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<Id>,
    /// Outer DEK epoch key for `sealed_value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_key_id: Option<Id>,
}

impl SecretFieldDto {
    /// Field key as a string slice.
    #[must_use]
    pub fn field_key(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for SecretFieldDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretFieldDto")
            .field("field_id", &self.field_id)
            .field("name", &self.name)
            .field("label", &self.label)
            .field("type_hint", &self.type_hint)
            .field("encrypted", &self.encrypted)
            .field("sort_order", &self.sort_order)
            .field("has_value", &self.value.is_some())
            .field("has_sealed_value", &self.sealed_value.is_some())
            .field("seal_id", &self.seal_id)
            .field("key_id", &self.key_id)
            .field("outer_key_id", &self.outer_key_id)
            .finish()
    }
}

impl Default for SecretFieldDto {
    fn default() -> Self {
        Self {
            field_id: None,
            name: String::new(),
            label: None,
            type_hint: FieldTypeHint::Text,
            encrypted: false,
            sort_order: 0,
            value: None,
            sealed_value: None,
            seal_id: None,
            key_id: None,
            outer_key_id: None,
        }
    }
}

/// Patch entry for one custom field in a partial secret update.
///
/// [`SecretFieldUpdateDto::Keep`] leaves an existing (possibly unrevealed sealed)
/// field untouched, so a partial update never forces the caller to send — or
/// clobbers with an empty value — a sealed field it did not reveal.
/// [`SecretFieldUpdateDto::Set`] replaces the field; [`SecretFieldUpdateDto::Clear`]
/// removes it. Wire form is adjacently tagged (`{"action":"keep","field":{...}}`).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "field", rename_all = "snake_case")]
pub enum SecretFieldUpdateDto {
    /// Leave the named existing field untouched (identified by `field_key` only;
    /// no value is sent or required).
    Keep {
        /// Canonical `field_key` of the field to keep.
        field_key: String,
    },
    /// Replace the named field with the carried DTO.
    Set(Box<SecretFieldDto>),
    /// Remove the named existing field (identified by `field_key` only).
    Clear {
        /// Canonical `field_key` of the field to remove.
        field_key: String,
    },
}

impl SecretFieldUpdateDto {
    /// Build a [`SecretFieldUpdateDto::Keep`] entry for `field_key`.
    #[must_use]
    pub fn keep(field_key: impl Into<String>) -> Self {
        Self::Keep {
            field_key: field_key.into(),
        }
    }

    /// Build a [`SecretFieldUpdateDto::Clear`] entry for `field_key`.
    #[must_use]
    pub fn clear(field_key: impl Into<String>) -> Self {
        Self::Clear {
            field_key: field_key.into(),
        }
    }

    /// Build a [`SecretFieldUpdateDto::Set`] entry carrying `field`.
    #[must_use]
    pub fn set(field: SecretFieldDto) -> Self {
        Self::Set(Box::new(field))
    }

    /// The `field_key` this entry applies to.
    #[must_use]
    pub fn field_key(&self) -> &str {
        match self {
            Self::Keep { field_key } | Self::Clear { field_key } => field_key.as_str(),
            Self::Set(field) => field.name.as_str(),
        }
    }

    /// Returns `true` when `self` is [`SecretFieldUpdateDto::Keep`].
    #[must_use]
    pub const fn is_keep(&self) -> bool {
        matches!(self, Self::Keep { .. })
    }

    /// Returns `true` when `self` is [`SecretFieldUpdateDto::Clear`].
    #[must_use]
    pub const fn is_clear(&self) -> bool {
        matches!(self, Self::Clear { .. })
    }
}

impl From<SecretFieldDto> for SecretFieldUpdateDto {
    fn from(field: SecretFieldDto) -> Self {
        Self::Set(Box::new(field))
    }
}

/// Strict `key=value` tag DTO.
///
/// Deserializes from either a `"env=prod"` string or a structured
/// `{"key": "env", "value": "prod"}` object (or `tag_key` / `tag_value` spellings),
/// validating through [`crate::types::parse_tag_pair`] in both cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretTagDto {
    /// Tag key (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub key: String,
    /// Tag value (`1..=128` NFC bytes, no controls).
    pub value: String,
}

impl SecretTagDto {
    /// Parse a strict `key=value` pair (first `=`, trimmed sides, bare tags rejected).
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] on any violation.
    pub fn parse_pair(raw: &str) -> Result<Self, StoreError> {
        let (key, value) = crate::types::parse_tag_pair(raw)?;
        Ok(Self { key, value })
    }

    /// Tag key.
    #[must_use]
    pub fn tag_key(&self) -> &str {
        &self.key
    }

    /// Tag value.
    #[must_use]
    pub fn tag_value(&self) -> &str {
        &self.value
    }

    /// Canonical `key=value` pair string.
    #[must_use]
    pub fn as_pair(&self) -> String {
        format!("{}={}", self.key, self.value)
    }
}

impl fmt::Display for SecretTagDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.key, self.value)
    }
}

impl FromStr for SecretTagDto {
    type Err = StoreError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse_pair(raw)
    }
}

impl<'de> Deserialize<'de> for SecretTagDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TagVisitor;
        impl<'de> Visitor<'de> for TagVisitor {
            type Value = SecretTagDto;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a strict key=value tag string or object")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                SecretTagDto::parse_pair(v).map_err(|_| E::custom("invalid tag pair"))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                self.visit_str(&v)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut key: Option<String> = None;
                let mut value: Option<String> = None;
                while let Some(field) = map.next_key::<String>()? {
                    match field.as_str() {
                        "key" | "tag_key" => {
                            if key.is_some() {
                                return Err(de::Error::duplicate_field("key"));
                            }
                            key = Some(map.next_value()?);
                        }
                        "value" | "tag_value" => {
                            if value.is_some() {
                                return Err(de::Error::duplicate_field("value"));
                            }
                            value = Some(map.next_value()?);
                        }
                        _ => {
                            let _ignored = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                let (Some(key), Some(value)) = (key, value) else {
                    return Err(de::Error::missing_field("key/value"));
                };
                SecretTagDto::parse_pair(&format!("{key}={value}"))
                    .map_err(|_| <A::Error as de::Error>::custom("invalid tag pair"))
            }
        }
        deserializer.deserialize_any(TagVisitor)
    }
}

// ---------------------------------------------------------------------------
// Secret DTOs
// ---------------------------------------------------------------------------

fn default_secret_type() -> String {
    "login".to_owned()
}

fn default_template_revision() -> i64 {
    1
}

/// Validate flattened `{group_id, leaf_key}` XOR `{key, create_missing_groups}` addressing.
fn flattened_address(
    group_id: Option<Id>,
    leaf_key: Option<&str>,
    key: Option<&str>,
    create_missing_groups: bool,
) -> Result<SecretAddressWrite, StoreError> {
    if key.is_some() && (leaf_key.is_some() || group_id.is_some()) {
        return Err(StoreError::Invalid);
    }
    match (key, leaf_key) {
        (Some(raw), None) => Ok(SecretAddressWrite::ByKey {
            key: SecretKey::parse(raw).map_err(|_| StoreError::Invalid)?,
            create_missing_groups,
        }),
        (None, Some(leaf)) => Ok(SecretAddressWrite::ByGroup {
            group_id,
            leaf_key: PathSegment::parse(leaf).map_err(|_| StoreError::Invalid)?,
        }),
        _ => Err(StoreError::Invalid),
    }
}

/// Metadata projection for a secret (NEVER carries secret payload plaintext or ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSummaryDto {
    /// Secret UUID.
    pub id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Parent group UUID (`None` = root).
    pub group_id: Option<Id>,
    /// Leaf path segment.
    pub leaf_key: String,
    /// Full canonical secret key (`full_prefix + "/" + leaf_key`, or the leaf at root).
    pub key: String,
    /// Template identifier.
    pub secret_type: String,
    /// Pinned template revision.
    pub template_revision: i64,
    /// Plaintext URL, when set.
    pub url: Option<String>,
    /// Derived canonical URL origin, when applicable.
    pub url_origin: Option<String>,
    /// Plaintext username, when set.
    pub username: Option<String>,
    /// Optional icon identifier.
    pub icon_id: Option<String>,
    /// Sibling ordering position.
    pub sort_order: i64,
    /// Strict `key=value` tags.
    #[serde(default)]
    pub tags: Vec<SecretTagDto>,
    /// Whether the secret is disabled.
    pub disabled: bool,
    /// Optional expiry timestamp (RFC3339).
    pub expires_at: Option<String>,
    /// Soft-delete timestamp (RFC3339), when trashed.
    pub deleted_at: Option<String>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// Detailed secret response (metadata only; field values are never included here).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDetailDto {
    /// Secret header metadata.
    pub secret: SecretSummaryDto,
    /// Custom-field descriptors (values only on reveal, never on detail).
    #[serde(default)]
    pub fields: Vec<SecretFieldDto>,
    /// Attachment manifest entries.
    #[serde(default)]
    pub attachments: Vec<AttachmentMetaDto>,
}

/// `POST /api/v1/vaults/{vault_id}/secrets` request.
///
/// Addressing is mutually exclusive: either `{group_id, leaf_key}` (Tree view) or
/// `{key, create_missing_groups}` (Flat Key/Value view). On `server_sealed`, supply
/// plaintext `value` / `notes`; on `client_e2ee_double`, supply the sealed
/// `value_cipher` / `notes_cipher` envelopes plus their identifiers instead.
#[derive(Serialize, Deserialize)]
pub struct CreateSecretDto {
    /// Optional secret UUID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Tree addressing: parent group UUID (`None` / omitted = root). Mutually exclusive with `key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Id>,
    /// Tree addressing: leaf segment. Mutually exclusive with `key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_key: Option<String>,
    /// Flat addressing: full canonical secret key. Mutually exclusive with `group_id` / `leaf_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Flat addressing: create missing ancestor groups atomically in this write.
    #[serde(default)]
    pub create_missing_groups: bool,
    /// Template identifier (defaults to `login`).
    #[serde(default = "default_secret_type")]
    pub secret_type: String,
    /// Template revision (defaults to `1`).
    #[serde(default = "default_template_revision")]
    pub template_revision: i64,
    /// Plaintext URL (`<= 2048` bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Plaintext username (`<= 1024` bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional icon identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_id: Option<String>,
    /// Sibling ordering position.
    #[serde(default)]
    pub sort_order: i64,
    /// Whether the secret starts disabled.
    #[serde(default)]
    pub disabled: bool,
    /// Optional expiry timestamp (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Primary plaintext value (`server_sealed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<WireSecretBytes>,
    /// Primary plaintext notes (`server_sealed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<WireSecretText>,
    /// Custom fields.
    #[serde(default)]
    pub fields: Vec<SecretFieldDto>,
    /// Strict `key=value` tags.
    #[serde(default)]
    pub tags: Vec<SecretTagDto>,
    /// Pre-sealed primary value envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_cipher: Option<Base64Bytes>,
    /// Seal identifier for `value_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_seal_id: Option<Id>,
    /// Inner DEK epoch key for `value_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_key_id: Option<Id>,
    /// Outer DEK epoch key for `value_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_outer_key_id: Option<Id>,
    /// Pre-sealed notes envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_cipher: Option<Base64Bytes>,
    /// Seal identifier for `notes_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_seal_id: Option<Id>,
    /// Inner DEK epoch key for `notes_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_key_id: Option<Id>,
    /// Outer DEK epoch key for `notes_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_outer_key_id: Option<Id>,
}

impl Default for CreateSecretDto {
    fn default() -> Self {
        Self {
            id: None,
            group_id: None,
            leaf_key: None,
            key: None,
            create_missing_groups: false,
            secret_type: default_secret_type(),
            template_revision: default_template_revision(),
            url: None,
            username: None,
            icon_id: None,
            sort_order: 0,
            disabled: false,
            expires_at: None,
            value: None,
            notes: None,
            fields: Vec::new(),
            tags: Vec::new(),
            value_cipher: None,
            value_seal_id: None,
            value_key_id: None,
            value_outer_key_id: None,
            notes_cipher: None,
            notes_seal_id: None,
            notes_key_id: None,
            notes_outer_key_id: None,
        }
    }
}

impl CreateSecretDto {
    /// Resolve the mutually exclusive write addressing.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] when both addressing forms are present,
    /// neither is present, or the key/leaf fails validation.
    pub fn address(&self) -> Result<SecretAddressWrite, StoreError> {
        flattened_address(
            self.group_id,
            self.leaf_key.as_deref(),
            self.key.as_deref(),
            self.create_missing_groups,
        )
    }
}

impl fmt::Debug for CreateSecretDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSecretDto")
            .field("id", &self.id)
            .field("group_id", &self.group_id)
            .field("leaf_key", &self.leaf_key)
            .field("key", &self.key)
            .field("create_missing_groups", &self.create_missing_groups)
            .field("secret_type", &self.secret_type)
            .field("template_revision", &self.template_revision)
            .field("has_value", &self.value.is_some())
            .field("has_notes", &self.notes.is_some())
            .field("field_count", &self.fields.len())
            .field("tag_count", &self.tags.len())
            .field("has_value_cipher", &self.value_cipher.is_some())
            .field("has_notes_cipher", &self.notes_cipher.is_some())
            .finish_non_exhaustive()
    }
}

/// Alias retained for pre-Mark-2 callers.
pub type CreateSecretRequestDto = CreateSecretDto;

/// `PUT /api/v1/vaults/{vault_id}/secrets/{secret_id}` request (CAS on `expected_row_version`).
#[derive(Default, Serialize, Deserialize)]
pub struct UpdateSecretDto {
    /// Expected `vault_secret.row_version` for optimistic concurrency (`If-Match`).
    pub expected_row_version: u64,
    /// Tree addressing: parent group UUID. Mutually exclusive with `key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Id>,
    /// Tree addressing: leaf segment. Mutually exclusive with `key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_key: Option<String>,
    /// Flat addressing: full canonical secret key. Mutually exclusive with `group_id` / `leaf_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Flat addressing: create missing ancestor groups atomically in this write.
    #[serde(default)]
    pub create_missing_groups: bool,
    /// Updated template identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_type: Option<String>,
    /// Updated template revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_revision: Option<i64>,
    /// Updated plaintext URL: omitted = unchanged, `null` = clear, value = set.
    #[serde(default, skip_serializing_if = "PatchField::is_unchanged")]
    pub url: PatchField<String>,
    /// Updated plaintext username: omitted = unchanged, `null` = clear, value = set.
    #[serde(default, skip_serializing_if = "PatchField::is_unchanged")]
    pub username: PatchField<String>,
    /// Updated icon identifier: omitted = unchanged, `null` = clear, value = set.
    #[serde(default, skip_serializing_if = "PatchField::is_unchanged")]
    pub icon_id: PatchField<String>,
    /// Updated sibling ordering position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<i64>,
    /// Updated disabled flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// Updated expiry timestamp (RFC3339): omitted = unchanged, `null` = clear, value = set.
    #[serde(default, skip_serializing_if = "PatchField::is_unchanged")]
    pub expires_at: PatchField<String>,
    /// Replacement primary plaintext value (`server_sealed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<WireSecretBytes>,
    /// Replacement primary plaintext notes (`server_sealed`):
    /// omitted = unchanged, `null` = clear, value = set.
    #[serde(default, skip_serializing_if = "PatchField::is_unchanged")]
    pub notes: PatchField<WireSecretText>,
    /// Replacement custom fields (`None` = unchanged). Individual entries may be
    /// [`SecretFieldUpdateDto::Keep`] so unrevealed sealed fields are preserved
    /// instead of being clobbered by a partial update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<SecretFieldUpdateDto>>,
    /// Replacement tags (`None` = unchanged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<SecretTagDto>>,
    /// Replacement pre-sealed primary value envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_cipher: Option<Base64Bytes>,
    /// Seal identifier for `value_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_seal_id: Option<Id>,
    /// Inner DEK epoch key for `value_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_key_id: Option<Id>,
    /// Outer DEK epoch key for `value_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_outer_key_id: Option<Id>,
    /// Replacement pre-sealed notes envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_cipher: Option<Base64Bytes>,
    /// Seal identifier for `notes_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_seal_id: Option<Id>,
    /// Inner DEK epoch key for `notes_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_key_id: Option<Id>,
    /// Outer DEK epoch key for `notes_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_outer_key_id: Option<Id>,
}

impl UpdateSecretDto {
    /// Resolve the optional mutually exclusive write addressing.
    ///
    /// # Errors
    /// Returns [`StoreError::Invalid`] when both addressing forms are present
    /// or the key/leaf fails validation.
    pub fn address(&self) -> Result<Option<SecretAddressWrite>, StoreError> {
        if self.key.is_none() && self.leaf_key.is_none() && self.group_id.is_none() {
            return Ok(None);
        }
        Ok(Some(flattened_address(
            self.group_id,
            self.leaf_key.as_deref(),
            self.key.as_deref(),
            self.create_missing_groups,
        )?))
    }
}

impl fmt::Debug for UpdateSecretDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateSecretDto")
            .field("expected_row_version", &self.expected_row_version)
            .field("group_id", &self.group_id)
            .field("leaf_key", &self.leaf_key)
            .field("key", &self.key)
            .field("create_missing_groups", &self.create_missing_groups)
            .field("has_value", &self.value.is_some())
            .field("has_notes", &self.notes.is_set())
            .field("has_fields", &self.fields.is_some())
            .field("has_tags", &self.tags.is_some())
            .field("has_value_cipher", &self.value_cipher.is_some())
            .finish_non_exhaustive()
    }
}

/// Alias retained for pre-Mark-2 callers.
pub type UpdateSecretRequestDto = UpdateSecretDto;

/// Attachment manifest DTO (metadata only; ciphertext is fetched via the download route).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMetaDto {
    /// Owning secret UUID.
    pub secret_id: Id,
    /// Attachment UUID.
    pub attachment_id: Id,
    /// Stable selector name (`#attachment:<name>`).
    pub name: String,
    /// Optional sanitized download basename.
    pub filename: Option<String>,
    /// Advisory media type.
    pub media_type: Option<String>,
    /// Ordering position.
    pub sort_order: i64,
    /// Plaintext byte length.
    pub byte_len: u64,
    /// Seal identifier referencing the deduplicated blob.
    pub seal_id: Id,
}

impl AttachmentMetaDto {
    /// Attachment identifier (alias accessor for `attachment_id`).
    #[must_use]
    pub const fn id(&self) -> Id {
        self.attachment_id
    }
}

/// Non-ciphertext version history entry (summary projection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersionSummaryDto {
    /// Secret UUID.
    pub secret_id: Id,
    /// Snapshot version (`row_version`).
    pub row_version: u64,
    /// Template identifier at snapshot time.
    pub secret_type: String,
    /// Pinned template revision at snapshot time.
    pub template_revision: i64,
    /// Group UUID at snapshot time (`None` = root).
    pub group_id: Option<Id>,
    /// Leaf segment at snapshot time.
    pub leaf_key: String,
    /// Disabled flag at snapshot time.
    pub disabled: bool,
    /// Trash timestamp at snapshot time (RFC3339), when trashed.
    pub deleted_at: Option<String>,
    /// Snapshot recording timestamp (RFC3339).
    pub recorded_at: String,
}

/// Alias retained for pre-Mark-2 callers.
pub type SecretVersionMetaDto = SecretVersionSummaryDto;

/// `GET /api/v1/vaults/{vault_id}/secrets` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSecretsResponseDto {
    /// Matching secret summaries (metadata only).
    pub secrets: Vec<SecretSummaryDto>,
}

/// Alias retained for pre-Mark-2 callers.
pub type ListItemsResponseDto = ListSecretsResponseDto;

/// `GET /api/v1/vaults/{vault_id}/secrets/{secret_id}/versions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSecretVersionsResponseDto {
    /// Version history entries, newest first.
    pub versions: Vec<SecretVersionSummaryDto>,
}

/// Optional request body for `POST .../secrets/{secret_id}/reveal`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealSecretRequestDto {
    /// Optional specific snapshot `row_version` (defaults to the current version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_version: Option<u64>,
}

/// Revealed secret response (plaintext value/notes/fields; redacted in `Debug`).
#[derive(Serialize, Deserialize)]
pub struct RevealedSecretDto {
    /// Secret UUID.
    pub secret_id: Id,
    /// Revealed snapshot `row_version`.
    pub row_version: u64,
    /// Primary plaintext value bytes.
    pub value: WireSecretBytes,
    /// Primary plaintext notes, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<WireSecretText>,
    /// Revealed custom fields.
    #[serde(default)]
    pub fields: Vec<SecretFieldDto>,
}

impl fmt::Debug for RevealedSecretDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecretDto")
            .field("secret_id", &self.secret_id)
            .field("row_version", &self.row_version)
            .field("value", &"[redacted]")
            .field("has_notes", &self.notes.is_some())
            .field("field_count", &self.fields.len())
            .finish()
    }
}

/// Alias retained for pre-Mark-2 callers.
pub type RevealSecretResponseDto = RevealedSecretDto;

/// Request carrying expected `row_version` for trash/restore/purge/revoke actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowVersionRequestDto {
    /// Expected `row_version` for optimistic concurrency.
    pub expected_row_version: u64,
}

/// Sync-sequence response returned by mutating vault endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSeqResponseDto {
    /// New per-vault `sync_seq`.
    pub sync_seq: u64,
}

/// SSH signing request (`POST .../secrets/{secret_id}/ssh-sign`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSignRequestDto {
    /// Data to sign (base64).
    pub data: Base64Bytes,
}

/// SSH signing response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSignResponseDto {
    /// OpenSSH wire-format signature (base64).
    pub signature: Base64Bytes,
    /// Wire-format SSH public key blob (base64).
    pub public_key: Base64Bytes,
}

// ---------------------------------------------------------------------------
// Standalone cert & key DTOs
// ---------------------------------------------------------------------------

/// Certificate metadata summary (no sealed cells).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummaryDto {
    /// Cert UUID.
    pub id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Per-vault cert label.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Certificate encoding.
    pub encoding: CertEncoding,
    /// SHA-256 hex fingerprint.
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
    /// Optional paired standalone key UUID.
    pub key_id: Option<Id>,
    /// Whether the cert is disabled.
    pub disabled: bool,
    /// Optional expiry timestamp (RFC3339).
    pub expires_at: Option<String>,
    /// Soft-delete timestamp (RFC3339), when trashed.
    pub deleted_at: Option<String>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Last update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// Alias spelling out the certificate domain.
pub type CertificateSummaryDto = CertSummaryDto;

/// Certificate detail: metadata plus public leaf/chain (`server_sealed`) or the
/// sealed `cert_cipher` envelope (`client_e2ee_double`). Never carries private keys.
#[derive(Serialize, Deserialize)]
pub struct CertDetailDto {
    /// Certificate header metadata.
    pub cert: CertSummaryDto,
    /// Public leaf certificate bytes (`server_sealed` reveal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf: Option<Base64Bytes>,
    /// Public intermediate/root chain entries.
    #[serde(default)]
    pub chain: Vec<Base64Bytes>,
    /// Sealed cert envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_cipher: Option<Base64Bytes>,
    /// Seal identifier for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id_dek: Option<Id>,
    /// Outer DEK epoch key for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_key_id: Option<Id>,
}

impl fmt::Debug for CertDetailDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertDetailDto")
            .field("cert", &self.cert)
            .field("leaf_len", &self.leaf.as_ref().map(|b| b.0.len()))
            .field("chain_len", &self.chain.len())
            .field(
                "cert_cipher_len",
                &self.cert_cipher.as_ref().map(|b| b.0.len()),
            )
            .field("seal_id", &self.seal_id)
            .field("key_id_dek", &self.key_id_dek)
            .field("outer_key_id", &self.outer_key_id)
            .finish()
    }
}

/// Alias spelling out the certificate domain.
pub type CertificateDetailDto = CertDetailDto;

/// `POST /api/v1/vaults/{vault_id}/certs` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCertDto {
    /// Optional cert UUID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Per-vault cert label (`1..=128` NFC bytes).
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Certificate encoding.
    pub encoding: CertEncoding,
    /// Optional fingerprint override (computed from the leaf if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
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
    /// Optional paired standalone key UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<Id>,
    /// Public leaf bytes (`server_sealed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf: Option<Base64Bytes>,
    /// Public chain entries (`server_sealed`).
    #[serde(default)]
    pub chain: Vec<Base64Bytes>,
    /// Pre-sealed cert envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_cipher: Option<Base64Bytes>,
    /// Seal identifier for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id_dek: Option<Id>,
    /// Outer DEK epoch key for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_key_id: Option<Id>,
    /// Whether the cert starts disabled.
    #[serde(default)]
    pub disabled: bool,
    /// Optional expiry timestamp (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `PATCH /api/v1/vaults/{vault_id}/certs/{cert_id}` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCertDto {
    /// Expected `vault_cert.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Updated label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Updated description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Updated encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<CertEncoding>,
    /// Updated fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Updated subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Updated issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Updated serial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Updated validity start (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// Updated validity end (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// Updated paired key UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<Id>,
    /// Replacement public leaf bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf: Option<Base64Bytes>,
    /// Replacement public chain entries (`None` / omitted = unchanged, so a partial
    /// `PATCH` that omits `chain` never silently wipes the stored chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<Base64Bytes>>,
    /// Replacement sealed envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_cipher: Option<Base64Bytes>,
    /// Seal identifier for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id_dek: Option<Id>,
    /// Outer DEK epoch key for `cert_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_key_id: Option<Id>,
    /// Updated disabled flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// Updated expiry timestamp (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `GET /api/v1/vaults/{vault_id}/certs` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCertsResponseDto {
    /// Certificate summaries.
    pub certs: Vec<CertSummaryDto>,
}

/// Key metadata summary (no sealed private cells).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySummaryDto {
    /// Key UUID.
    pub id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Per-vault key label.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Optional concrete key algorithm kind.
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm label.
    pub algorithm: String,
    /// SHA-256 hex fingerprint.
    pub fingerprint: String,
    /// Optional public key blob.
    pub public_blob: Option<Base64Bytes>,
    /// Optional non-secret comment.
    pub comment: Option<String>,
    /// Whether the key is disabled.
    pub disabled: bool,
    /// Revocation timestamp (RFC3339), if revoked.
    pub revoked_at: Option<String>,
    /// Optional expiry timestamp (RFC3339).
    pub expires_at: Option<String>,
    /// Soft-delete timestamp (RFC3339), when trashed.
    pub deleted_at: Option<String>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Last update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// Key detail: metadata plus plaintext private material (`server_sealed` reveal) or
/// the sealed `private_cipher` envelope (`client_e2ee_double`). Redacted in `Debug`.
#[derive(Serialize, Deserialize)]
pub struct KeyDetailDto {
    /// Key header metadata.
    pub key: KeySummaryDto,
    /// Plaintext private/symmetric key bytes (`server_sealed` reveal only; redacted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<WireSecretBytes>,
    /// Sealed private envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_cipher: Option<Base64Bytes>,
    /// Seal identifier for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id_dek: Option<Id>,
    /// Outer DEK epoch key for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_key_id: Option<Id>,
}

impl fmt::Debug for KeyDetailDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyDetailDto")
            .field("key", &self.key)
            .field("has_private_key", &self.private_key.is_some())
            .field(
                "private_cipher_len",
                &self.private_cipher.as_ref().map(|b| b.0.len()),
            )
            .field("seal_id", &self.seal_id)
            .field("key_id_dek", &self.key_id_dek)
            .field("outer_key_id", &self.outer_key_id)
            .finish()
    }
}

/// `POST /api/v1/vaults/{vault_id}/keys` request.
#[derive(Serialize, Deserialize)]
pub struct CreateKeyDto {
    /// Optional key UUID (generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    /// Per-vault key label (`1..=128` NFC bytes).
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Key usage classification.
    pub key_usage: KeyUsage,
    /// Optional concrete key algorithm kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_kind: Option<KeyKind>,
    /// Visibility (`public` or `private`).
    pub visibility: KeyVisibility,
    /// Algorithm label.
    pub algorithm: String,
    /// Optional fingerprint override (computed if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Optional public key blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_blob: Option<Base64Bytes>,
    /// Optional non-secret comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Plaintext private/symmetric key bytes (`server_sealed`; redacted in `Debug`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<WireSecretBytes>,
    /// Pre-sealed private envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_cipher: Option<Base64Bytes>,
    /// Seal identifier for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id_dek: Option<Id>,
    /// Outer DEK epoch key for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_key_id: Option<Id>,
    /// Whether the key starts disabled.
    #[serde(default)]
    pub disabled: bool,
    /// Optional expiry timestamp (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl fmt::Debug for CreateKeyDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateKeyDto")
            .field("name", &self.name)
            .field("key_usage", &self.key_usage)
            .field("key_kind", &self.key_kind)
            .field("visibility", &self.visibility)
            .field("has_private_key", &self.private_key.is_some())
            .field("has_private_cipher", &self.private_cipher.is_some())
            .finish_non_exhaustive()
    }
}

/// `PATCH /api/v1/vaults/{vault_id}/keys/{key_id}` request.
#[derive(Serialize, Deserialize)]
pub struct UpdateKeyDto {
    /// Expected `vault_key.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Updated label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Updated description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Updated key usage classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_usage: Option<KeyUsage>,
    /// Updated concrete key algorithm kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_kind: Option<KeyKind>,
    /// Updated visibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<KeyVisibility>,
    /// Updated algorithm label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Updated fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Updated public key blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_blob: Option<Base64Bytes>,
    /// Updated comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Replacement plaintext private/symmetric key bytes (redacted in `Debug`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<WireSecretBytes>,
    /// Replacement sealed private envelope (`client_e2ee_double`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_cipher: Option<Base64Bytes>,
    /// Seal identifier for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<Id>,
    /// Inner DEK epoch key for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id_dek: Option<Id>,
    /// Outer DEK epoch key for `private_cipher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_key_id: Option<Id>,
    /// Updated disabled flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// Updated expiry timestamp (RFC3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl fmt::Debug for UpdateKeyDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateKeyDto")
            .field("expected_row_version", &self.expected_row_version)
            .field("name", &self.name)
            .field("has_private_key", &self.private_key.is_some())
            .field("has_private_cipher", &self.private_cipher.is_some())
            .finish_non_exhaustive()
    }
}

/// `GET /api/v1/vaults/{vault_id}/keys` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListKeysResponseDto {
    /// Key summaries.
    pub keys: Vec<KeySummaryDto>,
}

// ---------------------------------------------------------------------------
// Template DTOs
// ---------------------------------------------------------------------------

/// One template field definition on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateFieldDto {
    /// Immutable field key (`[a-z][a-z0-9_]{0,63}`).
    pub field_key: String,
    /// Where the field reads from and writes to.
    pub target: TemplateFieldTarget,
    /// Human display label.
    pub label: String,
    /// Value type hint.
    pub type_hint: FieldTypeHint,
    /// Storage mode (must be `sealed` for mandatory-sealed hints).
    pub storage: FieldStorage,
    /// Whether the field must be present on write.
    #[serde(default)]
    pub required: bool,
    /// Whether the field is featured on the primary template form.
    #[serde(default)]
    pub featured: bool,
    /// Display/ordering position.
    #[serde(default)]
    pub sort_order: i64,
    /// Optional extra value-validation rule (`None` = type hint alone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_rule: Option<FieldValueRule>,
}

/// One template alias on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateAliasDto {
    /// Alternate selector name.
    pub alias: String,
    /// Canonical `field_key` it resolves to.
    pub field_key: String,
}

/// Template revision DTO (`vault_secret_template` + fields + aliases).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateDto {
    /// `secret_type` (`login`, `ssh`, ..., or `custom_<32 lowercase hex>`).
    pub secret_type: String,
    /// Revision (`>= 1`); published revisions are immutable.
    pub revision: i64,
    /// Owning `vault_scope.id` (`None` reserved for the 9 seeded built-ins).
    pub owner_scope_id: Option<Id>,
    /// Human display name.
    pub display_name: String,
    /// Label for the item's `leaf_key`.
    pub leaf_label: String,
    /// Label for the primary `value` slot.
    pub value_label: String,
    /// Lifecycle state (`published` or `retired`).
    pub state: TemplateState,
    /// Field definitions.
    pub fields: Vec<TemplateFieldDto>,
    /// Selector aliases.
    #[serde(default)]
    pub aliases: Vec<TemplateAliasDto>,
}

impl TemplateDto {
    /// Project a validated domain manifest onto the wire DTO.
    #[must_use]
    pub fn from_manifest(manifest: &SecretTemplateManifest) -> Self {
        Self {
            secret_type: manifest.secret_type.clone(),
            revision: manifest.revision,
            owner_scope_id: manifest.owner_scope_id,
            display_name: manifest.display_name.clone(),
            leaf_label: manifest.leaf_label.clone(),
            value_label: manifest.value_label.clone(),
            state: manifest.state,
            fields: manifest
                .fields
                .iter()
                .map(|f| TemplateFieldDto {
                    field_key: f.field_key.as_str().to_owned(),
                    target: f.target,
                    label: f.label.clone(),
                    type_hint: f.type_hint,
                    storage: f.storage,
                    required: f.required,
                    featured: f.featured,
                    sort_order: f.sort_order,
                    value_rule: f.value_rule,
                })
                .collect(),
            aliases: manifest
                .aliases
                .iter()
                .map(|a| TemplateAliasDto {
                    alias: a.alias.as_str().to_owned(),
                    field_key: a.field_key.as_str().to_owned(),
                })
                .collect(),
        }
    }

    /// Convert back to a domain manifest, parsing every field key/alias.
    ///
    /// # Errors
    /// Returns [`crate::templates::TemplateError::InvalidValue`] when any wire
    /// field key or alias is not a valid `[a-z][a-z0-9_]{0,63}` key.
    pub fn to_manifest(&self) -> Result<SecretTemplateManifest, crate::templates::TemplateError> {
        let parse_key = |raw: &str| {
            FieldKey::parse(raw).map_err(|_| crate::templates::TemplateError::InvalidValue)
        };
        let mut fields = Vec::with_capacity(self.fields.len());
        for f in &self.fields {
            fields.push(TemplateFieldDef {
                field_key: parse_key(&f.field_key)?,
                target: f.target,
                label: f.label.clone(),
                type_hint: f.type_hint,
                storage: f.storage,
                required: f.required,
                featured: f.featured,
                sort_order: f.sort_order,
                value_rule: f.value_rule,
            });
        }
        let mut aliases = Vec::with_capacity(self.aliases.len());
        for a in &self.aliases {
            aliases.push(TemplateAlias {
                alias: parse_key(&a.alias)?,
                field_key: parse_key(&a.field_key)?,
            });
        }
        Ok(SecretTemplateManifest {
            secret_type: self.secret_type.clone(),
            revision: self.revision,
            owner_scope_id: self.owner_scope_id,
            display_name: self.display_name.clone(),
            leaf_label: self.leaf_label.clone(),
            value_label: self.value_label.clone(),
            state: self.state,
            fields,
            aliases,
        })
    }
}

/// `GET /api/v1/templates` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTemplatesResponseDto {
    /// Template revisions.
    pub templates: Vec<TemplateDto>,
}

// ---------------------------------------------------------------------------
// Member, grant, share, audit & change DTOs
// ---------------------------------------------------------------------------

/// Scope member DTO (`vault_member`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberDto {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Member principal UUID.
    pub principal_id: Id,
    /// Member role.
    pub role: MemberRole,
    /// Member lifecycle state.
    pub state: MemberState,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Last update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// `GET /api/v1/members` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMembersResponseDto {
    /// Scope members.
    pub members: Vec<MemberDto>,
}

/// Member-group DTO (`vault_member_group`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberGroupDto {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Member group UUID.
    pub id: Id,
    /// Group name.
    pub name: String,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Last update timestamp (RFC3339).
    pub updated_at: String,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// Grant DTO (`vault_grant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantDto {
    /// Grant UUID.
    pub id: Id,
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Scope kind (`vault`, `group`, or `secret`).
    pub grant_scope: GrantScopeKind,
    /// Group UUID when `grant_scope == group`.
    pub group_id: Option<Id>,
    /// Secret UUID when `grant_scope == secret`.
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
    /// Optimistic concurrency version.
    pub row_version: u64,
}

/// `GET /api/v1/vaults/{vault_id}/grants` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListGrantsResponseDto {
    /// Grants on the vault.
    pub grants: Vec<GrantDto>,
}

/// `POST /api/v1/vaults/{vault_id}/grants` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGrantDto {
    /// Scope kind (`vault`, `group`, or `secret`).
    pub grant_scope: GrantScopeKind,
    /// Group UUID when `grant_scope == group`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Id>,
    /// Secret UUID when `grant_scope == secret`.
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

/// Alias retained for pre-Mark-2 callers.
pub type CreateGrantRequestDto = CreateGrantDto;

/// `POST /api/v1/member-shares` request (`server_sealed` targets only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberShareCreateDto {
    /// Named recipient member principal UUID.
    pub recipient_principal_id: Id,
    /// Target vault UUID.
    pub vault_id: Id,
    /// Target domain (`secret`, `cert`, or `key`).
    pub domain: ShareDomain,
    /// Target item UUID.
    pub item_id: Id,
    /// Pinned item `row_version` (any later mutation invalidates the link).
    pub pinned_row_version: u64,
    /// Fixed projection: canonical targets (`value`, `notes`) and/or named field keys.
    #[serde(default)]
    pub projection: Vec<String>,
    /// Lifetime in seconds (`<= MAX_MEMBER_SHARE_TTL_SECS`); alternative to `expires_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Optional maximum view count (`1..=1000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_views: Option<u64>,
    /// Optional RFC3339 expiry timestamp; alternative to `ttl_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `POST /api/v1/member-shares/redeem` request (opaque bearer token in the JSON body, never on `GET`).
pub struct MemberShareRedeemDto {
    /// Opaque high-entropy share token (delivered once via URL `#fragment`; redacted in `Debug`).
    pub token: WireSecretText,
}

impl Serialize for MemberShareRedeemDto {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Inner<'a> {
            token: &'a WireSecretText,
        }
        Inner { token: &self.token }.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MemberShareRedeemDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Inner {
            token: WireSecretText,
        }
        Ok(Self {
            token: Inner::deserialize(deserializer)?.token,
        })
    }
}

impl fmt::Debug for MemberShareRedeemDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberShareRedeemDto")
            .field("token", &"[redacted]")
            .finish()
    }
}

/// `POST /api/v1/member-shares/redeem` response (redacted in `Debug`).
#[derive(Serialize, Deserialize)]
pub struct MemberShareRedeemResponseDto {
    /// Share UUID.
    pub share_id: Id,
    /// Target vault UUID.
    pub vault_id: Id,
    /// Target domain.
    pub domain: ShareDomain,
    /// Target item UUID.
    pub item_id: Id,
    /// Pinned item `row_version`.
    pub pinned_row_version: u64,
    /// Granted projection targets.
    #[serde(default)]
    pub projection: Vec<String>,
    /// Revealed primary value bytes (secret projection only; redacted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<WireSecretBytes>,
    /// Revealed named fields (secret projection only).
    #[serde(default)]
    pub fields: Vec<SecretFieldDto>,
    /// Revealed public cert leaf bytes (cert projection only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf: Option<Base64Bytes>,
    /// Revealed public key material (key projection only; never private raw/CA keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_blob: Option<Base64Bytes>,
}

impl fmt::Debug for MemberShareRedeemResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberShareRedeemResponseDto")
            .field("share_id", &self.share_id)
            .field("vault_id", &self.vault_id)
            .field("domain", &self.domain)
            .field("item_id", &self.item_id)
            .field("pinned_row_version", &self.pinned_row_version)
            .field("projection", &self.projection)
            .field("has_value", &self.value.is_some())
            .field("field_count", &self.fields.len())
            .field("has_leaf", &self.leaf.is_some())
            .field("has_public_blob", &self.public_blob.is_some())
            .finish()
    }
}

/// Change-log entry DTO (`vault_change_log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeLogEntryDto {
    /// Monotonic per-vault sync sequence.
    pub sync_seq: u64,
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Optional group UUID for group-scoped changes.
    pub group_id: Option<Id>,
    /// Mutated entity kind.
    pub entity_kind: ChangeEntityKind,
    /// Mutated entity UUID.
    pub entity_id: Id,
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
    /// Ordered change-log entries.
    pub changes: Vec<ChangeLogEntryDto>,
}

/// Audit-log entry DTO (`vault_audit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntryDto {
    /// Audit row UUID.
    pub id: Id,
    /// Hash-chain sequence (`>= 1`).
    pub chain_seq: u64,
    /// Optional scope UUID.
    pub scope_id: Option<Id>,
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

// ---------------------------------------------------------------------------
// vg:// resolution & search DTOs
// ---------------------------------------------------------------------------

/// `POST /api/v1/vg/resolve` request (carries the full `vg://` URI in a redacted body,
/// because HTTP URLs strip `#fragments`).
#[derive(Serialize, Deserialize)]
pub struct VgResolveRequest {
    /// Full canonical `vg://` URI (redacted in `Debug`).
    pub uri: String,
}

impl fmt::Debug for VgResolveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VgResolveRequest")
            .field("uri", &"[redacted]")
            .finish()
    }
}

/// `POST /api/v1/vg/resolve` response.
///
/// Exactly one value arm is populated for native secrets: `value_bytes` for the
/// primary value, `value_text` for `username` / `url` / `notes` / custom fields,
/// or `attachment` metadata for `#attachment:<name>` selectors (blob download
/// remains a separate capability-gated route). Redacted in `Debug`.
#[derive(Default, Serialize, Deserialize)]
pub struct VgResolveResponse {
    /// Canonical wire URI that was resolved.
    pub uri: String,
    /// Canonical policy target (`value`, `username`, `url`, `notes`, a field key,
    /// or `attachment:<name>`).
    pub canonical_target: String,
    /// Resolved secret UUID, when native.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Id>,
    /// Resolved vault UUID, when native.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<Id>,
    /// Full canonical secret key.
    #[serde(default)]
    pub key: String,
    /// Primary value bytes (no-selector and `#value` resolutions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_bytes: Option<WireSecretBytes>,
    /// Text value (`username` / `url` / `notes` / custom field resolutions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_text: Option<WireSecretText>,
    /// Attachment manifest for `#attachment:<name>` resolutions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<AttachmentMetaDto>,
}

impl fmt::Debug for VgResolveResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VgResolveResponse")
            .field("canonical_target", &self.canonical_target)
            .field("secret_id", &self.secret_id)
            .field("vault_id", &self.vault_id)
            .field("key", &self.key)
            .field("has_value_bytes", &self.value_bytes.is_some())
            .field("has_value_text", &self.value_text.is_some())
            .field("attachment", &self.attachment)
            .finish_non_exhaustive()
    }
}

/// One authorized search hit (metadata only; never sealed values or plain fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHitDto {
    /// Secret UUID.
    pub secret_id: Id,
    /// Vault UUID.
    pub vault_id: Id,
    /// Full canonical secret key.
    pub key: String,
    /// Leaf segment.
    pub leaf_key: String,
    /// Parent group UUID (`None` = root).
    pub group_id: Option<Id>,
    /// Template identifier.
    pub secret_type: String,
    /// Strict `key=value` tags.
    #[serde(default)]
    pub tags: Vec<SecretTagDto>,
    /// Plaintext username, when set.
    pub username: Option<String>,
    /// Derived canonical URL origin, when applicable.
    pub url_origin: Option<String>,
    /// Field keys / metadata surfaces that matched.
    #[serde(default)]
    pub matched_fields: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_dto_debug_redacts_values() {
        let dto = RevealedSecretDto {
            secret_id: Id::from_u128(1),
            row_version: 1,
            value: WireSecretBytes::new(SecretBytes::from_slice(b"top-secret-value")),
            notes: Some(WireSecretText::from_str_slice("note-secret")),
            fields: Vec::new(),
        };
        let debug = format!("{dto:?}");
        assert!(!debug.contains("top-secret-value"));
        assert!(!debug.contains("note-secret"));
        assert!(debug.contains("[redacted]") || debug.contains("has_notes"));

        let create = CreateSecretDto {
            id: None,
            group_id: None,
            leaf_key: Some("api-key".to_owned()),
            key: None,
            create_missing_groups: false,
            secret_type: "api_key".to_owned(),
            template_revision: 1,
            url: None,
            username: None,
            icon_id: None,
            sort_order: 0,
            disabled: false,
            expires_at: None,
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                b"sk-live-secret",
            ))),
            notes: None,
            fields: Vec::new(),
            tags: Vec::new(),
            value_cipher: None,
            value_seal_id: None,
            value_key_id: None,
            value_outer_key_id: None,
            notes_cipher: None,
            notes_seal_id: None,
            notes_key_id: None,
            notes_outer_key_id: None,
        };
        let debug = format!("{create:?}");
        assert!(!debug.contains("sk-live-secret"));
    }

    #[test]
    fn wire_secret_wrappers_wipe_in_place() {
        let mut text = WireSecretText::from_str_slice("wipe-me-text");
        text.wipe();
        assert_eq!(text.as_secret().as_str(), "");

        let mut bytes = WireSecretBytes::new(SecretBytes::from_slice(b"wipe-me-bytes"));
        bytes.wipe();
        assert!(bytes.as_secret().is_empty());
        assert_eq!(bytes.as_secret().expose(), b"");

        let mut key = WireKeyBytes::new(KeyBytes::new([0xC3; 32]));
        key.wipe();
        assert_eq!(key.as_key().expose(), &[0u8; 32]);

        let mut text2 = WireSecretText::from_str_slice("wipe-me-text");
        text2.zeroize();
        assert_eq!(text2.as_secret().as_str(), "");
    }

    #[test]
    fn secret_tag_dto_accepts_string_and_object_forms() {
        let from_str: SecretTagDto = serde_json::from_str("\"env=prod\"").expect("string tag");
        assert_eq!(from_str.key, "env");
        assert_eq!(from_str.value, "prod");
        let from_obj: SecretTagDto =
            serde_json::from_str("{\"key\":\"env\",\"value\":\"prod\"}").expect("object tag");
        assert_eq!(from_obj, from_str);
        let from_schema: SecretTagDto =
            serde_json::from_str("{\"tag_key\":\"team\",\"tag_value\":\"infra\"}")
                .expect("schema tag");
        assert_eq!(from_schema.as_pair(), "team=infra");
        assert!(serde_json::from_str::<SecretTagDto>("\"prod\"").is_err());
        assert_eq!(
            SecretTagDto::parse_pair(" env = prod=eu ")
                .expect("pair")
                .as_pair(),
            "env=prod=eu"
        );
    }

    #[test]
    fn create_secret_address_is_mutually_exclusive() {
        let mut dto = CreateSecretDto {
            id: None,
            group_id: None,
            leaf_key: Some("stripe-key".to_owned()),
            key: None,
            create_missing_groups: false,
            secret_type: "api_key".to_owned(),
            template_revision: 1,
            url: None,
            username: None,
            icon_id: None,
            sort_order: 0,
            disabled: false,
            expires_at: None,
            value: None,
            notes: None,
            fields: Vec::new(),
            tags: Vec::new(),
            value_cipher: None,
            value_seal_id: None,
            value_key_id: None,
            value_outer_key_id: None,
            notes_cipher: None,
            notes_seal_id: None,
            notes_key_id: None,
            notes_outer_key_id: None,
        };
        let by_group = dto.address().expect("by-group");
        assert!(!by_group.is_by_key());
        assert_eq!(by_group.explicit_group_id(), None);

        dto.leaf_key = None;
        dto.key = Some("prod/api/stripe-key".to_owned());
        dto.create_missing_groups = true;
        let by_key = dto.address().expect("by-key");
        assert!(by_key.is_by_key());
        assert!(by_key.create_missing_groups());
        assert_eq!(by_key.leaf_key().as_str(), "stripe-key");

        dto.group_id = Some(Id::from_u128(5));
        assert_eq!(dto.address(), Err(StoreError::Invalid));
    }

    #[test]
    fn template_dto_round_trips_manifest() {
        let manifest = crate::templates::builtin_templates()
            .into_iter()
            .find(|m| m.secret_type == "ssh")
            .expect("ssh template");
        let dto = TemplateDto::from_manifest(&manifest);
        assert_eq!(dto.to_manifest().expect("manifest"), manifest);
        let json = serde_json::to_string(&dto).expect("json");
        let back: TemplateDto = serde_json::from_str(&json).expect("parse json");
        assert_eq!(back, dto);
    }

    #[test]
    fn vg_resolve_debug_redacts_uri_and_values() {
        let response = VgResolveResponse {
            uri: "vg://prod/db/postgres#password".to_owned(),
            canonical_target: "value".to_owned(),
            secret_id: Some(Id::from_u128(1)),
            vault_id: Some(Id::from_u128(2)),
            key: "db/postgres".to_owned(),
            value_bytes: Some(WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t"))),
            value_text: None,
            attachment: None,
        };
        let debug = format!("{response:?}");
        assert!(!debug.contains("s3cr3t"));
        assert!(debug.contains("db/postgres"));
    }
}
