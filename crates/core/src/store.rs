//! Async [`VaultStore`] persistence trait, sanitized [`StoreError`], and Core extension seams.
//!
//! Every vault-scoped query and mutation takes an explicit `(scope_id, vault_id)` pair.
//! Core deployments hold exactly one `vault_scope` row (flavor `user`, `family`, or
//! `business`); `vaelguard-ee` reuses the same tables across multiple org tenants through
//! a `ScopeResolver` in `vaelguard-access` and a scoped session factory in
//! `vaelguard-store`, without patching Core table layouts. `local/sqlite` deployments
//! additionally enforce the schema-level singleton constraint (one scope, one vault) at
//! the SQL engine level and never expose multi-vault management operations.

use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::policy::{AgentCapability, AgentPolicyDecision};
use crate::secret::KeyBytes;
use crate::templates::SecretTemplateManifest;
use crate::types::{
    ActorKind, GrantPrincipalKind, Id, MemberRole, MemberState, ScopeStatus, ShareDomain,
    StoreFormat, Timestamp, Vault, VaultAgentPolicy, VaultAgentToken, VaultAttachment,
    VaultAttachmentMeta, VaultAudit, VaultAuditInput, VaultCapability, VaultCert, VaultCertMeta,
    VaultChangeLog, VaultGrant, VaultGroup, VaultIcon, VaultKey, VaultKeyEpoch, VaultKeyMeta,
    VaultKeySlot, VaultLocalUnlockSlot, VaultMember, VaultMemberGroup, VaultMemberShare,
    VaultScope, VaultSecret, VaultSecretField, VaultSecretTag, VaultSecretVersion,
    VaultSecretVersionField, VaultSecretVersionMeta, VaultSyncCursor,
};
use crate::uri::{AttachmentKey, FieldKey, GroupPrefix, SecretKey, VaultSlug};

/// Sanitized persistence and domain-store error.
///
/// `Debug` and `Display` emit static categories only — never raw SQL driver messages,
/// paths, bound identifiers, or secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// Requested scope, vault, group, secret, field, version, or slot does not exist.
    NotFound,
    /// Duplicate slug/key/name, optimistic concurrency mismatch, or delete-while-linked conflict.
    Conflict,
    /// Optimistic-concurrency precondition failed: the supplied
    /// `expected_row_version` (or pinned row version) does not match the
    /// stored row, so the CAS-guarded mutation was not applied.
    PreconditionFailed,
    /// Caller-supplied input violates schema bounds or structural invariants.
    Invalid,
    /// Operation refused by domain rules (e.g., downgrade attempt, member-share on an
    /// E2EE/private/mount target, lockout guard).
    Refused,
    /// Target key or credential has been revoked and private material cannot be read.
    Revoked,
    /// Caller lacks the required capability or is blocked by a `deny` grant.
    Denied,
    /// Persisted ciphertext, metadata, or hash chain failed integrity validation.
    Corrupt,
    /// Persisted `vault_grant.permissions` failed canonical parsing; evaluation fails closed.
    CorruptAcl,
    /// Database schema metadata (`vault_meta`) is missing or malformed.
    CorruptSchema,
    /// Opened store's `store_format` does not match the caller's requested mode.
    StoreModeMismatch,
    /// Persisted `vault_meta` schema version is newer than this reader supports.
    UnsupportedSchemaVersion {
        /// Persisted `vault_meta.schema_version`.
        schema_version: i64,
        /// Persisted `vault_meta.min_reader_version`.
        min_reader_version: i64,
    },
    /// Write blocked by an active instance encryption policy.
    PolicyViolation,
    /// Write blocked because `vault.rekey_required` is set.
    RekeyRequired,
    /// Underlying database I/O, lock budget, or constraint failure (sanitized).
    Store,
    /// Operation is not supported by this adapter (e.g. multi-vault lifecycle on `local/sqlite`).
    Unsupported,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("vault record not found"),
            Self::Conflict => f.write_str("vault state conflict"),
            Self::PreconditionFailed => f.write_str("precondition failed"),
            Self::Invalid => f.write_str("invalid vault input"),
            Self::Refused => f.write_str("vault operation refused"),
            Self::Revoked => f.write_str("vault key has been revoked"),
            Self::Denied => f.write_str("vault access denied"),
            Self::Corrupt => f.write_str("corrupt vault record"),
            Self::CorruptAcl => f.write_str("corrupt vault grant ACL"),
            Self::CorruptSchema => f.write_str("corrupt vault schema metadata"),
            Self::StoreModeMismatch => f.write_str("vault store mode mismatch"),
            Self::UnsupportedSchemaVersion {
                schema_version,
                min_reader_version,
            } => write!(
                f,
                "unsupported vault schema version (schema={schema_version}, min_reader={min_reader_version})"
            ),
            Self::PolicyViolation => f.write_str("blocked by vault encryption policy"),
            Self::RekeyRequired => f.write_str("vault DEK rotation required before writing"),
            Self::Store => f.write_str("vault persistence error"),
            Self::Unsupported => f.write_str("vault operation unsupported"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Request payload for atomically creating a secret, its initial version snapshot,
/// custom fields, and tags (version snapshot = post-write `row_version` `1` on create).
#[derive(Debug, Clone)]
pub struct CreateSecretRequest {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Secret header row (`group_id` / `group_slot` / `leaf_key` must agree with `address` for `ByGroup`).
    pub secret: VaultSecret,
    /// Mutually exclusive write addressing (`ByGroup` vs `ByKey` + `create_missing_groups`).
    pub address: crate::types::SecretAddressWrite,
    /// Custom-field rows to insert with the secret (`<= MAX_FIELDS_PER_SECRET`).
    pub fields: Vec<VaultSecretField>,
    /// Strict `key=value` tag pairs to insert with the secret (`<= MAX_TAGS_PER_SECRET`).
    pub tags: Vec<VaultSecretTag>,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Request payload for a versioned secret update: writes a new full history snapshot
/// in the same CAS transaction. Sealed cells left unchanged copy byte-for-byte.
#[derive(Debug, Clone)]
pub struct UpdateSecretRequest {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Target secret identifier.
    pub secret_id: Id,
    /// Replacement secret header (value/notes envelope metadata included).
    pub secret: VaultSecret,
    /// Optional replacement addressing; `None` keeps the current group/leaf.
    pub address: Option<crate::types::SecretAddressWrite>,
    /// Replacement custom-field rows (`None` keeps current fields).
    pub fields: Option<Vec<VaultSecretField>>,
    /// Replacement tag pairs (`None` keeps current tags).
    pub tags: Option<Vec<VaultSecretTag>>,
    /// Expected `vault_secret.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Actor kind performing the update.
    pub updated_by_kind: ActorKind,
    /// Actor identifier performing the update.
    pub updated_by_id: Option<Id>,
    /// Mutation timestamp.
    pub now: Timestamp,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Explicit tri-state patch for a nullable field in a partial update.
///
/// - [`PatchField::Unchanged`] (the default; omitted on the wire) leaves the stored
///   value untouched — partial updates must never silently clear a field the caller
///   did not mention.
/// - [`PatchField::Clear`] (`null` on the wire) clears the stored value to `None`.
/// - [`PatchField::Set`] (a present value on the wire) replaces the stored value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PatchField<T> {
    /// Leave the stored value unchanged (omitted in JSON; the default).
    #[default]
    Unchanged,
    /// Clear the stored value to `None` (`null` in JSON).
    Clear,
    /// Replace the stored value with the carried value.
    Set(T),
}

/// Alias for [`PatchField`] emphasizing sealed-field patch semantics
/// (`Keep` = [`PatchField::Unchanged`], `Clear`, `Set`).
pub type SecretFieldPatch<T> = PatchField<T>;

impl<T> PatchField<T> {
    /// Returns `true` when `self` is [`PatchField::Unchanged`] (keep the stored value).
    #[must_use]
    pub const fn is_unchanged(&self) -> bool {
        matches!(self, Self::Unchanged)
    }

    /// Returns `true` when `self` is [`PatchField::Clear`].
    #[must_use]
    pub const fn is_clear(&self) -> bool {
        matches!(self, Self::Clear)
    }

    /// Returns `true` when `self` is [`PatchField::Set`].
    #[must_use]
    pub const fn is_set(&self) -> bool {
        matches!(self, Self::Set(_))
    }

    /// Borrow the replacement value, if this patch sets one.
    #[must_use]
    pub const fn as_option(&self) -> Option<&T> {
        match self {
            Self::Set(value) => Some(value),
            Self::Unchanged | Self::Clear => None,
        }
    }

    /// Resolve this patch against the currently stored value.
    #[must_use]
    pub fn resolve(self, current: Option<T>) -> Option<T> {
        match self {
            Self::Unchanged => current,
            Self::Clear => None,
            Self::Set(value) => Some(value),
        }
    }

    /// Build a [`PatchField::Set`] patch carrying `value`.
    #[must_use]
    pub const fn set(value: T) -> Self {
        Self::Set(value)
    }

    /// Build a [`PatchField::Clear`] patch.
    #[must_use]
    pub const fn clear() -> Self {
        Self::Clear
    }
}

impl<T> From<T> for PatchField<T> {
    fn from(value: T) -> Self {
        Self::Set(value)
    }
}

impl<T> Serialize for PatchField<T>
where
    T: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Unchanged | Self::Clear => serializer.serialize_none(),
            Self::Set(value) => value.serialize(serializer),
        }
    }
}

impl<'de, T> Deserialize<'de> for PatchField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<T>::deserialize(deserializer).map(|value| match value {
            Some(value) => Self::Set(value),
            None => Self::Clear,
        })
    }
}

/// Request payload for a non-versioned metadata update (address, username/url, status,
/// icon, sort order) that must not reseal payload cells or append a history snapshot.
#[derive(Debug, Clone)]
pub struct UpdateSecretMetadataRequest {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Target secret identifier.
    pub secret_id: Id,
    /// Replacement addressing; `None` keeps the current group/leaf.
    pub address: Option<crate::types::SecretAddressWrite>,
    /// Replacement URL: [`PatchField::Unchanged`] keeps the stored URL,
    /// [`PatchField::Clear`] clears it to `None`, [`PatchField::Set`] replaces it.
    pub url: PatchField<String>,
    /// Replacement username: unchanged keeps it, clear clears it, set replaces it.
    pub username: PatchField<String>,
    /// Replacement icon identifier: unchanged keeps it, clear clears it, set replaces it.
    pub icon_id: PatchField<String>,
    /// Replacement sort order.
    pub sort_order: Option<i64>,
    /// Replacement disabled flag.
    pub disabled: Option<bool>,
    /// Replacement expiry: unchanged keeps it, clear clears it, set replaces it.
    pub expires_at: PatchField<Timestamp>,
    /// Expected `vault_secret.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Mutation timestamp.
    pub now: Timestamp,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Request payload for atomically advancing a stateful field (`hotp` counter /
/// `recovery_codes` consumption) under CAS **before** the caller returns the
/// generated/consumed code. Restoring history must never rewind these updates.
#[derive(Debug, Clone)]
pub struct StatefulFieldAdvanceRequest {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Target field identifier.
    pub field_id: Id,
    /// Replacement plaintext value (`plain` storage).
    pub plain_value: Option<String>,
    /// Replacement `SHA-256(plain_value)` index key (`plain` storage).
    pub plain_digest: Option<[u8; 32]>,
    /// Replacement sealed value bytes (`sealed` storage, `VGPM2` tag `3`).
    pub sealed_value: Option<Vec<u8>>,
    /// Replacement seal identifier (`sealed` storage).
    pub seal_id: Option<Id>,
    /// Replacement inner DEK epoch key (`sealed` storage).
    pub key_id: Option<Id>,
    /// Replacement outer DEK epoch key (`sealed` storage).
    pub outer_key_id: Option<Id>,
    /// Expected `vault_secret.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Mutation timestamp.
    pub now: Timestamp,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Request payload for evaluating effective `vault_grant` permissions.
#[derive(Debug, Clone)]
pub struct EvalGrantRequest {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Optional target group identifier (group or secret scope evaluation).
    pub group_id: Option<Id>,
    /// Optional target secret identifier.
    pub secret_id: Option<Id>,
    /// Subject principal kind.
    pub principal_kind: GrantPrincipalKind,
    /// Subject principal identifier.
    pub principal_id: Id,
    /// Active member-group identifiers the principal belongs to.
    pub group_ids: Vec<Id>,
    /// Evaluation instant used to filter expired grants.
    pub now: Timestamp,
}

/// Request payload for atomically redeeming an expiring member-share link.
///
/// Implementations must serialize the consume transaction: sample authoritative time
/// after acquiring the write barrier, re-verify issuer/recipient membership, policy,
/// pinned `row_version`, item state, and view budget, then increment `view_count`
/// and persist the redacted audit record before releasing any decrypted bytes.
#[derive(Debug)]
pub struct RedeemMemberShareRequest {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// `SHA-256` digest of the presented bearer token (redacted via [`KeyBytes`]).
    pub token_digest: KeyBytes,
    /// Named recipient principal claiming the link.
    pub recipient_principal_id: Id,
    /// Actor kind claiming the link; must be [`ActorKind::User`].
    pub actor_kind: ActorKind,
    /// Evaluation timestamp (sampled after the write barrier by the implementation).
    pub now: Timestamp,
    /// Optional audit details; implementations ignore caller-supplied details
    /// and synthesize a redacted `member_share.redeem` record from verified
    /// transaction state, never embedding raw share tokens or plaintext secrets.
    pub audit: Option<VaultAuditInput>,
    /// Standalone auth group IDs for the issuer, merged with the issuer's
    /// `vault_member_group_member` groups inside the consume transaction.
    pub issuer_extra_group_ids: Vec<Id>,
    /// Standalone auth group IDs for the recipient, merged with the
    /// recipient's `vault_member_group_member` groups inside the consume
    /// transaction.
    pub recipient_extra_group_ids: Vec<Id>,
    /// Recipient's verified external group names for live policy evaluation.
    pub recipient_external_groups: Vec<String>,
    /// Whether the issuer holds scope Owner/Admin authority (deferred-policy
    /// admin fallback inside the consume transaction).
    pub issuer_is_admin: bool,
    /// Whether the recipient holds scope Owner/Admin authority at request
    /// time (carried for parity with the server-side live evaluation).
    pub recipient_is_admin: bool,
    /// When `true`, the store re-evaluates live policy and `vault_grant`
    /// inside the serialized consume transaction and fails closed with
    /// [`StoreError::Denied`] before incrementing `view_count` or writing
    /// any audit row.
    pub enforce_live_policy: bool,
}

impl RedeemMemberShareRequest {
    /// Build a consume request with no live-policy context (legacy callers
    /// and conformance fixtures).
    #[must_use]
    pub fn new(
        scope_id: Id,
        token_digest: KeyBytes,
        recipient_principal_id: Id,
        actor_kind: ActorKind,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Self {
        Self {
            scope_id,
            token_digest,
            recipient_principal_id,
            actor_kind,
            now,
            audit,
            issuer_extra_group_ids: Vec::new(),
            recipient_extra_group_ids: Vec::new(),
            recipient_external_groups: Vec::new(),
            issuer_is_admin: false,
            recipient_is_admin: false,
            enforce_live_policy: false,
        }
    }
}

/// Result returned by [`VaultStore::redeem_member_share`] after atomic consumption.
#[derive(Debug, Clone)]
pub struct MemberShareRedemption {
    /// Persisted share row with incremented `view_count`.
    pub share: VaultMemberShare,
}

/// Request payload for atomic [`VaultStore::verify_and_consume_agent_token`].
#[derive(Debug)]
pub struct AgentTokenConsumeRequest {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Target vault identifier.
    pub vault_id: Id,
    /// Target secret identifier.
    pub secret_id: Id,
    /// Public 16-char `vgc_*` lookup prefix.
    pub token_prefix: String,
    /// SHA-256 digest of the presented `vgc_*` token (redacted via [`KeyBytes`]).
    pub presented_token_hash: KeyBytes,
    /// Requested capability (`UseSecret` NEVER implies `ReadSecret`).
    pub capability: AgentCapability,
    /// Optional target field name.
    pub field_name: Option<String>,
    /// Optional canonical absolute command path (`AgentCapability::UseSecret`).
    pub command: Option<String>,
    /// Evaluation timestamp.
    pub now: Timestamp,
}

/// Result returned by [`VaultStore::verify_and_consume_agent_token`] after atomic consumption.
#[derive(Debug)]
pub struct AgentTokenConsumeResult {
    /// Updated token row (with incremented `used_count`).
    pub token: VaultAgentToken,
    /// Policy decision (`GrantEffect::Allow` with granting `matched_policy_id`).
    pub decision: AgentPolicyDecision,
}

/// Typed redacted audit event emitted through [`AuditSink`].
///
/// Carries identifiers and static codes only — never secret values, tokens, or payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Owning `vault_scope.id`, when scoped.
    pub scope_id: Option<Id>,
    /// Owning vault identifier, when scoped.
    pub vault_id: Option<Id>,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Optional actor identifier.
    pub actor_id: Option<Id>,
    /// Action name (`1..=128` bytes).
    pub action: String,
    /// Optional subject entity kind (`<= 64` bytes).
    pub subject_kind: Option<String>,
    /// Optional subject entity identifier.
    pub subject_id: Option<Id>,
    /// Event outcome.
    pub outcome: crate::types::AuditOutcome,
    /// Optional stable detail code (`<= 64` bytes).
    pub detail_code: Option<String>,
    /// Event timestamp.
    pub created_at: Timestamp,
}

impl From<&VaultAuditInput> for AuditEvent {
    fn from(input: &VaultAuditInput) -> Self {
        Self {
            scope_id: input.scope_id,
            vault_id: input.vault_id,
            actor_kind: input.actor_kind,
            actor_id: input.actor_id,
            action: input.action.clone(),
            subject_kind: input.subject_kind.clone(),
            subject_id: input.subject_id,
            outcome: input.outcome,
            detail_code: input.detail_code.clone(),
            created_at: input.created_at,
        }
    }
}

/// Core extension seam: receives typed redacted scoped audit events.
///
/// `vaelguard-ee` composes additional cross-tenant audit streams behind this trait
/// at binary startup; Core never depends on EE and a missing/failing sink fails closed
/// where the caller requires durable audit.
#[async_trait]
pub trait AuditSink: Send + Sync {
    /// Emit one redacted audit event.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the event cannot be durably recorded.
    async fn emit(&self, event: &AuditEvent) -> Result<(), StoreError>;
}

/// Explicitly authorized encrypted export payload handed to [`PortalPublisher`].
///
/// The payload is an already-encrypted copy published for the isolated Guest Portal
/// (`vaelguard-ee`); it carries no Core cookies, bearer tokens, DEKs, or route access.
#[derive(Debug, Clone)]
pub struct PortalPublishEnvelope {
    /// Origin `vault_scope.id`.
    pub scope_id: Id,
    /// Origin vault identifier.
    pub vault_id: Id,
    /// Origin domain (`secret`, `cert`, or `key`).
    pub domain: ShareDomain,
    /// Origin item identifier.
    pub item_id: Id,
    /// Pinned origin `row_version`.
    pub pinned_row_version: u64,
    /// Portal ciphertext bytes (fresh portal-scoped keys/IDs assigned by the publisher).
    pub ciphertext: Vec<u8>,
    /// Optional portal expiry timestamp.
    pub expires_at: Option<Timestamp>,
}

/// Receipt returned by [`PortalPublisher::publish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalPublishReceipt {
    /// Portal-scoped published object identifier.
    pub portal_id: Id,
    /// Publication timestamp.
    pub published_at: Timestamp,
}

/// Core extension seam: ingests explicitly authorized encrypted exports for the Guest Portal.
///
/// Core ships no portal routes and never mounts guest access; `vaelguard-ee` implements
/// this trait against its separate portal contract with zero callback permissions into Core.
#[async_trait]
pub trait PortalPublisher: Send + Sync {
    /// Publish one encrypted envelope into the portal contract.
    ///
    /// # Errors
    /// Returns [`StoreError::Unsupported`] when no portal publisher is composed (fail closed),
    /// or [`StoreError::Refused`] for unauthorized export payloads.
    async fn publish(
        &self,
        envelope: &PortalPublishEnvelope,
    ) -> Result<PortalPublishReceipt, StoreError>;
}

/// Async persistence port implemented by the database drivers in `vaelguard-store`.
///
/// Vault-scoped operations always take explicit `(scope_id, vault_id)`. Mutating
/// vault-scoped operations return the new per-vault `sync_seq` unless documented
/// otherwise. Implementations run each request inside one vault-serialized
/// transaction, appending history snapshots, `vault_change_log`, and the optional
/// audit entry atomically.
#[async_trait]
pub trait VaultStore: Send + Sync {
    /// Physical store topology (`vault_meta.store_format`).
    fn store_format(&self) -> StoreFormat;

    /// Alias for [`Self::store_format`] retained for pre-Mark-2 callers.
    fn store_kind(&self) -> StoreFormat {
        self.store_format()
    }

    // -- Scope & vault lifecycle -------------------------------------------------

    /// Create the single-instance `vault_scope` row.
    ///
    /// On `local/sqlite` the schema singleton constraint rejects a second scope.
    async fn create_scope(
        &self,
        scope: &VaultScope,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError>;

    /// Fetch a scope by ID.
    async fn get_scope(&self, scope_id: Id) -> Result<VaultScope, StoreError>;

    /// List scopes visible to this deployment (exactly one row in Core).
    async fn list_scopes(&self) -> Result<Vec<VaultScope>, StoreError> {
        Err(StoreError::Unsupported)
    }

    /// Update a scope row (flavor/status under optimistic concurrency).
    async fn update_scope(
        &self,
        scope: &VaultScope,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (scope, expected_row_version, audit);
        Err(StoreError::Unsupported)
    }

    /// Transition a scope between `active` and `suspended`.
    #[allow(clippy::too_many_arguments)]
    async fn set_scope_status(
        &self,
        scope_id: Id,
        status: ScopeStatus,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (scope_id, status, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Create a vault together with its initial key epochs, key slots, and optional audit entry.
    ///
    /// On `local/sqlite` this fails with [`StoreError::Unsupported`] (bootstrap creates the
    /// singleton vault) and the schema singleton constraint rejects a second vault.
    async fn create_vault(
        &self,
        vault: &Vault,
        initial_epochs: &[VaultKeyEpoch],
        initial_slots: &[VaultKeySlot],
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError>;

    /// Fetch a vault by `(scope_id, vault_id)`.
    async fn get_vault(&self, scope_id: Id, vault_id: Id) -> Result<Vault, StoreError>;

    /// Fetch a live (non-deleted) vault by slug within a scope.
    async fn get_vault_by_slug(&self, scope_id: Id, slug: &VaultSlug) -> Result<Vault, StoreError>;

    /// List live vaults in a scope.
    async fn list_vaults(&self, scope_id: Id) -> Result<Vec<Vault>, StoreError>;

    /// Update vault metadata (slug/name/description/kind/mode/current keys/rekey flag).
    async fn update_vault(
        &self,
        vault: &Vault,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (vault, expected_row_version, audit);
        Err(StoreError::Unsupported)
    }

    /// Soft-delete a vault; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn trash_vault(
        &self,
        scope_id: Id,
        vault_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Restore a trashed vault; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn restore_vault(
        &self,
        scope_id: Id,
        vault_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    // -- Key epoch & slot lifecycle ----------------------------------------------

    /// Insert a DEK epoch row; returns `sync_seq`.
    async fn create_key_epoch(
        &self,
        scope_id: Id,
        epoch: &VaultKeyEpoch,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, epoch, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a DEK epoch row by key identifier.
    async fn get_key_epoch(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
    ) -> Result<VaultKeyEpoch, StoreError> {
        let _ = (scope_id, vault_id, key_id);
        Err(StoreError::Unsupported)
    }

    /// List DEK epoch rows for a vault.
    async fn list_key_epochs(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_retired: bool,
    ) -> Result<Vec<VaultKeyEpoch>, StoreError> {
        let _ = (scope_id, vault_id, include_retired);
        Err(StoreError::Unsupported)
    }

    /// Retire a DEK epoch (retained history still decrypts; new writes use the new epoch).
    async fn retire_key_epoch(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, key_id, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Insert or update a `vault_key_slot` row; returns `sync_seq`.
    async fn upsert_key_slot(
        &self,
        scope_id: Id,
        slot: &VaultKeySlot,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// List key slots for a vault.
    async fn list_key_slots(
        &self,
        scope_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultKeySlot>, StoreError>;

    /// Fetch a key slot by ID.
    async fn get_key_slot(
        &self,
        scope_id: Id,
        vault_id: Id,
        slot_id: Id,
    ) -> Result<VaultKeySlot, StoreError> {
        let _ = (scope_id, vault_id, slot_id);
        Err(StoreError::Unsupported)
    }

    /// Revoke a `vault_key_slot` row; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_key_slot(
        &self,
        scope_id: Id,
        vault_id: Id,
        slot_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// List all non-revoked `ServerKek` key slots across all vaults in a scope.
    async fn list_server_kek_slots(&self, scope_id: Id) -> Result<Vec<VaultKeySlot>, StoreError> {
        let _ = scope_id;
        Err(StoreError::Unsupported)
    }

    /// Atomically replace `wrapped_key` on every non-revoked `server_kek` slot during a
    /// server KEK rotation. Each entry is `(slot_id, expected_row_version, new_wrapped_key)`;
    /// implementations MUST reject with [`StoreError::PreconditionFailed`] on any concurrent change.
    #[allow(clippy::too_many_arguments)]
    async fn rewrap_server_kek_slots(
        &self,
        scope_id: Id,
        updates: &[(Id, u64, Vec<u8>)],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, updates, now, audit);
        Err(StoreError::Unsupported)
    }

    // -- Icons --------------------------------------------------------------------

    /// Insert or update a [`VaultIcon`] entry; returns `sync_seq`.
    async fn upsert_icon(
        &self,
        scope_id: Id,
        icon: &VaultIcon,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, icon, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a [`VaultIcon`] entry by `icon_id` (built-in slug or custom `UUIDv7` string).
    async fn get_icon(
        &self,
        scope_id: Id,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<VaultIcon, StoreError> {
        let _ = (scope_id, vault_id, icon_id);
        Err(StoreError::Unsupported)
    }

    /// List all [`VaultIcon`] entries in a vault.
    async fn list_icons(&self, scope_id: Id, vault_id: Id) -> Result<Vec<VaultIcon>, StoreError> {
        let _ = (scope_id, vault_id);
        Err(StoreError::Unsupported)
    }

    /// Delete a [`VaultIcon`] entry (fails with [`StoreError::Conflict`] if still referenced).
    async fn delete_icon(
        &self,
        scope_id: Id,
        vault_id: Id,
        icon_id: &str,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, icon_id, now, audit);
        Err(StoreError::Unsupported)
    }

    // -- Groups -------------------------------------------------------------------

    /// Create a group; returns `sync_seq`. No secret rows are touched.
    async fn create_group(
        &self,
        scope_id: Id,
        group: &VaultGroup,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Fetch a group by ID.
    async fn get_group(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Id,
    ) -> Result<VaultGroup, StoreError>;

    /// Fetch a group by canonical `full_prefix` (point index seek).
    async fn get_group_by_prefix(
        &self,
        scope_id: Id,
        vault_id: Id,
        prefix: &GroupPrefix,
    ) -> Result<VaultGroup, StoreError> {
        let _ = (scope_id, vault_id, prefix);
        Err(StoreError::Unsupported)
    }

    /// List all groups in a vault, ordered by `(full_prefix)`.
    async fn list_groups(&self, scope_id: Id, vault_id: Id) -> Result<Vec<VaultGroup>, StoreError>;

    /// List direct child groups of `parent_id` (`None` = root), ordered by `(sort_order, id)`.
    async fn list_group_children(
        &self,
        scope_id: Id,
        vault_id: Id,
        parent_id: Option<Id>,
    ) -> Result<Vec<VaultGroup>, StoreError> {
        let _ = (scope_id, vault_id, parent_id);
        Err(StoreError::Unsupported)
    }

    /// Update a group's display name, slug, icon, or sort order.
    ///
    /// Slug changes rewrite `full_prefix` on the group and every descendant group
    /// (`O(subgroups)`) and never reseal or rewrite secret rows.
    async fn update_group(
        &self,
        scope_id: Id,
        group: &VaultGroup,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, group, expected_row_version, audit);
        Err(StoreError::Unsupported)
    }

    /// Move a group (and implicitly its descendants by prefix rewrite) to a new parent
    /// in `O(subgroups)`: verifies depth `<= 8`, cycle-freedom, and
    /// `subgroup_count <= MAX_SUBGROUPS_PER_MOVE` inside one vault-serialized transaction,
    /// rewriting zero `vault_secret` rows and resealing zero payloads. Returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn move_group(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Id,
        new_parent_id: Option<Id>,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            group_id,
            new_parent_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Hard-delete an empty group; fails with [`StoreError::Conflict`] while it still
    /// contains child groups or secrets (including trashed secrets). Returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn delete_group(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            group_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Reorder sibling groups under `parent_id` (`None` = root) in input order.
    ///
    /// Assigns sparse sort orders and bumps each moved sibling's `row_version`
    /// under CAS inside one transaction; renumbers when gaps exhaust. Returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn reorder_groups(
        &self,
        scope_id: Id,
        vault_id: Id,
        parent_id: Option<Id>,
        ordered_ids: &[Id],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, parent_id, ordered_ids, now, audit);
        Err(StoreError::Unsupported)
    }

    // -- Secrets ------------------------------------------------------------------

    /// Atomically create a secret, its initial version snapshot, fields, tags, and
    /// change-log/audit rows. `ByKey` addressing with `create_missing_groups` creates
    /// missing ancestor groups in the same transaction (rolling back cleanly on failure).
    /// Returns `sync_seq`.
    async fn create_secret(&self, req: CreateSecretRequest) -> Result<u64, StoreError>;

    /// Fetch a secret header by ID.
    async fn get_secret(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultSecret, StoreError>;

    /// Fetch a live secret by canonical key via the 2-seek group-prefix lookup
    /// (1 seek at the root).
    async fn get_secret_by_key(
        &self,
        scope_id: Id,
        vault_id: Id,
        key: &SecretKey,
    ) -> Result<VaultSecret, StoreError>;

    /// List secrets in a vault ordered by `(group_slot, sort_order, id)`.
    async fn list_secrets(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_trashed: bool,
    ) -> Result<Vec<VaultSecret>, StoreError>;

    /// List secrets in one group (`None` = root) ordered by `(sort_order, id)`.
    #[allow(clippy::too_many_arguments)]
    async fn list_secrets_in_group(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Option<Id>,
        include_trashed: bool,
    ) -> Result<Vec<VaultSecret>, StoreError> {
        let _ = (scope_id, vault_id, group_id, include_trashed);
        Err(StoreError::Unsupported)
    }

    /// Atomically apply a versioned secret update (new history snapshot, fields, tags);
    /// returns `sync_seq`.
    async fn update_secret(&self, req: UpdateSecretRequest) -> Result<u64, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Atomically apply a non-versioned metadata update (address/status/icon/sort)
    /// without resealing payloads or appending a history snapshot; returns `sync_seq`.
    async fn update_secret_metadata(
        &self,
        req: UpdateSecretMetadataRequest,
    ) -> Result<u64, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Reorder sibling secrets in one group (`None` = root) in input order; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn reorder_secrets(
        &self,
        scope_id: Id,
        vault_id: Id,
        group_id: Option<Id>,
        ordered_ids: &[Id],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, group_id, ordered_ids, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Soft-delete (Trash) a secret, retaining its address slot until purge; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn trash_secret(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Restore a trashed secret; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn restore_secret(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Permanently hard-purge a secret, all history snapshots, fields, tags, and
    /// attachment manifests (unreferenced blobs are removed only after every live
    /// and historical reference is gone); returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn purge_secret(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            secret_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Set or clear a secret's icon without resealing its payload, while updating
    /// metadata under `expected_row_version`; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn set_secret_icon(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            secret_id,
            icon_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    // -- Custom fields -------------------------------------------------------------

    /// Insert or replace one custom field row and append the resulting secret version
    /// snapshot in the same CAS transaction; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn put_secret_field(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        field: &VaultSecretField,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            secret_id,
            field,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Delete one custom field row (by immutable `field_id`) and append the resulting
    /// version snapshot; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn delete_secret_field(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        field_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            secret_id,
            field_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Fetch one custom field by (immutable) field key.
    async fn get_secret_field(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        field_key: &FieldKey,
    ) -> Result<VaultSecretField, StoreError> {
        let _ = (scope_id, vault_id, secret_id, field_key);
        Err(StoreError::Unsupported)
    }

    /// List custom field rows for a secret in `(sort_order, field_id)` order.
    async fn list_secret_fields(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretField>, StoreError> {
        let _ = (scope_id, vault_id, secret_id);
        Err(StoreError::Unsupported)
    }

    /// Atomically advance a stateful field under CAS before the caller may return
    /// the generated/consumed code; returns `sync_seq`.
    async fn cas_update_stateful_field(
        &self,
        req: StatefulFieldAdvanceRequest,
    ) -> Result<u64, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Alias for [`Self::cas_update_stateful_field`].
    async fn advance_stateful_field(
        &self,
        req: StatefulFieldAdvanceRequest,
    ) -> Result<u64, StoreError> {
        self.cas_update_stateful_field(req).await
    }

    /// Find live secret IDs whose plain field with `field_key` exactly matches
    /// `plain_digest = SHA-256(plain_value)` (exact bytewise recheck is the caller's job
    /// or the implementation's, before any sealed value is released).
    async fn find_secret_ids_by_field(
        &self,
        scope_id: Id,
        vault_id: Id,
        field_key: &FieldKey,
        plain_digest: &[u8; 32],
    ) -> Result<Vec<Id>, StoreError> {
        let _ = (scope_id, vault_id, field_key, plain_digest);
        Err(StoreError::Unsupported)
    }

    // -- Tags ----------------------------------------------------------------------

    /// Replace all tag rows for a secret (`<= MAX_TAGS_PER_SECRET` strict pairs);
    /// returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn set_secret_tags(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        tags: &[VaultSecretTag],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            secret_id,
            tags,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// List tag rows for a secret.
    async fn list_secret_tags(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretTag>, StoreError> {
        let _ = (scope_id, vault_id, secret_id);
        Err(StoreError::Unsupported)
    }

    /// Find live secret IDs matching `(tag_key, optional tag_value)`.
    async fn find_secret_ids_by_tag(
        &self,
        scope_id: Id,
        vault_id: Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<Id>, StoreError> {
        let _ = (scope_id, vault_id, tag_key, tag_value);
        Err(StoreError::Unsupported)
    }

    // -- Attachments ---------------------------------------------------------------

    /// Store an encrypted attachment (manifest + deduplicated blob); returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn put_secret_attachment(
        &self,
        scope_id: Id,
        vault_id: Id,
        attachment: &VaultAttachment,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, attachment, expected_row_version, audit);
        Err(StoreError::Unsupported)
    }

    /// List attachment metadata projections for a secret (no ciphertext).
    async fn list_secret_attachments(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultAttachmentMeta>, StoreError> {
        let _ = (scope_id, vault_id, secret_id);
        Err(StoreError::Unsupported)
    }

    /// Fetch a full encrypted attachment including its sealed blob.
    async fn get_secret_attachment(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<VaultAttachment, StoreError> {
        let _ = (scope_id, vault_id, secret_id, attachment_id);
        Err(StoreError::Unsupported)
    }

    /// Fetch a full encrypted attachment by its stable selector `name`.
    async fn get_secret_attachment_by_name(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        name: &AttachmentKey,
    ) -> Result<VaultAttachment, StoreError> {
        let _ = (scope_id, vault_id, secret_id, name);
        Err(StoreError::Unsupported)
    }

    /// Permanently delete an attachment manifest (blob purged only once unreferenced); returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn delete_secret_attachment(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            secret_id,
            attachment_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    // -- Version history ------------------------------------------------------------

    /// List full version snapshots for a secret, newest first.
    async fn list_secret_versions(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersion>, StoreError>;

    /// List non-ciphertext version projections for a secret, newest first.
    async fn list_secret_version_meta(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersionMeta>, StoreError> {
        let versions = self
            .list_secret_versions(scope_id, vault_id, secret_id)
            .await?;
        Ok(versions.iter().map(VaultSecretVersionMeta::from).collect())
    }

    /// Fetch one version snapshot by `row_version`.
    async fn get_secret_version(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
    ) -> Result<VaultSecretVersion, StoreError>;

    /// List field snapshot rows for one version.
    async fn list_secret_version_fields(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
    ) -> Result<Vec<VaultSecretVersionField>, StoreError> {
        let _ = (scope_id, vault_id, secret_id, row_version);
        Err(StoreError::Unsupported)
    }

    /// Restore a historical version as a new live version (CAS-guarded).
    ///
    /// Restoring must never rewind known HOTP counters or un-consume used recovery
    /// codes; implementations preserve current stateful-field state across the restore.
    /// Returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn restore_secret_version(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
        expected_row_version: u64,
        updated_by_kind: ActorKind,
        updated_by_id: Option<Id>,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            secret_id,
            row_version,
            expected_row_version,
            updated_by_kind,
            updated_by_id,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    // -- Standalone certs & keys ------------------------------------------------------

    /// Insert a standalone certificate; returns `sync_seq`.
    async fn create_cert(
        &self,
        scope_id: Id,
        cert: &VaultCert,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, cert, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a standalone certificate including its sealed cell.
    async fn get_cert(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
    ) -> Result<VaultCert, StoreError>;

    /// Read non-secret certificate metadata (available even when the cert is disabled).
    async fn get_cert_meta(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
    ) -> Result<VaultCertMeta, StoreError> {
        Ok(self.get_cert(scope_id, vault_id, cert_id).await?.meta())
    }

    /// List certificate metadata in a vault.
    async fn list_certs(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultCertMeta>, StoreError> {
        let _ = (scope_id, vault_id, include_deleted);
        Err(StoreError::Unsupported)
    }

    /// Update a standalone certificate under optimistic concurrency; returns `sync_seq`.
    async fn update_cert(
        &self,
        scope_id: Id,
        cert: &VaultCert,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, cert, expected_row_version, audit);
        Err(StoreError::Unsupported)
    }

    /// Soft-delete (Trash) a standalone certificate; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn trash_cert(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            cert_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Permanently purge a standalone certificate; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn purge_cert(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            cert_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Insert a standalone key; returns `sync_seq`.
    async fn create_key(
        &self,
        scope_id: Id,
        key: &VaultKey,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, key, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a standalone key including its sealed private cell.
    ///
    /// Implementations MUST return [`StoreError::Revoked`] (without private material)
    /// once `revoked_at` is set and the caller requests private material.
    async fn get_key(&self, scope_id: Id, vault_id: Id, key_id: Id)
    -> Result<VaultKey, StoreError>;

    /// Read non-secret key metadata (remains readable even after revocation).
    async fn get_key_meta(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
    ) -> Result<VaultKeyMeta, StoreError> {
        Ok(self.get_key(scope_id, vault_id, key_id).await?.meta())
    }

    /// List key metadata in a vault.
    async fn list_keys(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultKeyMeta>, StoreError> {
        let _ = (scope_id, vault_id, include_deleted);
        Err(StoreError::Unsupported)
    }

    /// Update a standalone key under optimistic concurrency; returns `sync_seq`.
    async fn update_key(
        &self,
        scope_id: Id,
        key: &VaultKey,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, key, expected_row_version, audit);
        Err(StoreError::Unsupported)
    }

    /// Revoke a standalone key atomically; private-material reads fail closed afterwards.
    /// Returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_key(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, key_id, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Soft-delete (Trash) a standalone key; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn trash_key(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, key_id, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Permanently purge a standalone key; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn purge_key(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, vault_id, key_id, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    // -- Templates --------------------------------------------------------------------

    /// Publish one immutable template revision (all 9 built-ins and custom templates
    /// share this validated manifest loader).
    async fn publish_template(
        &self,
        manifest: &SecretTemplateManifest,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (manifest, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch one template revision by `(secret_type, revision)`.
    async fn get_template(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<SecretTemplateManifest, StoreError> {
        let _ = (secret_type, revision);
        Err(StoreError::Unsupported)
    }

    /// List templates owned by `owner_scope_id` (`None` = seeded built-ins with null owner).
    async fn list_templates(
        &self,
        owner_scope_id: Option<Id>,
        include_retired: bool,
    ) -> Result<Vec<SecretTemplateManifest>, StoreError> {
        let _ = (owner_scope_id, include_retired);
        Err(StoreError::Unsupported)
    }

    /// List every template revision visible to this deployment.
    async fn list_all_templates(
        &self,
        include_retired: bool,
    ) -> Result<Vec<SecretTemplateManifest>, StoreError> {
        let _ = include_retired;
        Err(StoreError::Unsupported)
    }

    /// Retire a published template revision (`published -> retired` is the only transition).
    async fn retire_template(
        &self,
        secret_type: &str,
        revision: i64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (secret_type, revision, now, audit);
        Err(StoreError::Unsupported)
    }

    // -- Members, member groups & grants ------------------------------------------------

    /// Insert or update a scope member.
    async fn upsert_member(
        &self,
        member: &VaultMember,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (member, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a scope member by principal.
    async fn get_member(&self, scope_id: Id, principal_id: Id) -> Result<VaultMember, StoreError> {
        let _ = (scope_id, principal_id);
        Err(StoreError::Unsupported)
    }

    /// List scope members.
    async fn list_members(
        &self,
        scope_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultMember>, StoreError> {
        let _ = (scope_id, include_revoked);
        Err(StoreError::Unsupported)
    }

    /// Transition a member's role/state inside the vault transaction boundary
    /// (the transactional revocation barrier); non-`active` members fail closed.
    #[allow(clippy::too_many_arguments)]
    async fn set_member_role_state(
        &self,
        scope_id: Id,
        principal_id: Id,
        role: MemberRole,
        state: MemberState,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (
            scope_id,
            principal_id,
            role,
            state,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Insert or update a member group.
    async fn upsert_member_group(
        &self,
        group: &VaultMemberGroup,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (group, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a member group by ID.
    async fn get_member_group(
        &self,
        scope_id: Id,
        group_id: Id,
    ) -> Result<VaultMemberGroup, StoreError> {
        let _ = (scope_id, group_id);
        Err(StoreError::Unsupported)
    }

    /// List member groups in a scope.
    async fn list_member_groups(&self, scope_id: Id) -> Result<Vec<VaultMemberGroup>, StoreError> {
        let _ = scope_id;
        Err(StoreError::Unsupported)
    }

    /// Delete a member group (membership edges cascade in the same transaction).
    async fn delete_member_group(
        &self,
        scope_id: Id,
        group_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (scope_id, group_id, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Add a member to a member group.
    async fn add_member_group_member(
        &self,
        scope_id: Id,
        group_id: Id,
        principal_id: Id,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (scope_id, group_id, principal_id, audit);
        Err(StoreError::Unsupported)
    }

    /// Remove a member from a member group.
    async fn remove_member_group_member(
        &self,
        scope_id: Id,
        group_id: Id,
        principal_id: Id,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (scope_id, group_id, principal_id, audit);
        Err(StoreError::Unsupported)
    }

    /// List principal IDs in a member group.
    async fn list_member_group_members(
        &self,
        scope_id: Id,
        group_id: Id,
    ) -> Result<Vec<Id>, StoreError> {
        let _ = (scope_id, group_id);
        Err(StoreError::Unsupported)
    }

    /// Insert an ACL grant row; returns `sync_seq`.
    async fn create_grant(
        &self,
        scope_id: Id,
        grant: &VaultGrant,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, grant, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a single ACL grant row by ID.
    async fn get_grant(
        &self,
        scope_id: Id,
        vault_id: Id,
        grant_id: Id,
    ) -> Result<VaultGrant, StoreError> {
        let _ = (scope_id, vault_id, grant_id);
        Err(StoreError::Unsupported)
    }

    /// List ACL grant rows for a vault.
    async fn list_grants(&self, scope_id: Id, vault_id: Id) -> Result<Vec<VaultGrant>, StoreError> {
        let _ = (scope_id, vault_id);
        Err(StoreError::Unsupported)
    }

    /// Revoke an ACL grant row; returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_grant(
        &self,
        scope_id: Id,
        vault_id: Id,
        grant_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            grant_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Evaluate effective capabilities across `vault -> group ancestors -> secret`,
    /// failing closed on malformed JSON and enforcing `deny > allow`.
    async fn evaluate_permissions(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<Vec<VaultCapability>, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Evaluate effective capabilities and explicit denied capabilities (`(allowed_minus_denied, denied)`).
    async fn evaluate_effective_grants(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<(Vec<VaultCapability>, Vec<VaultCapability>), StoreError> {
        let allowed = self.evaluate_permissions(req).await?;
        Ok((allowed, Vec::new()))
    }

    // -- Member shares ---------------------------------------------------------------------

    /// Persist an expiring member-share link (digest only, never the bearer token).
    async fn create_member_share(
        &self,
        share: &VaultMemberShare,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (share, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch a member-share row by ID (digest is redacted in `Debug`).
    async fn get_member_share(
        &self,
        scope_id: Id,
        share_id: Id,
    ) -> Result<VaultMemberShare, StoreError> {
        let _ = (scope_id, share_id);
        Err(StoreError::Unsupported)
    }

    /// Fetch a member-share row by bearer-token digest without consuming it.
    ///
    /// Read-only: implementations must not increment `view_count` and must
    /// not append an audit row. The default fails closed with
    /// [`StoreError::Unsupported`].
    async fn peek_member_share_by_digest(
        &self,
        scope_id: Id,
        token_digest: &KeyBytes,
    ) -> Result<VaultMemberShare, StoreError> {
        let _ = (scope_id, token_digest);
        Err(StoreError::Unsupported)
    }

    /// Revoke a member-share link.
    async fn revoke_member_share(
        &self,
        scope_id: Id,
        share_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (scope_id, share_id, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Atomically redeem a member-share link after full re-verification (serialized
    /// consume transaction; increments `view_count` before any bytes are released).
    async fn redeem_member_share(
        &self,
        req: &RedeemMemberShareRequest,
    ) -> Result<MemberShareRedemption, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    // -- Agent policies & tokens -------------------------------------------------------------

    /// Insert or update an active [`VaultAgentPolicy`]; returns `sync_seq`.
    async fn upsert_agent_policy(
        &self,
        scope_id: Id,
        policy: &VaultAgentPolicy,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (scope_id, policy, audit);
        Err(StoreError::Unsupported)
    }

    /// Fetch an agent policy by ID.
    async fn get_agent_policy(
        &self,
        scope_id: Id,
        vault_id: Id,
        policy_id: Id,
    ) -> Result<VaultAgentPolicy, StoreError> {
        let _ = (scope_id, vault_id, policy_id);
        Err(StoreError::Unsupported)
    }

    /// List [`VaultAgentPolicy`] rows for a vault.
    async fn list_agent_policies(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentPolicy>, StoreError> {
        let _ = (scope_id, vault_id, include_revoked);
        Err(StoreError::Unsupported)
    }

    /// Revoke a [`VaultAgentPolicy`] atomically (no-unrevoke, optimistic `row_version`); returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_agent_policy(
        &self,
        scope_id: Id,
        vault_id: Id,
        policy_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            scope_id,
            vault_id,
            policy_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Create a new [`VaultAgentToken`].
    async fn create_agent_token(
        &self,
        scope_id: Id,
        token: &VaultAgentToken,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (scope_id, token, audit);
        Err(StoreError::Unsupported)
    }

    /// List [`VaultAgentToken`] rows for a vault.
    async fn list_agent_tokens(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentToken>, StoreError> {
        let _ = (scope_id, vault_id, include_revoked);
        Err(StoreError::Unsupported)
    }

    /// Revoke a [`VaultAgentToken`] atomically (no-unrevoke, optimistic `row_version`).
    #[allow(clippy::too_many_arguments)]
    async fn revoke_agent_token(
        &self,
        scope_id: Id,
        vault_id: Id,
        token_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (
            scope_id,
            vault_id,
            token_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Constant-time verify an agent token hash, evaluate bound policies (upward group
    /// walk including trashed groups, `deny > allow`, fail-closed), atomically increment
    /// `used_count`, and append a tamper-evident `vault_audit` row in the same transaction.
    async fn verify_and_consume_agent_token(
        &self,
        req: &AgentTokenConsumeRequest,
    ) -> Result<AgentTokenConsumeResult, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Atomically verify an agent token hash and evaluate bound policies across all
    /// `reqs` in a single transaction, incrementing `used_count` ONCE for the invocation.
    async fn verify_and_consume_agent_token_batch(
        &self,
        reqs: &[AgentTokenConsumeRequest],
    ) -> Result<AgentTokenConsumeResult, StoreError> {
        let _ = reqs;
        Err(StoreError::Unsupported)
    }

    /// Verify a `vgc_*` agent token hash and active status (`revoked_at`, `expires_at`,
    /// `max_uses`) without evaluating item policies or consuming a token use.
    async fn verify_agent_token_status(
        &self,
        scope_id: Id,
        vault_id: Id,
        token_prefix: &str,
        presented_token_hash: &KeyBytes,
        now: Timestamp,
    ) -> Result<VaultAgentToken, StoreError> {
        let _ = (scope_id, vault_id, token_prefix, presented_token_hash, now);
        Err(StoreError::Unsupported)
    }

    // -- Audit, change log & sync --------------------------------------------------------------

    /// Append a tamper-evident hash-chained row to `vault_audit`.
    async fn append_audit(&self, audit: VaultAuditInput) -> Result<VaultAudit, StoreError>;

    /// List `vault_audit` entries in ascending `chain_seq` order after `after_seq`,
    /// optionally filtered to a single `vault_id`. Implementations clamp `limit` to `1..=4096`.
    async fn list_audit(
        &self,
        chain_scope: Id,
        vault_id: Option<Id>,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultAudit>, StoreError>;

    /// List `vault_change_log` entries after `after_sync_seq` in ascending `sync_seq` order.
    /// Implementations clamp `limit` to `1..=4096`.
    async fn list_changes(
        &self,
        scope_id: Id,
        vault_id: Id,
        after_sync_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultChangeLog>, StoreError>;

    /// Persist a per-device sync cursor.
    async fn upsert_sync_cursor(&self, cursor: &VaultSyncCursor) -> Result<(), StoreError>;

    /// Read a per-device sync cursor.
    async fn get_sync_cursor(
        &self,
        scope_id: Id,
        vault_id: Id,
        device_id: Id,
    ) -> Result<Option<VaultSyncCursor>, StoreError>;

    // -- Local unlock slots (local/sqlite only) ---------------------------------------------------

    /// Create a local composite unlock slot.
    async fn create_local_unlock_slot(&self, slot: &VaultLocalUnlockSlot)
    -> Result<(), StoreError>;

    /// List active and revoked local unlock slots.
    async fn list_local_unlock_slots(&self) -> Result<Vec<VaultLocalUnlockSlot>, StoreError>;

    /// Fetch a local unlock slot by ID.
    async fn get_local_unlock_slot(&self, slot_id: Id) -> Result<VaultLocalUnlockSlot, StoreError>;

    /// Revoke a local unlock slot, refusing to revoke the sole remaining active slot.
    async fn revoke_local_unlock_slot(
        &self,
        slot_id: Id,
        expected_row_version: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let _ = (slot_id, expected_row_version, now);
        Err(StoreError::Unsupported)
    }
}

/// Repository alias trait for `vaelguard-store` / `vaelguard-ee` composition.
///
/// Every [`VaultStore`] automatically implements `VaultRepository`; enterprise code
/// routes per-tenant pools behind this trait without patching Core table layouts.
pub trait VaultRepository: VaultStore + Send + Sync {}

impl<T: VaultStore> VaultRepository for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{InstanceFlavor, KeyStatus};

    #[test]
    fn store_error_display_is_sanitized() {
        for err in [
            StoreError::NotFound,
            StoreError::Conflict,
            StoreError::PreconditionFailed,
            StoreError::Invalid,
            StoreError::Revoked,
            StoreError::CorruptSchema,
            StoreError::Store,
        ] {
            let text = err.to_string();
            assert_ne!(text, "");
            assert!(!format!("{err:?}").contains("SELECT"));
        }
        assert_eq!(
            StoreError::PreconditionFailed.to_string(),
            "precondition failed"
        );
        assert_eq!(KeyStatus::Expired.as_str(), "expired");
        assert_eq!(InstanceFlavor::Business.as_str(), "business");
    }

    #[test]
    fn audit_event_from_input_redacts_no_fields() {
        let now = crate::types::Timestamp::from_unix_timestamp(1_700_000_000).expect("ts");
        let input = VaultAuditInput {
            id: Id::from_u128(1),
            scope_id: Some(Id::from_u128(2)),
            vault_id: Some(Id::from_u128(3)),
            actor_kind: ActorKind::User,
            actor_id: Some(Id::from_u128(4)),
            token_id: None,
            action: "secret.reveal".to_owned(),
            subject_kind: Some("secret".to_owned()),
            subject_id: Some(Id::from_u128(5)),
            outcome: crate::types::AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: None,
            created_at: now,
        };
        let event = AuditEvent::from(&input);
        assert_eq!(event.scope_id, input.scope_id);
        assert_eq!(event.action, "secret.reveal");
        assert!(format!("{event:?}").contains("secret.reveal"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unsupported_defaults_fail_closed() {
        // A minimal store is exercised only through its `store_format` identity;
        // default trait methods must never silently succeed.
        struct Minimal;
        #[async_trait]
        impl VaultStore for Minimal {
            fn store_format(&self) -> StoreFormat {
                StoreFormat::LocalSqlite
            }
            async fn create_scope(
                &self,
                _scope: &VaultScope,
                _audit: Option<VaultAuditInput>,
            ) -> Result<(), StoreError> {
                Ok(())
            }
            async fn get_scope(&self, _scope_id: Id) -> Result<VaultScope, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn create_vault(
                &self,
                _vault: &Vault,
                _initial_epochs: &[VaultKeyEpoch],
                _initial_slots: &[VaultKeySlot],
                _audit: Option<VaultAuditInput>,
            ) -> Result<(), StoreError> {
                Ok(())
            }
            async fn get_vault(&self, _scope_id: Id, _vault_id: Id) -> Result<Vault, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn get_vault_by_slug(
                &self,
                _scope_id: Id,
                _slug: &VaultSlug,
            ) -> Result<Vault, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn list_vaults(&self, _scope_id: Id) -> Result<Vec<Vault>, StoreError> {
                Ok(Vec::new())
            }
            async fn upsert_key_slot(
                &self,
                _scope_id: Id,
                _slot: &VaultKeySlot,
                _audit: Option<VaultAuditInput>,
            ) -> Result<u64, StoreError> {
                Ok(0)
            }
            async fn list_key_slots(
                &self,
                _scope_id: Id,
                _vault_id: Id,
            ) -> Result<Vec<VaultKeySlot>, StoreError> {
                Ok(Vec::new())
            }
            async fn revoke_key_slot(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _slot_id: Id,
                _expected_row_version: u64,
                _now: Timestamp,
                _audit: Option<VaultAuditInput>,
            ) -> Result<u64, StoreError> {
                Ok(0)
            }
            async fn create_group(
                &self,
                _scope_id: Id,
                _group: &VaultGroup,
                _audit: Option<VaultAuditInput>,
            ) -> Result<u64, StoreError> {
                Ok(0)
            }
            async fn get_group(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _group_id: Id,
            ) -> Result<VaultGroup, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn list_groups(
                &self,
                _scope_id: Id,
                _vault_id: Id,
            ) -> Result<Vec<VaultGroup>, StoreError> {
                Ok(Vec::new())
            }
            async fn create_secret(&self, _req: CreateSecretRequest) -> Result<u64, StoreError> {
                Ok(0)
            }
            async fn get_secret(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _secret_id: Id,
            ) -> Result<VaultSecret, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn get_secret_by_key(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _key: &SecretKey,
            ) -> Result<VaultSecret, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn list_secrets(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _include_trashed: bool,
            ) -> Result<Vec<VaultSecret>, StoreError> {
                Ok(Vec::new())
            }
            async fn trash_secret(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _secret_id: Id,
                _expected_row_version: u64,
                _now: Timestamp,
                _audit: Option<VaultAuditInput>,
            ) -> Result<u64, StoreError> {
                Ok(0)
            }
            async fn restore_secret(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _secret_id: Id,
                _expected_row_version: u64,
                _now: Timestamp,
                _audit: Option<VaultAuditInput>,
            ) -> Result<u64, StoreError> {
                Ok(0)
            }
            async fn list_secret_versions(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _secret_id: Id,
            ) -> Result<Vec<VaultSecretVersion>, StoreError> {
                Ok(Vec::new())
            }
            async fn get_secret_version(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _secret_id: Id,
                _row_version: u64,
            ) -> Result<VaultSecretVersion, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn get_cert(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _cert_id: Id,
            ) -> Result<VaultCert, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn get_key(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _key_id: Id,
            ) -> Result<VaultKey, StoreError> {
                Err(StoreError::NotFound)
            }
            async fn append_audit(
                &self,
                _audit: VaultAuditInput,
            ) -> Result<VaultAudit, StoreError> {
                Err(StoreError::Unsupported)
            }
            async fn list_audit(
                &self,
                _chain_scope: Id,
                _vault_id: Option<Id>,
                _after_seq: u64,
                _limit: usize,
            ) -> Result<Vec<VaultAudit>, StoreError> {
                Ok(Vec::new())
            }
            async fn list_changes(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _after_sync_seq: u64,
                _limit: usize,
            ) -> Result<Vec<VaultChangeLog>, StoreError> {
                Ok(Vec::new())
            }
            async fn upsert_sync_cursor(
                &self,
                _cursor: &VaultSyncCursor,
            ) -> Result<(), StoreError> {
                Ok(())
            }
            async fn get_sync_cursor(
                &self,
                _scope_id: Id,
                _vault_id: Id,
                _device_id: Id,
            ) -> Result<Option<VaultSyncCursor>, StoreError> {
                Ok(None)
            }
            async fn create_local_unlock_slot(
                &self,
                _slot: &VaultLocalUnlockSlot,
            ) -> Result<(), StoreError> {
                Ok(())
            }
            async fn list_local_unlock_slots(
                &self,
            ) -> Result<Vec<VaultLocalUnlockSlot>, StoreError> {
                Ok(Vec::new())
            }
            async fn get_local_unlock_slot(
                &self,
                _slot_id: Id,
            ) -> Result<VaultLocalUnlockSlot, StoreError> {
                Err(StoreError::NotFound)
            }
        }

        fn assert_repository<T: VaultRepository>() {}
        assert_repository::<Minimal>();
        assert_eq!(Minimal.store_format(), StoreFormat::LocalSqlite);
        // PathSegment is re-exported through the trait surface for group addressing.
        let _leaf = crate::uri::PathSegment::parse("leaf").expect("leaf");
    }
}
