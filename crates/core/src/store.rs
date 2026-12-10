//! Async [`VaultStore`] persistence trait and sanitized [`StoreError`].

use std::fmt;

use async_trait::async_trait;

use crate::policy::{AgentCapability, AgentPolicyDecision};
use crate::secret::KeyBytes;
use crate::types::{
    ActorKind, Id, KeyKind, KeyUsage, LoginMatchKind, PolicyScopeKind, SecretLinkKind, StoreKind,
    Timestamp, Vault, VaultAgentPolicy, VaultAgentToken, VaultAttachment, VaultAttachmentMeta,
    VaultAudit, VaultAuditInput, VaultCapability, VaultCertMeta, VaultChangeLog,
    VaultEncryptionPolicy, VaultFolder, VaultGrant, VaultIcon, VaultKeyMeta, VaultKeySlot,
    VaultLocalFactorHint, VaultLocalUnlockSlot, VaultLoginIndex, VaultOrgCa, VaultOrgCaCrl,
    VaultPasskeyIndex, VaultPrincipalKey, VaultSecret, VaultSecretKind, VaultSecretLink,
    VaultSecretTag, VaultSecretVersion, VaultSecretVersionMeta, VaultSyncCursor, VaultSyncRemote,
};
use crate::uri::{VaultPath, VaultSlug};

/// Sanitized persistence and domain-store error.
///
/// `Debug` and `Display` emit static categories only — never raw SQL driver messages,
/// paths, bound identifiers, or secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// Requested vault, folder, item, version, or slot does not exist.
    NotFound,
    /// Duplicate slug/path/link, optimistic concurrency mismatch, or delete-while-linked conflict.
    Conflict,
    /// Caller-supplied input violates schema bounds or structural invariants.
    Invalid,
    /// Operation refused by domain rules (e.g., downgrade attempt, fragment on key, lockout guard).
    Refused,
    /// Target key or credential has been revoked and private material cannot be read.
    Revoked,
    /// Caller lacks required capability or is blocked by a `deny` grant.
    Denied,
    /// Persisted ciphertext, metadata, or hash chain failed integrity validation.
    Corrupt,
    /// Persisted `vault_grant.permissions` failed canonical parsing; evaluation fails closed.
    CorruptAcl,
    /// Database schema metadata (`vault_meta`) is missing or malformed.
    CorruptSchema,
    /// Opened store's `store_kind` does not match the caller's requested mode.
    StoreModeMismatch,
    /// Persisted `vault_meta` schema version is newer than this reader supports.
    UnsupportedSchemaVersion {
        /// Persisted `vault_meta.schema_version`.
        schema_version: i64,
        /// Persisted `vault_meta.min_reader_version`.
        min_reader_version: i64,
    },
    /// Write blocked by active `vault_encryption_policy` rules.
    PolicyViolation,
    /// Write blocked because `vault.rekey_required` is set and policy blocks dirty epochs.
    RekeyRequired,
    /// Underlying database I/O, lock budget, or constraint failure (sanitized).
    Store,
    /// Operation is not supported by this adapter.
    Unsupported,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("vault record not found"),
            Self::Conflict => f.write_str("vault state conflict"),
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

/// Request payload for atomically creating a new secret and its initial version.
#[derive(Debug, Clone)]
pub struct CreateSecretRequest {
    /// Secret header row.
    pub secret: VaultSecret,
    /// Initial ciphertext version (`version_num = 1`).
    pub version: VaultSecretVersion,
    /// Required when `secret.secret_kind == VaultSecretKind::Key`.
    pub key_meta: Option<VaultKeyMeta>,
    /// Required when `secret.secret_kind == VaultSecretKind::Certificate`.
    pub cert_meta: Option<VaultCertMeta>,
    /// Optional blind origin HMAC rows for `VaultSecretKind::Login`.
    pub login_index: Vec<VaultLoginIndex>,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Request payload for atomically appending a new secret version and updating header metadata.
#[derive(Debug, Clone)]
pub struct PutSecretVersionRequest {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Target secret ID.
    pub secret_id: Id,
    /// New version row (`version_num = prev + 1`).
    pub new_version: VaultSecretVersion,
    /// Updated `vault_secrets.folder_id`.
    pub new_folder_id: Option<Id>,
    /// Updated `vault_secrets.path`.
    pub new_path: VaultPath,
    /// Updated plaintext title (`None` mandatory in `client_e2ee_double`).
    pub new_title: Option<String>,
    /// Updated `vault_secrets.metadata_cipher` envelope bytes.
    pub new_metadata_cipher: Vec<u8>,
    /// Optional updated key metadata (`VaultSecretKind::Key`).
    pub key_meta: Option<VaultKeyMeta>,
    /// Optional updated certificate metadata (`VaultSecretKind::Certificate`).
    pub cert_meta: Option<VaultCertMeta>,
    /// Replacement blind origin HMAC rows (`VaultSecretKind::Login`).
    pub login_index: Vec<VaultLoginIndex>,
    /// Actor kind performing the update.
    pub updated_by_kind: ActorKind,
    /// Actor ID performing the update.
    pub updated_by_id: Option<Id>,
    /// Expected `vault_secrets.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Mutation timestamp.
    pub now: Timestamp,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Descendant secret path and re-sealed metadata update inside [`UpdateFolderCascadeRequest`].
#[derive(Debug, Clone)]
pub struct CascadeItemPathUpdate {
    /// Target descendant secret ID.
    pub secret_id: Id,
    /// Recomputed canonical `vault_secrets.path`.
    pub new_path: VaultPath,
    /// Re-sealed `vault_secrets.metadata_cipher` bound to `(folder_id, row_version + 1)`.
    pub new_metadata_cipher: Vec<u8>,
    /// Expected `vault_secrets.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
}

/// Request payload for atomically updating a folder (parent/icon/label) and cascading canonical
/// path + re-sealed `metadata_cipher` updates across all descendant items in its subtree.
#[derive(Debug, Clone)]
pub struct UpdateFolderCascadeRequest {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Target folder ID.
    pub folder_id: Id,
    /// Updated `vault_folder.parent_id`.
    pub new_parent_id: Option<Id>,
    /// Updated `vault_folder.icon_id`.
    pub new_icon_id: Option<String>,
    /// Re-sealed `vault_folder.label_cipher` bound to `expected_folder_row_version + 1`.
    pub new_label_cipher: Vec<u8>,
    /// Expected `vault_folder.row_version` for optimistic concurrency.
    pub expected_folder_row_version: u64,
    /// Complete set of descendant items inside `folder_id`'s subtree.
    pub descendant_items: Vec<CascadeItemPathUpdate>,
    /// Mutation timestamp.
    pub now: Timestamp,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Request payload for moving/renaming an item (`folder_id`, `path`, `title`, `metadata_cipher`)
/// without creating a new `vault_secret_versions` row.
#[derive(Debug, Clone)]
pub struct UpdateSecretMetadataRequest {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Target secret ID.
    pub secret_id: Id,
    /// Updated `vault_secrets.folder_id`.
    pub new_folder_id: Option<Id>,
    /// Updated `vault_secrets.path`.
    pub new_path: VaultPath,
    /// Updated plaintext title (`None` mandatory in `client_e2ee_double`).
    pub new_title: Option<String>,
    /// Re-sealed `vault_secrets.metadata_cipher` bound to `(new_folder_id, expected_row_version + 1)`.
    pub new_metadata_cipher: Vec<u8>,
    /// Actor kind performing the update.
    pub updated_by_kind: ActorKind,
    /// Actor ID performing the update.
    pub updated_by_id: Option<Id>,
    /// Expected `vault_secrets.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Mutation timestamp.
    pub now: Timestamp,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Passphrase secret mutation executed inside [`VaultStore::commit_import_bundle`].
#[derive(Debug, Clone)]
pub enum ImportBundlePassphraseAction {
    /// Auto-create a new `Secret` item containing the passphrase.
    CreateSecret(CreateSecretRequest),
    /// Append a new immutable version to an existing linked `Secret` item.
    UpdateSecretVersion(PutSecretVersionRequest),
}

/// Atomic multi-item import bundle request (optional passphrase `Secret` create/update + optional
/// `Key` + optional `Certificate` + `CertKey`/`Passphrase` links in one SQLite transaction).
#[derive(Debug, Clone)]
pub struct ImportBundleRequest {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Optional passphrase secret create or version update.
    pub passphrase_action: Option<ImportBundlePassphraseAction>,
    /// Optional private/public `Key` item creation.
    pub key: Option<CreateSecretRequest>,
    /// Optional `Certificate` item creation.
    pub certificate: Option<CreateSecretRequest>,
    /// Directional links to insert once the bundle items exist.
    pub links: Vec<VaultSecretLink>,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Result returned by [`VaultStore::commit_import_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportBundleResult {
    /// Latest `vault.sync_seq` after the atomic bundle transaction commits.
    pub sync_seq: u64,
    /// Created or version-updated passphrase secret ID, if any.
    pub passphrase_secret_id: Option<Id>,
    /// Created key secret ID, if any.
    pub key_secret_id: Option<Id>,
    /// Created certificate secret ID, if any.
    pub certificate_secret_id: Option<Id>,
}

/// Request payload for rotating a `vault`'s active DEK and key slots atomically.
#[derive(Debug, Clone)]
pub struct RotateVaultDekRequest {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Target vault ID.
    pub vault_id: Id,
    /// New `vault.current_dek_id`.
    pub new_dek_id: Id,
    /// New `vault.current_dek_epoch` (`prev + 1`).
    pub new_dek_epoch: u32,
    /// Replacement active `vault_dek` slots for `new_dek_epoch`.
    pub new_slots: Vec<VaultKeySlot>,
    /// Expected `vault.row_version` for optimistic concurrency.
    pub expected_row_version: u64,
    /// Mutation timestamp.
    pub now: Timestamp,
    /// Optional audit entry committed in the same transaction.
    pub audit: Option<VaultAuditInput>,
}

/// Request payload for evaluating effective `vault_grant` permissions.
#[derive(Debug, Clone)]
pub struct EvalGrantRequest {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning vault ID.
    pub vault_id: Id,
    /// Optional target folder ID (for folder or item scope evaluation).
    pub folder_id: Option<Id>,
    /// Optional target secret ID (walks secret's `folder_id` ancestors if present).
    pub secret_id: Option<Id>,
    /// Subject principal kind (`User` or `ServiceAccount`).
    pub principal_kind: ActorKind,
    /// Subject principal ID.
    pub principal_id: Id,
    /// Active group IDs the principal belongs to.
    pub group_ids: Vec<Id>,
    /// Evaluation instant used to filter expired grants.
    pub now: Timestamp,
}

/// Async persistence port implemented by the database drivers in `vaelguard-store`.
#[async_trait]
pub trait VaultStore: Send + Sync {
    /// Operating mode recorded in `vault_meta.store_kind`.
    fn store_kind(&self) -> StoreKind;

    /// Insert or update a tenant/user encryption policy row.
    async fn upsert_encryption_policy(
        &self,
        policy: &VaultEncryptionPolicy,
    ) -> Result<(), StoreError>;

    /// Fetch a tenant/user encryption policy row if present.
    async fn get_encryption_policy(
        &self,
        tenant_id: Id,
        scope_kind: PolicyScopeKind,
        scope_id: Id,
    ) -> Result<Option<VaultEncryptionPolicy>, StoreError>;

    /// Create a new vault together with its initial key slots and optional audit entry.
    async fn create_vault(
        &self,
        vault: &Vault,
        initial_slots: &[VaultKeySlot],
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError>;

    /// Fetch a vault by ID.
    async fn get_vault(&self, tenant_id: Id, vault_id: Id) -> Result<Vault, StoreError>;

    /// Fetch a live (non-deleted) vault by slug.
    async fn get_vault_by_slug(&self, tenant_id: Id, slug: &VaultSlug)
    -> Result<Vault, StoreError>;

    /// List live vaults in a tenant.
    async fn list_vaults(&self, tenant_id: Id) -> Result<Vec<Vault>, StoreError>;

    /// Soft-delete a vault (optimistic `row_version`).
    async fn trash_vault(
        &self,
        tenant_id: Id,
        vault_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (tenant_id, vault_id, expected_row_version, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Rotate a vault's active DEK and mark previous `vault_dek` slots `rotated`.
    async fn rotate_vault_dek(&self, req: RotateVaultDekRequest) -> Result<u64, StoreError>;

    /// Create an encrypted folder inside a vault; returns the new `vault.sync_seq`.
    async fn create_folder(
        &self,
        folder: &VaultFolder,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Fetch a folder by ID.
    async fn get_folder(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
    ) -> Result<VaultFolder, StoreError>;

    /// Move a folder to a new parent (enforcing cycle-freedom and depth <= 8); returns `sync_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn move_folder(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        new_parent_id: Option<Id>,
        new_label_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Soft-delete a folder, failing with [`StoreError::Conflict`] if non-deleted children exist.
    async fn trash_folder(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// List folders in a vault.
    async fn list_folders(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultFolder>, StoreError>;

    /// Atomically create a `vault_secrets` row, initial `vault_secret_versions` row, auxiliary metadata,
    /// `vault_change_log`, and optional `vault_audit`; returns `sync_seq`.
    async fn create_secret(&self, req: CreateSecretRequest) -> Result<u64, StoreError>;

    /// Atomically create a secret and optionally insert a `vault_passkey_index` entry in the same
    /// transaction; returns `sync_seq`.
    async fn create_secret_with_passkey_index(
        &self,
        req: CreateSecretRequest,
        passkey_index: Option<&VaultPasskeyIndex>,
    ) -> Result<u64, StoreError> {
        let sync_seq = self.create_secret(req).await?;
        if let Some(pk_idx) = passkey_index {
            self.upsert_passkey_index(pk_idx).await?;
        }
        Ok(sync_seq)
    }

    /// Fetch a secret header by ID.
    async fn get_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultSecret, StoreError>;

    /// Fetch a live (non-deleted) secret header by kind and path.
    async fn get_secret_by_path(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_kind: VaultSecretKind,
        path: &VaultPath,
    ) -> Result<VaultSecret, StoreError>;

    /// List secrets in a vault.
    async fn list_secrets(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultSecret>, StoreError>;

    /// Atomically write a new secret version and update secret header/metadata; returns `sync_seq`.
    async fn put_secret_version(&self, req: PutSecretVersionRequest) -> Result<u64, StoreError>;

    /// Atomically write a new secret version, update header/metadata, and optionally upsert a
    /// `vault_passkey_index` entry in the same transaction; returns `sync_seq`.
    async fn put_secret_version_with_passkey_index(
        &self,
        req: PutSecretVersionRequest,
        passkey_index: Option<&VaultPasskeyIndex>,
    ) -> Result<u64, StoreError> {
        let sync_seq = self.put_secret_version(req).await?;
        if let Some(pk_idx) = passkey_index {
            self.upsert_passkey_index(pk_idx).await?;
        }
        Ok(sync_seq)
    }

    /// Fetch a specific or current secret version.
    ///
    /// For `VaultSecretKind::Key`, if `vault_key_meta.revoked_at` is set, returns [`StoreError::Revoked`]
    /// without returning ciphertext or private key material.
    async fn get_secret_version(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        version_num: Option<u64>,
    ) -> Result<VaultSecretVersion, StoreError>;

    /// List non-ciphertext version history entries for a secret, newest first.
    async fn list_secret_versions(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersionMeta>, StoreError>;

    /// Soft-delete (Trash) a secret; returns `sync_seq`.
    async fn soft_delete_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Restore a trashed secret; returns `sync_seq`.
    async fn restore_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Permanently hard-purge a secret, all its ciphertext versions, and auxiliary rows while
    /// recording a metadata-only `op = 'delete'` tombstone in `vault_change_log`.
    ///
    /// Fails with [`StoreError::Conflict`] if any `vault_secret_links` row still references the secret.
    async fn purge_secret(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Read non-secret key metadata (remains readable even after revocation).
    async fn read_key_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultKeyMeta, StoreError>;

    /// Revoke atomically, guarding both authorized entry and key metadata revisions.
    #[allow(clippy::too_many_arguments)]
    async fn revoke_key(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        expected_key_row_version: u64,
        expected_secret_row_version: u64,
        actor_kind: ActorKind,
        actor_id: Option<Id>,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Read non-secret certificate metadata.
    async fn read_cert_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultCertMeta, StoreError>;

    /// Lookup live, enabled, unexpired login secrets by keyed blind origin/eTLD+1 HMAC.
    async fn lookup_login_index(
        &self,
        tenant_id: Id,
        vault_id: Id,
        match_kind: LoginMatchKind,
        origin_hmac: &[u8; 32],
        now: Timestamp,
    ) -> Result<Vec<VaultSecret>, StoreError>;

    /// Create a directional secret link (`cert_key`, `login_ssh_key`, or `rotates_with`).
    async fn create_secret_link(
        &self,
        link: &VaultSecretLink,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Delete a secret link.
    #[allow(clippy::too_many_arguments)]
    async fn delete_secret_link(
        &self,
        tenant_id: Id,
        vault_id: Id,
        link_kind: SecretLinkKind,
        source_id: Id,
        target_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// List all links involving `secret_id` (as source or target).
    async fn list_secret_links(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretLink>, StoreError>;

    /// List all links in a vault.
    async fn list_vault_links(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultSecretLink>, StoreError> {
        let _ = (tenant_id, vault_id);
        Err(StoreError::Unsupported)
    }

    /// Insert or update a `vault_key_slot` row; returns `sync_seq`.
    async fn upsert_key_slot(
        &self,
        slot: &VaultKeySlot,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// List key slots for a vault.
    async fn list_key_slots(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultKeySlot>, StoreError>;

    /// List all non-revoked `ServerKek` key slots across all vaults (including trashed) in a tenant.
    async fn list_server_kek_slots(&self, tenant_id: Id) -> Result<Vec<VaultKeySlot>, StoreError> {
        let _ = tenant_id;
        Err(StoreError::Unsupported)
    }

    /// Atomically replace `wrapped_dek` on every non-revoked `server_kek` `vault_key_slot` row
    /// for `tenant_id` during a server KEK rotation.
    ///
    /// Each entry in `updates` is `(slot_id, expected_row_version, new_wrapped_dek)`.
    /// Implementations MUST reject with [`StoreError::Conflict`] if any non-revoked `server_kek`
    /// slot was concurrently created or modified so no partial rotation can ever commit.
    async fn rewrap_server_kek_slots(
        &self,
        tenant_id: Id,
        updates: &[(Id, u64, Vec<u8>)],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (tenant_id, updates, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Revoke a `vault_key_slot` row; returns `sync_seq`.
    async fn revoke_key_slot(
        &self,
        tenant_id: Id,
        vault_id: Id,
        slot_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Insert an ACL grant row; returns `sync_seq`.
    async fn create_grant(
        &self,
        grant: &VaultGrant,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Revoke an ACL grant row; returns `sync_seq`.
    async fn revoke_grant(
        &self,
        tenant_id: Id,
        vault_id: Id,
        grant_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Fetch a single ACL grant row by ID.
    async fn get_grant(
        &self,
        tenant_id: Id,
        vault_id: Id,
        grant_id: Id,
    ) -> Result<VaultGrant, StoreError> {
        let _ = (tenant_id, vault_id, grant_id);
        Err(StoreError::Unsupported)
    }

    /// List ACL grant rows for a vault.
    async fn list_grants(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<VaultGrant>, StoreError> {
        let _ = (tenant_id, vault_id);
        Err(StoreError::Unsupported)
    }

    /// Evaluate effective capabilities across `vault -> folder ancestors (including trashed) -> item`,
    /// failing closed on malformed JSON and enforcing `deny > allow`.
    async fn evaluate_permissions(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<Vec<VaultCapability>, StoreError>;

    /// Evaluate effective capabilities and explicit denied capabilities (`(allowed_minus_denied, denied)`).
    async fn evaluate_effective_grants(
        &self,
        req: &EvalGrantRequest,
    ) -> Result<(Vec<VaultCapability>, Vec<VaultCapability>), StoreError> {
        let allowed = self.evaluate_permissions(req).await?;
        Ok((allowed, Vec::new()))
    }

    /// Append a tamper-evident hash-chained row to `vault_audit`.
    async fn append_audit(&self, audit: VaultAuditInput) -> Result<VaultAudit, StoreError>;

    /// List `vault_audit` entries in ascending `chain_seq` order after `after_seq`,
    /// optionally filtered to a single `vault_id`.
    ///
    /// Implementations clamp `limit` to `1..=4096`.
    async fn list_audit(
        &self,
        chain_scope: Id,
        vault_id: Option<Id>,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultAudit>, StoreError>;

    /// List `vault_change_log` entries after `after_sync_seq` in ascending `sync_seq` order.
    ///
    /// Implementations clamp `limit` to `1..=4096`.
    async fn list_changes(
        &self,
        tenant_id: Id,
        vault_id: Id,
        after_sync_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultChangeLog>, StoreError>;

    /// Persist a per-device sync cursor.
    async fn upsert_sync_cursor(&self, cursor: &VaultSyncCursor) -> Result<(), StoreError>;

    /// Read a per-device sync cursor.
    async fn get_sync_cursor(
        &self,
        tenant_id: Id,
        vault_id: Id,
        device_id: Id,
    ) -> Result<Option<VaultSyncCursor>, StoreError>;

    /// Create a local single-user composite unlock slot.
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
    ) -> Result<(), StoreError>;

    /// Upsert a remote sync binding for a local vault.
    async fn upsert_sync_remote(&self, remote: &VaultSyncRemote) -> Result<(), StoreError>;

    /// List remote sync bindings for a vault.
    async fn list_sync_remotes(&self, vault_id: Id) -> Result<Vec<VaultSyncRemote>, StoreError>;

    /// Insert an Org CA row (`vault_org_ca`).
    async fn insert_org_ca(&self, ca: &VaultOrgCa) -> Result<(), StoreError> {
        let _ = ca;
        Err(StoreError::Unsupported)
    }

    /// Insert a monotonic Org CA CRL (`vault_org_ca_crl`).
    async fn insert_org_ca_crl(&self, crl: &VaultOrgCaCrl) -> Result<(), StoreError> {
        let _ = crl;
        Err(StoreError::Unsupported)
    }

    /// Insert a principal public/backup key directory row (`vault_principal_key`).
    async fn insert_principal_key(&self, key: &VaultPrincipalKey) -> Result<(), StoreError> {
        let _ = key;
        Err(StoreError::Unsupported)
    }

    /// Revoke a principal key (`vault_principal_key`).
    async fn revoke_principal_key(
        &self,
        tenant_id: Id,
        key_id: Id,
        reason: Option<&str>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let _ = (tenant_id, key_id, reason, now);
        Err(StoreError::Unsupported)
    }

    /// Insert or update a [`VaultIcon`] entry (`vault_icons`).
    async fn upsert_icon(&self, icon: &VaultIcon) -> Result<(), StoreError> {
        let _ = icon;
        Err(StoreError::Unsupported)
    }

    /// Fetch a [`VaultIcon`] entry by `icon_id` (built-in slug or custom `UUIDv7` string).
    async fn get_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<VaultIcon, StoreError> {
        let _ = (tenant_id, vault_id, icon_id);
        Err(StoreError::Unsupported)
    }

    /// List all [`VaultIcon`] entries in a vault.
    async fn list_icons(&self, tenant_id: Id, vault_id: Id) -> Result<Vec<VaultIcon>, StoreError> {
        let _ = (tenant_id, vault_id);
        Err(StoreError::Unsupported)
    }

    /// Delete a [`VaultIcon`] entry (fails with [`StoreError::Conflict`] if referenced by items or folders).
    async fn delete_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<(), StoreError> {
        let _ = (tenant_id, vault_id, icon_id);
        Err(StoreError::Unsupported)
    }

    /// Replace all [`VaultSecretTag`] rows for a secret (`<= 32` tags); returns `sync_seq`.
    async fn set_secret_tags(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        tags: &[VaultSecretTag],
        now: Timestamp,
    ) -> Result<u64, StoreError> {
        let _ = (tenant_id, vault_id, secret_id, tags, now);
        Err(StoreError::Unsupported)
    }

    /// List [`VaultSecretTag`] rows for a secret.
    async fn list_secret_tags(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretTag>, StoreError> {
        let _ = (tenant_id, vault_id, secret_id);
        Err(StoreError::Unsupported)
    }

    /// Find live secret IDs matching `(tag_key, optional tag_value)`.
    async fn find_secret_ids_by_tag(
        &self,
        tenant_id: Id,
        vault_id: Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<Id>, StoreError> {
        let _ = (tenant_id, vault_id, tag_key, tag_value);
        Err(StoreError::Unsupported)
    }

    /// Store an encrypted attachment (`vault_secret_files`); returns `sync_seq`.
    async fn put_secret_attachment(
        &self,
        attachment: &VaultAttachment,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (attachment, audit);
        Err(StoreError::Unsupported)
    }

    /// List attachment metadata projections for a secret (deliberately omits `ciphertext` BLOBs).
    async fn list_secret_attachments(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultAttachmentMeta>, StoreError> {
        let _ = (tenant_id, vault_id, secret_id);
        Err(StoreError::Unsupported)
    }

    /// Fetch a full encrypted attachment including `ciphertext`.
    async fn get_secret_attachment(
        &self,
        tenant_id: Id,
        vault_id: Id,
        attachment_id: Id,
    ) -> Result<VaultAttachment, StoreError> {
        let _ = (tenant_id, vault_id, attachment_id);
        Err(StoreError::Unsupported)
    }

    /// Permanently delete an encrypted attachment; returns `sync_seq`.
    async fn delete_secret_attachment(
        &self,
        tenant_id: Id,
        vault_id: Id,
        attachment_id: Id,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (tenant_id, vault_id, attachment_id, now, audit);
        Err(StoreError::Unsupported)
    }

    /// Insert or update a keyed blind passkey index entry (`vault_passkey_index`).
    async fn upsert_passkey_index(&self, index: &VaultPasskeyIndex) -> Result<(), StoreError> {
        let _ = index;
        Err(StoreError::Unsupported)
    }

    /// Lookup live, enabled, unexpired passkey secrets by keyed blind `rp_id_hmac`.
    async fn list_passkeys_by_rp(
        &self,
        tenant_id: Id,
        vault_id: Id,
        rp_id_hmac: &[u8; 32],
        now: Timestamp,
    ) -> Result<Vec<VaultSecret>, StoreError> {
        let _ = (tenant_id, vault_id, rp_id_hmac, now);
        Err(StoreError::Unsupported)
    }

    /// Insert or update an active [`VaultAgentPolicy`] (`vault_agent_policy`); returns `sync_seq`.
    async fn upsert_agent_policy(
        &self,
        policy: &VaultAgentPolicy,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (policy, audit);
        Err(StoreError::Unsupported)
    }

    /// List [`VaultAgentPolicy`] rows for a vault.
    async fn list_agent_policies(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentPolicy>, StoreError> {
        let _ = (tenant_id, vault_id, include_revoked);
        Err(StoreError::Unsupported)
    }

    /// Revoke a [`VaultAgentPolicy`] atomically (no-unrevoke, optimistic `row_version`); returns `sync_seq`.
    async fn revoke_agent_policy(
        &self,
        tenant_id: Id,
        vault_id: Id,
        policy_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            tenant_id,
            vault_id,
            policy_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Create a new [`VaultAgentToken`] (`vault_agent_token`).
    async fn create_agent_token(
        &self,
        token: &VaultAgentToken,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (token, audit);
        Err(StoreError::Unsupported)
    }

    /// List [`VaultAgentToken`] rows for a vault.
    async fn list_agent_tokens(
        &self,
        tenant_id: Id,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentToken>, StoreError> {
        let _ = (tenant_id, vault_id, include_revoked);
        Err(StoreError::Unsupported)
    }

    /// Revoke a [`VaultAgentToken`] atomically (no-unrevoke, optimistic `row_version`).
    async fn revoke_agent_token(
        &self,
        tenant_id: Id,
        vault_id: Id,
        token_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<(), StoreError> {
        let _ = (
            tenant_id,
            vault_id,
            token_id,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Constant-time verify an agent token hash, evaluate bound policies (upward folder walk
    /// including trashed folders, `deny > allow`, fail-closed), atomically increment `used_count`,
    /// and append a tamper-evident `vault_audit` row in the same transaction.
    async fn verify_and_consume_agent_token(
        &self,
        req: &AgentTokenConsumeRequest,
    ) -> Result<AgentTokenConsumeResult, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Atomically verify an agent token hash and evaluate bound policies across all `reqs`
    /// in a single transaction, incrementing `used_count` ONCE for the entire invocation.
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
        tenant_id: Id,
        vault_id: Id,
        token_prefix: &str,
        presented_token_hash: &KeyBytes,
        now: Timestamp,
    ) -> Result<VaultAgentToken, StoreError> {
        let _ = (tenant_id, vault_id, token_prefix, presented_token_hash, now);
        Err(StoreError::Unsupported)
    }

    /// Set or clear a [`VaultSecret`]'s `icon_id` while updating `metadata_cipher` for `row_version + 1`.
    #[allow(clippy::too_many_arguments)]
    async fn set_secret_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
        new_metadata_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            tenant_id,
            vault_id,
            secret_id,
            icon_id,
            new_metadata_cipher,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Set or clear a [`VaultFolder`]'s `icon_id` while updating `label_cipher` for `row_version + 1`.
    #[allow(clippy::too_many_arguments)]
    async fn set_folder_icon(
        &self,
        tenant_id: Id,
        vault_id: Id,
        folder_id: Id,
        icon_id: Option<&str>,
        new_label_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            tenant_id,
            vault_id,
            folder_id,
            icon_id,
            new_label_cipher,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Update a [`VaultSecret`]'s `disabled` flag and `expires_at` timestamp while re-sealing
    /// `metadata_cipher` for `row_version + 1`.
    #[allow(clippy::too_many_arguments)]
    async fn set_secret_status(
        &self,
        tenant_id: Id,
        vault_id: Id,
        secret_id: Id,
        disabled: bool,
        expires_at: Option<Timestamp>,
        new_metadata_cipher: &[u8],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let _ = (
            tenant_id,
            vault_id,
            secret_id,
            disabled,
            expires_at,
            new_metadata_cipher,
            expected_row_version,
            now,
            audit,
        );
        Err(StoreError::Unsupported)
    }

    /// Insert or update a non-secret local factor discovery hint (`vault_local_factor_hint`).
    async fn upsert_local_factor_hint(
        &self,
        hint: &VaultLocalFactorHint,
    ) -> Result<(), StoreError> {
        let _ = hint;
        Err(StoreError::Unsupported)
    }

    /// List non-secret local factor discovery hints for a local unlock slot.
    async fn list_local_factor_hints(
        &self,
        slot_id: Id,
    ) -> Result<Vec<VaultLocalFactorHint>, StoreError> {
        let _ = slot_id;
        Err(StoreError::Unsupported)
    }

    /// Atomically update a folder (parent, icon, label) and cascade canonical path + re-sealed
    /// `metadata_cipher` updates across every descendant item in its subtree; returns `sync_seq`.
    async fn update_folder_and_cascade_paths(
        &self,
        req: UpdateFolderCascadeRequest,
    ) -> Result<u64, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Update a secret's `folder_id`, `path`, `title`, and re-sealed `metadata_cipher` without
    /// creating a new `vault_secret_versions` row; returns `sync_seq`.
    async fn update_secret_metadata(
        &self,
        req: UpdateSecretMetadataRequest,
    ) -> Result<u64, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// Atomically commit an import bundle (optional passphrase `Secret` create/update, optional
    /// `Key`, optional `Certificate`, and `CertKey`/`Passphrase` links) in a single transaction.
    async fn commit_import_bundle(
        &self,
        req: ImportBundleRequest,
    ) -> Result<ImportBundleResult, StoreError> {
        let _ = req;
        Err(StoreError::Unsupported)
    }

    /// List `(secret_id, key_usage, key_kind)` for all `key` items in a vault in one query so
    /// summary listings avoid N+1 metadata lookups.
    async fn list_secret_key_meta(
        &self,
        tenant_id: Id,
        vault_id: Id,
    ) -> Result<Vec<(Id, KeyUsage, Option<KeyKind>)>, StoreError> {
        let _ = (tenant_id, vault_id);
        Ok(Vec::new())
    }
}

/// Request payload for atomic [`VaultStore::verify_and_consume_agent_token`].
#[derive(Debug)]
pub struct AgentTokenConsumeRequest {
    /// Target tenant ID.
    pub tenant_id: Id,
    /// Target vault ID.
    pub vault_id: Id,
    /// Target secret ID.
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
