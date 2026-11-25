//! SQLite row-to-domain mappers.

use neotales_dbapi::Row;
use vaelsguard_core::{
    ActorKind, AuditOutcome, CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, ItemLinkKind, KeyStatus, KeyUsage, KeyVisibility,
    LoginMatchKind, ModePolicy, PolicyScopeKind, PrincipalKind, SlotLayer, StoreError, Vault,
    VaultAudit, VaultCertMeta, VaultChangeLog, VaultEncryptionPolicy, VaultFolder, VaultGrant,
    VaultItem, VaultItemKind, VaultItemLink, VaultItemVersion, VaultItemVersionMeta, VaultKeyMeta,
    VaultKeySlot, VaultKind, VaultLocalUnlockSlot, VaultOwnerKind, VaultPath, VaultSlug,
    VaultSyncCursor, VaultSyncRemote, parse_canonical_permissions,
};

use crate::params::{
    map_db_error, read_bool, read_bytes32, read_id, read_opt_id, read_opt_ts, read_opt_u32,
    read_ts, read_u32, read_u64,
};

pub fn row_to_policy(row: &Row) -> Result<VaultEncryptionPolicy, StoreError> {
    let scope_kind: String = row.read("scope_kind").map_err(map_db_error)?;
    let mode_policy: String = row.read("mode_policy").map_err(map_db_error)?;
    let default_mode: String = row.read("default_mode").map_err(map_db_error)?;
    let updated_by_kind: String = row.read("updated_by_kind").map_err(map_db_error)?;
    Ok(VaultEncryptionPolicy {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        scope_kind: PolicyScopeKind::parse(&scope_kind)?,
        scope_id: read_id(row, "scope_id")?,
        mode_policy: ModePolicy::parse(&mode_policy)?,
        default_mode: EncryptionMode::parse(&default_mode)?,
        enforce_on_user_vaults: read_bool(row, "enforce_on_user_vaults")?,
        require_org_escrow: read_bool(row, "require_org_escrow")?,
        require_escrow_on_user_vaults: read_bool(row, "require_escrow_on_user_vaults")?,
        block_unmigrated_writes: read_bool(row, "block_unmigrated_writes")?,
        block_dirty_epoch_writes: read_bool(row, "block_dirty_epoch_writes")?,
        updated_by_kind: ActorKind::parse(&updated_by_kind)?,
        updated_by_id: read_opt_id(row, "updated_by_id")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_vault(row: &Row) -> Result<Vault, StoreError> {
    let vault_kind: String = row.read("vault_kind").map_err(map_db_error)?;
    let owner_kind: String = row.read("owner_kind").map_err(map_db_error)?;
    let slug: String = row.read("slug").map_err(map_db_error)?;
    let encryption_mode: String = row.read("encryption_mode").map_err(map_db_error)?;
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    Ok(Vault {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_kind: VaultKind::parse(&vault_kind)?,
        owner_kind: VaultOwnerKind::parse(&owner_kind)?,
        owner_id: read_id(row, "owner_id")?,
        slug: VaultSlug::parse(&slug).map_err(|_| StoreError::Corrupt)?,
        name: row.read("name").map_err(map_db_error)?,
        description: row.read("description").map_err(map_db_error)?,
        encryption_mode: EncryptionMode::parse(&encryption_mode)?,
        current_dek_id: read_id(row, "current_dek_id")?,
        current_dek_epoch: read_u32(row, "current_dek_epoch")?,
        outer_dek_id: read_opt_id(row, "outer_dek_id")?,
        outer_dek_epoch: read_opt_u32(row, "outer_dek_epoch")?,
        rekey_required: read_bool(row, "rekey_required")?,
        sync_seq: read_u64(row, "sync_seq")?,
        min_sync_seq: read_u64(row, "min_sync_seq")?,
        created_by_kind: ActorKind::parse(&created_by_kind)?,
        created_by_id: read_opt_id(row, "created_by_id")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_folder(row: &Row) -> Result<VaultFolder, StoreError> {
    Ok(VaultFolder {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        parent_id: read_opt_id(row, "parent_id")?,
        label_cipher: row.read("label_cipher").map_err(map_db_error)?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        outer_dek_epoch: read_opt_u32(row, "outer_dek_epoch")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_item(row: &Row) -> Result<VaultItem, StoreError> {
    let item_kind: String = row.read("item_kind").map_err(map_db_error)?;
    let path: String = row.read("path").map_err(map_db_error)?;
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    let updated_by_kind: String = row.read("updated_by_kind").map_err(map_db_error)?;
    Ok(VaultItem {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        folder_id: read_opt_id(row, "folder_id")?,
        item_kind: VaultItemKind::parse(&item_kind)?,
        path: VaultPath::parse(&path).map_err(|_| StoreError::Corrupt)?,
        title: row.read("title").map_err(map_db_error)?,
        metadata_cipher: row.read("metadata_cipher").map_err(map_db_error)?,
        current_version_id: read_opt_id(row, "current_version_id")?,
        current_version_num: read_u64(row, "current_version_num")?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        outer_dek_epoch: read_opt_u32(row, "outer_dek_epoch")?,
        disabled: read_bool(row, "disabled")?,
        expires_at: read_opt_ts(row, "expires_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        created_by_kind: ActorKind::parse(&created_by_kind)?,
        created_by_id: read_opt_id(row, "created_by_id")?,
        updated_by_kind: ActorKind::parse(&updated_by_kind)?,
        updated_by_id: read_opt_id(row, "updated_by_id")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn parse_field_manifest(raw: Option<String>) -> Result<Option<Vec<String>>, StoreError> {
    raw.map(|json| vaelsguard_core::parse_field_manifest(&json))
        .transpose()
}

pub fn row_to_item_version(row: &Row) -> Result<VaultItemVersion, StoreError> {
    let item_kind: String = row.read("item_kind").map_err(map_db_error)?;
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    let manifest_raw: Option<String> = row.read("field_manifest").map_err(map_db_error)?;
    Ok(VaultItemVersion {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        item_id: read_id(row, "item_id")?,
        item_kind: VaultItemKind::parse(&item_kind)?,
        version_num: read_u64(row, "version_num")?,
        dek_id: read_id(row, "dek_id")?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        outer_dek_id: read_opt_id(row, "outer_dek_id")?,
        outer_dek_epoch: read_opt_u32(row, "outer_dek_epoch")?,
        ciphertext: row.read("ciphertext").map_err(map_db_error)?,
        field_manifest: parse_field_manifest(manifest_raw)?,
        created_by_kind: ActorKind::parse(&created_by_kind)?,
        created_by_id: read_opt_id(row, "created_by_id")?,
        created_at: read_ts(row, "created_at")?,
    })
}

pub fn row_to_item_version_meta(row: &Row) -> Result<VaultItemVersionMeta, StoreError> {
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    let manifest_raw: Option<String> = row.read("field_manifest").map_err(map_db_error)?;
    Ok(VaultItemVersionMeta {
        id: read_id(row, "id")?,
        item_id: read_id(row, "item_id")?,
        version_num: read_u64(row, "version_num")?,
        dek_id: read_id(row, "dek_id")?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        outer_dek_id: read_opt_id(row, "outer_dek_id")?,
        outer_dek_epoch: read_opt_u32(row, "outer_dek_epoch")?,
        field_manifest: parse_field_manifest(manifest_raw)?,
        created_by_kind: ActorKind::parse(&created_by_kind)?,
        created_by_id: read_opt_id(row, "created_by_id")?,
        created_at: read_ts(row, "created_at")?,
    })
}

pub fn row_to_key_meta(row: &Row) -> Result<VaultKeyMeta, StoreError> {
    let usage: String = row.read("key_usage").map_err(map_db_error)?;
    let visibility: String = row.read("visibility").map_err(map_db_error)?;
    Ok(VaultKeyMeta {
        item_id: read_id(row, "item_id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        key_usage: KeyUsage::parse(&usage)?,
        visibility: KeyVisibility::parse(&visibility)?,
        algorithm: row.read("algorithm").map_err(map_db_error)?,
        fingerprint: row.read("fingerprint").map_err(map_db_error)?,
        public_blob: row.read("public_blob").map_err(map_db_error)?,
        comment: row.read("comment").map_err(map_db_error)?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_cert_meta(row: &Row) -> Result<VaultCertMeta, StoreError> {
    let encoding: String = row.read("encoding").map_err(map_db_error)?;
    Ok(VaultCertMeta {
        item_id: read_id(row, "item_id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        encoding: CertEncoding::parse(&encoding)?,
        fingerprint: row.read("fingerprint").map_err(map_db_error)?,
        subject: row.read("subject").map_err(map_db_error)?,
        issuer: row.read("issuer").map_err(map_db_error)?,
        serial: row.read("serial").map_err(map_db_error)?,
        not_before: read_ts(row, "not_before")?,
        not_after: read_ts(row, "not_after")?,
        updated_at: read_ts(row, "updated_at")?,
    })
}

pub fn row_to_item_link(row: &Row) -> Result<VaultItemLink, StoreError> {
    let link_kind: String = row.read("link_kind").map_err(map_db_error)?;
    let source_kind: String = row.read("source_kind").map_err(map_db_error)?;
    let target_kind: String = row.read("target_kind").map_err(map_db_error)?;
    Ok(VaultItemLink {
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        link_kind: ItemLinkKind::parse(&link_kind)?,
        source_id: read_id(row, "source_id")?,
        source_kind: VaultItemKind::parse(&source_kind)?,
        target_id: read_id(row, "target_id")?,
        target_kind: VaultItemKind::parse(&target_kind)?,
        created_at: read_ts(row, "created_at")?,
    })
}

pub fn row_to_key_slot(row: &Row) -> Result<VaultKeySlot, StoreError> {
    let slot_layer: String = row.read("slot_layer").map_err(map_db_error)?;
    let principal_kind: String = row.read("principal_kind").map_err(map_db_error)?;
    let status: String = row.read("status").map_err(map_db_error)?;
    Ok(VaultKeySlot {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        slot_layer: SlotLayer::parse(&slot_layer)?,
        dek_id: read_id(row, "dek_id")?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        principal_kind: PrincipalKind::parse(&principal_kind)?,
        principal_id: read_id(row, "principal_id")?,
        recipient_key_id: read_opt_id(row, "recipient_key_id")?,
        wrapped_dek: row.read("wrapped_dek").map_err(map_db_error)?,
        status: KeyStatus::parse(&status)?,
        expires_at: read_opt_ts(row, "expires_at")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_audit(row: &Row) -> Result<VaultAudit, StoreError> {
    let actor_kind: String = row.read("actor_kind").map_err(map_db_error)?;
    let outcome: String = row.read("outcome").map_err(map_db_error)?;
    Ok(VaultAudit {
        id: read_id(row, "id")?,
        chain_scope: read_id(row, "chain_scope")?,
        chain_seq: read_u64(row, "chain_seq")?,
        tenant_id: read_opt_id(row, "tenant_id")?,
        vault_id: read_opt_id(row, "vault_id")?,
        actor_kind: ActorKind::parse(&actor_kind)?,
        actor_id: read_opt_id(row, "actor_id")?,
        token_id: read_opt_id(row, "token_id")?,
        action: row.read("action").map_err(map_db_error)?,
        subject_kind: row.read("subject_kind").map_err(map_db_error)?,
        subject_id: read_opt_id(row, "subject_id")?,
        outcome: AuditOutcome::parse(&outcome)?,
        ip: row.read("ip").map_err(map_db_error)?,
        user_agent: row.read("user_agent").map_err(map_db_error)?,
        detail_code: row.read("detail_code").map_err(map_db_error)?,
        prev_hash: read_bytes32(row, "prev_hash")?,
        entry_hash: read_bytes32(row, "entry_hash")?,
        created_at: read_ts(row, "created_at")?,
    })
}

pub fn row_to_change_log(row: &Row) -> Result<VaultChangeLog, StoreError> {
    let entity_kind: String = row.read("entity_kind").map_err(map_db_error)?;
    let item_kind: Option<String> = row.read("item_kind").map_err(map_db_error)?;
    let op: String = row.read("op").map_err(map_db_error)?;
    Ok(VaultChangeLog {
        vault_id: read_id(row, "vault_id")?,
        sync_seq: read_u64(row, "sync_seq")?,
        tenant_id: read_id(row, "tenant_id")?,
        folder_id: read_opt_id(row, "folder_id")?,
        entity_kind: ChangeEntityKind::parse(&entity_kind)?,
        entity_id: read_id(row, "entity_id")?,
        item_kind: item_kind.as_deref().map(VaultItemKind::parse).transpose()?,
        op: ChangeOp::parse(&op)?,
        created_at: read_ts(row, "created_at")?,
    })
}

pub fn row_to_sync_cursor(row: &Row) -> Result<VaultSyncCursor, StoreError> {
    Ok(VaultSyncCursor {
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        device_id: read_id(row, "device_id")?,
        last_sync_seq: read_u64(row, "last_sync_seq")?,
        last_synced_at: read_ts(row, "last_synced_at")?,
    })
}

pub fn row_to_local_unlock_slot(row: &Row) -> Result<VaultLocalUnlockSlot, StoreError> {
    let status_str: String = row.read("status").map_err(map_db_error)?;
    let status = KeyStatus::parse(&status_str)?;
    let wrapped: Option<Vec<u8>> = row.read("wrapped_local_mk").map_err(map_db_error)?;
    let wrapped_local_mk = match (status, wrapped) {
        (KeyStatus::Active, Some(b)) => b,
        (KeyStatus::Revoked, opt) => opt.unwrap_or_default(),
        (KeyStatus::Active, None) | (KeyStatus::Rotated, _) => return Err(StoreError::Corrupt),
    };
    Ok(VaultLocalUnlockSlot {
        id: read_id(row, "id")?,
        slot_label: row.read("slot_label").map_err(map_db_error)?,
        factor_manifest: row.read("factor_manifest").map_err(map_db_error)?,
        wrapped_local_mk,
        status,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_sync_remote(row: &Row) -> Result<VaultSyncRemote, StoreError> {
    Ok(VaultSyncRemote {
        id: read_id(row, "id")?,
        vault_id: read_id(row, "vault_id")?,
        remote_url: row.read("remote_url").map_err(map_db_error)?,
        remote_tenant_id: read_id(row, "remote_tenant_id")?,
        remote_vault_id: read_id(row, "remote_vault_id")?,
        last_pushed_seq: read_u64(row, "last_pushed_seq")?,
        last_pulled_seq: read_u64(row, "last_pulled_seq")?,
        last_synced_at: read_opt_ts(row, "last_synced_at")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
    })
}

/// Kept for future `list_grants` reuse.
#[allow(dead_code)]
pub fn row_to_grant(row: &Row) -> Result<VaultGrant, StoreError> {
    let scope_kind: String = row.read("scope_kind").map_err(map_db_error)?;
    let principal_kind: String = row.read("principal_kind").map_err(map_db_error)?;
    let effect: String = row.read("effect").map_err(map_db_error)?;
    let perms_json: String = row.read("permissions").map_err(map_db_error)?;
    let granted_by_kind: String = row.read("granted_by_kind").map_err(map_db_error)?;
    Ok(VaultGrant {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        scope_kind: GrantScopeKind::parse(&scope_kind)?,
        folder_id: read_opt_id(row, "folder_id")?,
        item_id: read_opt_id(row, "item_id")?,
        principal_kind: GrantPrincipalKind::parse(&principal_kind)?,
        principal_id: read_id(row, "principal_id")?,
        effect: GrantEffect::parse(&effect)?,
        permissions: parse_canonical_permissions(&perms_json)?,
        expires_at: read_opt_ts(row, "expires_at")?,
        granted_by_kind: ActorKind::parse(&granted_by_kind)?,
        granted_by_id: read_opt_id(row, "granted_by_id")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
    })
}

#[allow(dead_code)]
pub fn _unused_login_match(_k: LoginMatchKind) {}
