//! Dialect-neutral row-to-domain mappers over `neotales-dbapi`.

#![allow(missing_docs, clippy::missing_errors_doc)]

use neotales_dbapi::Row;
use vaelguard_core::{
    ActorKind, AuditOutcome, CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, KeyBytes, KeyKind, KeyStatus, KeyUsage, KeyVisibility,
    LocalFactorKind, LoginMatchKind, ModePolicy, PolicyScopeKind, PrincipalKind, SecretLinkKind,
    SlotLayer, StoreError, Vault, VaultAgentPolicy, VaultAgentToken, VaultAttachment,
    VaultAttachmentMeta, VaultAudit, VaultCertMeta, VaultChangeLog, VaultEncryptionPolicy,
    VaultFolder, VaultGrant, VaultIcon, VaultIconKind, VaultKeyMeta, VaultKeySlot, VaultKind,
    VaultLocalFactorHint, VaultLocalUnlockSlot, VaultOwnerKind, VaultPasskeyIndex, VaultPath,
    VaultSecret, VaultSecretKind, VaultSecretLink, VaultSecretTag, VaultSecretVersion,
    VaultSecretVersionMeta, VaultSlug, VaultSyncCursor, VaultSyncRemote,
    parse_agent_allowed_commands, parse_agent_allowed_fields, parse_agent_policy_ids,
    parse_canonical_permissions, validate_agent_policy,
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
        icon_id: row.read("icon_id").map_err(map_db_error)?,
        label_cipher: row.read("label_cipher").map_err(map_db_error)?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        outer_dek_epoch: read_opt_u32(row, "outer_dek_epoch")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_secret(row: &Row) -> Result<VaultSecret, StoreError> {
    let secret_kind: String = row.read("item_kind").map_err(map_db_error)?;
    let path: String = row.read("path").map_err(map_db_error)?;
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    let updated_by_kind: String = row.read("updated_by_kind").map_err(map_db_error)?;
    Ok(VaultSecret {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        folder_id: read_opt_id(row, "folder_id")?,
        secret_kind: VaultSecretKind::parse(&secret_kind)?,
        path: VaultPath::parse(&path).map_err(|_| StoreError::Corrupt)?,
        title: row.read("title").map_err(map_db_error)?,
        icon_id: row.read("icon_id").map_err(map_db_error)?,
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
    raw.map(|json| vaelguard_core::parse_field_manifest(&json))
        .transpose()
}

pub fn row_to_secret_version(row: &Row) -> Result<VaultSecretVersion, StoreError> {
    let secret_kind: String = row.read("item_kind").map_err(map_db_error)?;
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    let manifest_raw: Option<String> = row.read("field_manifest").map_err(map_db_error)?;
    Ok(VaultSecretVersion {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "item_id")?,
        secret_kind: VaultSecretKind::parse(&secret_kind)?,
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

pub fn row_to_secret_version_meta(row: &Row) -> Result<VaultSecretVersionMeta, StoreError> {
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    let manifest_raw: Option<String> = row.read("field_manifest").map_err(map_db_error)?;
    Ok(VaultSecretVersionMeta {
        id: read_id(row, "id")?,
        secret_id: read_id(row, "item_id")?,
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
    let key_kind_raw: Option<String> = row.read("key_kind").map_err(map_db_error)?;
    let key_kind = key_kind_raw.as_deref().map(KeyKind::parse).transpose()?;
    let visibility: String = row.read("visibility").map_err(map_db_error)?;
    Ok(VaultKeyMeta {
        secret_id: read_id(row, "item_id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        key_usage: KeyUsage::parse(&usage)?,
        key_kind,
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
        secret_id: read_id(row, "item_id")?,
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

pub fn row_to_secret_link(row: &Row) -> Result<VaultSecretLink, StoreError> {
    let link_kind: String = row.read("link_kind").map_err(map_db_error)?;
    let source_kind: String = row.read("source_kind").map_err(map_db_error)?;
    let target_kind: String = row.read("target_kind").map_err(map_db_error)?;
    Ok(VaultSecretLink {
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        link_kind: SecretLinkKind::parse(&link_kind)?,
        source_id: read_id(row, "source_id")?,
        source_kind: VaultSecretKind::parse(&source_kind)?,
        target_id: read_id(row, "target_id")?,
        target_kind: VaultSecretKind::parse(&target_kind)?,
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
        secret_kind: item_kind
            .as_deref()
            .map(VaultSecretKind::parse)
            .transpose()?,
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
        secret_id: read_opt_id(row, "item_id")?,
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

pub fn row_to_icon(row: &Row) -> Result<VaultIcon, StoreError> {
    let kind_str: String = row.read("kind").map_err(map_db_error)?;
    let kind = VaultIconKind::parse(&kind_str)?;
    let slug_raw: Option<String> = row.read("slug").map_err(map_db_error)?;
    let slug = slug_raw
        .as_deref()
        .map(VaultSlug::parse)
        .transpose()
        .map_err(|_| StoreError::Corrupt)?;
    let sha_raw: Option<Vec<u8>> = row.read("sha256").map_err(map_db_error)?;
    let sha256 = sha_raw
        .map(|b| <[u8; 32]>::try_from(b).map_err(|_| StoreError::Corrupt))
        .transpose()?;
    let width_raw: Option<i64> = row.read("width").map_err(map_db_error)?;
    let width = width_raw
        .map(|v| u16::try_from(v).map_err(|_| StoreError::Corrupt))
        .transpose()?;
    let height_raw: Option<i64> = row.read("height").map_err(map_db_error)?;
    let height = height_raw
        .map(|v| u16::try_from(v).map_err(|_| StoreError::Corrupt))
        .transpose()?;
    let icon = VaultIcon {
        id: row.read("id").map_err(map_db_error)?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        kind,
        slug,
        sha256,
        width,
        height,
        bytes: row.read("png_bytes").map_err(map_db_error)?,
        created_at: read_ts(row, "created_at")?,
    };
    icon.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(icon)
}

pub fn row_to_tag(row: &Row) -> Result<VaultSecretTag, StoreError> {
    let has_value = read_bool(row, "has_value")?;
    let val_raw: String = row.read("tag_value").map_err(map_db_error)?;
    let tag_value = if has_value {
        Some(val_raw)
    } else if val_raw.is_empty() {
        None
    } else {
        return Err(StoreError::Corrupt);
    };
    let tag = VaultSecretTag {
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "item_id")?,
        tag_key: row.read("tag_key").map_err(map_db_error)?,
        tag_value,
        created_at: read_ts(row, "created_at")?,
    };
    tag.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(tag)
}

pub fn row_to_attachment_meta(row: &Row) -> Result<VaultAttachmentMeta, StoreError> {
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    Ok(VaultAttachmentMeta {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "item_id")?,
        dek_id: read_id(row, "dek_id")?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        outer_dek_id: read_opt_id(row, "outer_dek_id")?,
        outer_dek_epoch: read_opt_u32(row, "outer_dek_epoch")?,
        meta_cipher: row.read("meta_cipher").map_err(map_db_error)?,
        plaintext_size: read_u64(row, "plaintext_size")?,
        created_by_kind: ActorKind::parse(&created_by_kind)?,
        created_by_id: read_opt_id(row, "created_by_id")?,
        created_at: read_ts(row, "created_at")?,
    })
}

pub fn row_to_attachment(row: &Row) -> Result<VaultAttachment, StoreError> {
    Ok(VaultAttachment {
        meta: row_to_attachment_meta(row)?,
        ciphertext: row.read("ciphertext").map_err(map_db_error)?,
    })
}

#[allow(dead_code)]
pub fn row_to_passkey_index(row: &Row) -> Result<VaultPasskeyIndex, StoreError> {
    Ok(VaultPasskeyIndex {
        secret_id: read_id(row, "item_id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        dek_epoch: read_u32(row, "dek_epoch")?,
        rp_id_hmac: read_bytes32(row, "rp_id_hmac")?,
        cred_id_hmac: read_bytes32(row, "cred_id_hmac")?,
    })
}

pub fn row_to_agent_policy(row: &Row) -> Result<VaultAgentPolicy, StoreError> {
    let effect_str: String = row.read("effect").map_err(map_db_error)?;
    let fields_json: String = row.read("allowed_fields").map_err(map_db_error)?;
    let cmds_json: String = row.read("allowed_commands").map_err(map_db_error)?;
    let prio_raw: i64 = row.read("priority").map_err(map_db_error)?;
    let priority = i32::try_from(prio_raw).map_err(|_| StoreError::Corrupt)?;
    let policy = VaultAgentPolicy {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        name: row.read("name").map_err(map_db_error)?,
        description: row.read("description").map_err(map_db_error)?,
        effect: GrantEffect::parse(&effect_str)?,
        folder_id: read_opt_id(row, "folder_id")?,
        include_subfolders: read_bool(row, "include_subfolders")?,
        secret_id: read_opt_id(row, "item_id")?,
        path_pattern: row.read("path_pattern").map_err(map_db_error)?,
        tag_key: row.read("tag_key").map_err(map_db_error)?,
        tag_value: row.read("tag_value").map_err(map_db_error)?,
        allowed_fields: parse_agent_allowed_fields(&fields_json)?,
        can_use: read_bool(row, "can_use")?,
        can_read_meta: read_bool(row, "can_read_meta")?,
        can_reveal: read_bool(row, "can_reveal")?,
        can_write: read_bool(row, "can_write")?,
        allowed_commands: parse_agent_allowed_commands(&cmds_json)?,
        priority,
        disabled: read_bool(row, "disabled")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        row_version: read_u64(row, "row_version")?,
    };
    validate_agent_policy(&policy).map_err(|_| StoreError::CorruptAcl)?;
    Ok(policy)
}

pub fn row_to_agent_token(row: &Row) -> Result<VaultAgentToken, StoreError> {
    let policy_json: String = row.read("policy_ids").map_err(map_db_error)?;
    let max_uses_raw: Option<i64> = row.read("max_uses").map_err(map_db_error)?;
    let max_uses = max_uses_raw
        .map(|v| u64::try_from(v).map_err(|_| StoreError::Corrupt))
        .transpose()?;
    Ok(VaultAgentToken {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        vault_id: read_id(row, "vault_id")?,
        label: row.read("label").map_err(map_db_error)?,
        token_prefix: row.read("token_prefix").map_err(map_db_error)?,
        token_hash: KeyBytes::new(read_bytes32(row, "token_hash")?),
        policy_ids: parse_agent_policy_ids(&policy_json)?,
        expires_at: read_opt_ts(row, "expires_at")?,
        max_uses,
        used_count: read_u64(row, "used_count")?,
        last_used_at: read_opt_ts(row, "last_used_at")?,
        created_at: read_ts(row, "created_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

pub fn row_to_local_factor_hint(row: &Row) -> Result<VaultLocalFactorHint, StoreError> {
    let idx_raw: i64 = row.read("factor_idx").map_err(map_db_error)?;
    let factor_idx = u8::try_from(idx_raw).map_err(|_| StoreError::Corrupt)?;
    let kind_str: String = row.read("factor_kind").map_err(map_db_error)?;
    let factor_kind = LocalFactorKind::parse(&kind_str)?;
    let hint = VaultLocalFactorHint {
        slot_id: read_id(row, "slot_id")?,
        factor_idx,
        factor_kind,
        hint_json: row.read("hint_json").map_err(map_db_error)?,
    };
    hint.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(hint)
}

#[allow(dead_code)]
pub fn _unused_login_match(_k: LoginMatchKind) {}
