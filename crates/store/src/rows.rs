//! Dialect-neutral Mark 2 row-to-domain mappers over `neotales-dbapi`.
//!
//! Every decoder mirrors its `vault_*` table column-for-column and fails closed with a
//! sanitized [`StoreError::Corrupt`] (or [`StoreError::CorruptAcl`] for ACL material) on
//! malformed rows. None of these functions panic.

#![allow(missing_docs, clippy::missing_errors_doc)]

use neotales_dbapi::Row;
use vaelguard_core::{
    ActorKind, AttachmentKey, AuditOutcome, CertEncoding, ChangeEntityKind, ChangeOp,
    EncryptionMode, FieldKey, FieldStorage, FieldTypeHint, FieldValueRule, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, GroupPrefix, InstanceFlavor, KeyBytes, KeyEpochLayer,
    KeyKind, KeyStatus, KeyUsage, KeyVisibility, MemberRole, MemberState, PathSegment,
    PrincipalKind, ScopeStatus, SecretTemplateManifest, ShareDomain, StoreError, TemplateAlias,
    TemplateFieldDef, TemplateFieldTarget, TemplateState, UrlOrigin, Vault, VaultAgentPolicy,
    VaultAgentToken, VaultAttachment, VaultAttachmentBlob, VaultAttachmentMeta, VaultAudit,
    VaultCert, VaultCertMeta, VaultChangeLog, VaultGrant, VaultGroup, VaultIcon, VaultIconKind,
    VaultKey, VaultKeyEpoch, VaultKeyMeta, VaultKeySlot, VaultKind, VaultLocalUnlockSlot,
    VaultMember, VaultMemberGroup, VaultMemberGroupMember, VaultMemberShare, VaultScope,
    VaultSecret, VaultSecretField, VaultSecretTag, VaultSecretVersion,
    VaultSecretVersionAttachment, VaultSecretVersionField, VaultSecretVersionMeta,
    VaultSecretVersionTag, VaultSlug, VaultSyncCursor, parse_agent_allowed_commands,
    parse_agent_allowed_fields, parse_agent_policy_ids, parse_canonical_permissions,
    validate_agent_policy, validate_plaintext_url,
};

use crate::params::{
    map_db_error, read_bool, read_bytes32, read_i64, read_id, read_opt_id, read_opt_ts,
    read_opt_u64, read_opt_varbinary, read_ts, read_u64, read_varbinary,
};

fn path_segment(raw: &str) -> Result<PathSegment, StoreError> {
    PathSegment::parse(raw).map_err(|_| StoreError::Corrupt)
}

fn group_prefix(raw: &str) -> Result<GroupPrefix, StoreError> {
    GroupPrefix::parse(raw).map_err(|_| StoreError::Corrupt)
}

fn field_key(raw: &str) -> Result<FieldKey, StoreError> {
    FieldKey::parse(raw).map_err(|_| StoreError::Corrupt)
}

fn attachment_key(raw: &str) -> Result<AttachmentKey, StoreError> {
    AttachmentKey::parse(raw).map_err(|_| StoreError::Corrupt)
}

fn vault_slug(raw: &str) -> Result<VaultSlug, StoreError> {
    VaultSlug::parse(raw).map_err(|_| StoreError::Corrupt)
}

/// Decode a stored `url_origin` `VarBinary` value into an [`UrlOrigin`].
fn read_url_origin(row: &Row, col: &str) -> Result<Option<UrlOrigin>, StoreError> {
    let Some(raw) = read_opt_varbinary(row, col)? else {
        return Ok(None);
    };
    // `url_origin` is always the canonical `scheme://host[:port]` derivation of `url`;
    // reconstructing it through the same validator also rejects stored non-HTTP(S) values.
    validate_plaintext_url(&raw)
        .map_err(|_| StoreError::Corrupt)?
        .ok_or(StoreError::Corrupt)
        .map(Some)
}

fn read_opt_short(row: &Row, col: &str) -> Result<Option<u16>, StoreError> {
    let raw: Option<i64> = row.read(col).map_err(map_db_error)?;
    raw.map_or(Ok(None), |v| {
        u16::try_from(v).map(Some).map_err(|_| StoreError::Corrupt)
    })
}

fn read_opt_sha256(row: &Row, col: &str) -> Result<Option<[u8; 32]>, StoreError> {
    let raw: Option<Vec<u8>> = row.read(col).map_err(map_db_error)?;
    raw.map_or(Ok(None), |b| {
        b.try_into().map(Some).map_err(|_| StoreError::Corrupt)
    })
}

/// Decode a `vault_scope` row.
pub fn row_to_scope(row: &Row) -> Result<VaultScope, StoreError> {
    let flavor: String = row.read("flavor").map_err(map_db_error)?;
    let status: String = row.read("status").map_err(map_db_error)?;
    Ok(VaultScope {
        id: read_id(row, "id")?,
        flavor: InstanceFlavor::parse(&flavor)?,
        status: ScopeStatus::parse(&status)?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a `vault` row.
pub fn row_to_vault(row: &Row) -> Result<Vault, StoreError> {
    let slug: String = row.read("slug").map_err(map_db_error)?;
    let vault_kind: String = row.read("vault_kind").map_err(map_db_error)?;
    let encryption_mode: String = row.read("encryption_mode").map_err(map_db_error)?;
    Ok(Vault {
        id: read_id(row, "id")?,
        scope_id: read_id(row, "scope_id")?,
        slug: vault_slug(&slug)?,
        name: row.read("name").map_err(map_db_error)?,
        description: row.read("description").map_err(map_db_error)?,
        vault_kind: VaultKind::parse(&vault_kind)?,
        encryption_mode: EncryptionMode::parse(&encryption_mode)?,
        current_inner_key_id: read_id(row, "current_inner_key_id")?,
        current_outer_key_id: read_opt_id(row, "current_outer_key_id")?,
        rekey_required: read_bool(row, "rekey_required")?,
        sync_seq: read_u64(row, "sync_seq")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a `vault_key_epoch` row.
pub fn row_to_key_epoch(row: &Row) -> Result<VaultKeyEpoch, StoreError> {
    let layer: String = row.read("layer").map_err(map_db_error)?;
    Ok(VaultKeyEpoch {
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        layer: KeyEpochLayer::parse(&layer)?,
        epoch: read_u64(row, "epoch")?,
        created_at: read_ts(row, "created_at")?,
        retired_at: read_opt_ts(row, "retired_at")?,
    })
}

/// Decode a `vault_key_slot` row.
pub fn row_to_key_slot(row: &Row) -> Result<VaultKeySlot, StoreError> {
    let layer: String = row.read("layer").map_err(map_db_error)?;
    let principal_kind: String = row.read("principal_kind").map_err(map_db_error)?;
    let status: String = row.read("status").map_err(map_db_error)?;
    Ok(VaultKeySlot {
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        key_id: read_id(row, "key_id")?,
        layer: KeyEpochLayer::parse(&layer)?,
        epoch: read_u64(row, "epoch")?,
        principal_kind: PrincipalKind::parse(&principal_kind)?,
        principal_id: read_id(row, "principal_id")?,
        recipient_key_id: read_opt_id(row, "recipient_key_id")?,
        wrapped_key: row.read("wrapped_key").map_err(map_db_error)?,
        status: KeyStatus::parse(&status)?,
        expires_at: read_opt_ts(row, "expires_at")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a `vault_local_unlock_slot` row.
///
/// An active slot must carry a `wrapped_local_mk`; a revoked slot must carry `NULL`.
pub fn row_to_local_unlock_slot(row: &Row) -> Result<VaultLocalUnlockSlot, StoreError> {
    let status_str: String = row.read("status").map_err(map_db_error)?;
    let status = KeyStatus::parse(&status_str)?;
    let wrapped_local_mk: Option<Vec<u8>> = row.read("wrapped_local_mk").map_err(map_db_error)?;
    match (status, wrapped_local_mk.as_ref()) {
        (KeyStatus::Active, None)
        | (KeyStatus::Revoked, Some(_))
        | (KeyStatus::Rotated | KeyStatus::Expired | KeyStatus::Disabled, _) => {
            return Err(StoreError::Corrupt);
        }
        _ => {}
    }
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

/// Decode a `vault_icon` row, validating kind-specific structural invariants.
pub fn row_to_icon(row: &Row) -> Result<VaultIcon, StoreError> {
    let kind_str: String = row.read("kind").map_err(map_db_error)?;
    let kind = VaultIconKind::parse(&kind_str)?;
    let icon = VaultIcon {
        vault_id: read_id(row, "vault_id")?,
        id: row.read("id").map_err(map_db_error)?,
        kind,
        png_bytes: row.read("png_bytes").map_err(map_db_error)?,
        width: read_opt_short(row, "width")?,
        height: read_opt_short(row, "height")?,
        sha256: read_opt_sha256(row, "sha256")?,
        created_at: read_ts(row, "created_at")?,
    };
    icon.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(icon)
}

/// Decode a `vault_group` row, validating slot/prefix/name invariants.
pub fn row_to_group(row: &Row) -> Result<VaultGroup, StoreError> {
    let slug = read_varbinary(row, "slug")?;
    let full_prefix = read_varbinary(row, "full_prefix")?;
    let group = VaultGroup {
        id: read_id(row, "id")?,
        vault_id: read_id(row, "vault_id")?,
        parent_id: read_opt_id(row, "parent_id")?,
        parent_slot: read_id(row, "parent_slot")?,
        name: row.read("name").map_err(map_db_error)?,
        slug: path_segment(&slug)?,
        icon_id: row.read("icon_id").map_err(map_db_error)?,
        sort_order: read_i64(row, "sort_order")?,
        full_prefix: group_prefix(&full_prefix)?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    };
    group.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(group)
}

/// Decode a `vault_secret_template` header row (fields/aliases are separate tables).
pub fn row_to_template(row: &Row) -> Result<SecretTemplateManifest, StoreError> {
    let state: String = row.read("state").map_err(map_db_error)?;
    Ok(SecretTemplateManifest {
        secret_type: row.read("secret_type").map_err(map_db_error)?,
        revision: read_i64(row, "revision")?,
        owner_scope_id: read_opt_id(row, "owner_scope_id")?,
        display_name: row.read("display_name").map_err(map_db_error)?,
        leaf_label: row.read("leaf_label").map_err(map_db_error)?,
        value_label: row.read("value_label").map_err(map_db_error)?,
        state: TemplateState::parse(&state).map_err(|_| StoreError::Corrupt)?,
        fields: Vec::new(),
        aliases: Vec::new(),
    })
}

/// Decode a `vault_secret_template_field` row.
pub fn row_to_template_field(row: &Row) -> Result<TemplateFieldDef, StoreError> {
    let target: String = row.read("target").map_err(map_db_error)?;
    let hint: String = row.read("type_hint").map_err(map_db_error)?;
    let storage: String = row.read("storage").map_err(map_db_error)?;
    let value_rule_raw: Option<String> = row.read("value_rule").map_err(map_db_error)?;
    let value_rule = match value_rule_raw {
        None => None,
        Some(raw) => {
            Some(serde_json::from_str::<FieldValueRule>(&raw).map_err(|_| StoreError::Corrupt)?)
        }
    };
    Ok(TemplateFieldDef {
        field_key: field_key(&row.read::<String>("field_key").map_err(map_db_error)?)?,
        target: TemplateFieldTarget::parse(&target).map_err(|_| StoreError::Corrupt)?,
        label: row.read("label").map_err(map_db_error)?,
        type_hint: FieldTypeHint::parse(&hint).map_err(|_| StoreError::Corrupt)?,
        storage: FieldStorage::parse(&storage).map_err(|_| StoreError::Corrupt)?,
        required: read_bool(row, "required")?,
        featured: read_bool(row, "featured")?,
        sort_order: read_i64(row, "sort_order")?,
        value_rule,
    })
}

/// Decode a `vault_secret_template_alias` row.
pub fn row_to_template_alias(row: &Row) -> Result<TemplateAlias, StoreError> {
    Ok(TemplateAlias {
        alias: field_key(&row.read::<String>("alias").map_err(map_db_error)?)?,
        field_key: field_key(&row.read::<String>("field_key").map_err(map_db_error)?)?,
    })
}

/// Decode a `vault_secret` row (shared data columns).
pub fn row_to_secret(row: &Row) -> Result<VaultSecret, StoreError> {
    let leaf_key = read_varbinary(row, "leaf_key")?;
    let created_by_kind: String = row.read("created_by_kind").map_err(map_db_error)?;
    let updated_by_kind: String = row.read("updated_by_kind").map_err(map_db_error)?;
    let secret = VaultSecret {
        id: read_id(row, "id")?,
        vault_id: read_id(row, "vault_id")?,
        group_id: read_opt_id(row, "group_id")?,
        group_slot: read_id(row, "group_slot")?,
        leaf_key: path_segment(&leaf_key)?,
        secret_type: row.read("secret_type").map_err(map_db_error)?,
        template_revision: read_i64(row, "template_revision")?,
        url: row.read("url").map_err(map_db_error)?,
        url_origin: read_url_origin(row, "url_origin")?,
        username: row.read("username").map_err(map_db_error)?,
        sort_order: read_i64(row, "sort_order")?,
        icon_id: row.read("icon_id").map_err(map_db_error)?,
        row_version: read_u64(row, "row_version")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        expires_at: read_opt_ts(row, "expires_at")?,
        disabled: read_bool(row, "disabled")?,
        created_by_kind: ActorKind::parse(&created_by_kind)?,
        created_by_id: read_opt_id(row, "created_by_id")?,
        updated_by_kind: ActorKind::parse(&updated_by_kind)?,
        updated_by_id: read_opt_id(row, "updated_by_id")?,
        value_cipher: row.read("value_cipher").map_err(map_db_error)?,
        value_seal_id: read_id(row, "value_seal_id")?,
        value_key_id: read_id(row, "value_key_id")?,
        value_outer_key_id: read_opt_id(row, "value_outer_key_id")?,
        notes_cipher: row.read("notes_cipher").map_err(map_db_error)?,
        notes_seal_id: read_opt_id(row, "notes_seal_id")?,
        notes_key_id: read_opt_id(row, "notes_key_id")?,
        notes_outer_key_id: read_opt_id(row, "notes_outer_key_id")?,
    };
    secret.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(secret)
}

/// Decode a `vault_secret_version` row (shared data columns plus `recorded_at`).
pub fn row_to_secret_version(row: &Row) -> Result<VaultSecretVersion, StoreError> {
    let secret = row_to_secret(row)?;
    let recorded_at = read_ts(row, "recorded_at")?;
    Ok(VaultSecretVersion::from_secret(&secret, recorded_at))
}

/// Decode a non-ciphertext `vault_secret_version` projection row.
pub fn row_to_secret_version_meta(row: &Row) -> Result<VaultSecretVersionMeta, StoreError> {
    let leaf_key = read_varbinary(row, "leaf_key")?;
    Ok(VaultSecretVersionMeta {
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        row_version: read_u64(row, "row_version")?,
        secret_type: row.read("secret_type").map_err(map_db_error)?,
        template_revision: read_i64(row, "template_revision")?,
        group_id: read_opt_id(row, "group_id")?,
        leaf_key: path_segment(&leaf_key)?,
        disabled: read_bool(row, "disabled")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        recorded_at: read_ts(row, "recorded_at")?,
    })
}

fn read_field_storage(row: &Row, name: &str) -> Result<FieldStorage, StoreError> {
    let raw: String = row.read(name).map_err(map_db_error)?;
    FieldStorage::parse(&raw).map_err(|_| StoreError::Corrupt)
}

fn read_field_type_hint(row: &Row, name: &str) -> Result<FieldTypeHint, StoreError> {
    let raw: String = row.read(name).map_err(map_db_error)?;
    FieldTypeHint::parse(&raw).map_err(|_| StoreError::Corrupt)
}

fn read_plain_digest(row: &Row, name: &str) -> Result<Option<[u8; 32]>, StoreError> {
    read_opt_sha256(row, name)
}

/// Decode a `vault_secret_field` row, validating storage-side exclusivity.
pub fn row_to_secret_field(row: &Row) -> Result<VaultSecretField, StoreError> {
    let field_key = read_varbinary(row, "field_key")?;
    let field = VaultSecretField {
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "secret_id")?,
        field_id: read_id(row, "field_id")?,
        field_key: FieldKey::parse(&field_key).map_err(|_| StoreError::Corrupt)?,
        label: row.read("label").map_err(map_db_error)?,
        type_hint: read_field_type_hint(row, "type_hint")?,
        sort_order: read_i64(row, "sort_order")?,
        storage: read_field_storage(row, "storage")?,
        plain_value: row.read("plain_value").map_err(map_db_error)?,
        plain_digest: read_plain_digest(row, "plain_digest")?,
        sealed_value: row.read("sealed_value").map_err(map_db_error)?,
        seal_id: read_opt_id(row, "seal_id")?,
        key_id: read_opt_id(row, "key_id")?,
        outer_key_id: read_opt_id(row, "outer_key_id")?,
    };
    field.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(field)
}

/// Decode a `vault_secret_version_field` row.
pub fn row_to_secret_version_field(row: &Row) -> Result<VaultSecretVersionField, StoreError> {
    let field_key = read_varbinary(row, "field_key")?;
    Ok(VaultSecretVersionField {
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "secret_id")?,
        row_version: read_u64(row, "row_version")?,
        field_id: read_id(row, "field_id")?,
        field_key: FieldKey::parse(&field_key).map_err(|_| StoreError::Corrupt)?,
        label: row.read("label").map_err(map_db_error)?,
        type_hint: read_field_type_hint(row, "type_hint")?,
        sort_order: read_i64(row, "sort_order")?,
        storage: read_field_storage(row, "storage")?,
        plain_value: row.read("plain_value").map_err(map_db_error)?,
        plain_digest: read_plain_digest(row, "plain_digest")?,
        sealed_value: row.read("sealed_value").map_err(map_db_error)?,
        seal_id: read_opt_id(row, "seal_id")?,
        key_id: read_opt_id(row, "key_id")?,
        outer_key_id: read_opt_id(row, "outer_key_id")?,
    })
}

/// Decode a `vault_secret_tag` row, validating key/value bounds.
pub fn row_to_tag(row: &Row) -> Result<VaultSecretTag, StoreError> {
    let tag = VaultSecretTag {
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "secret_id")?,
        tag_key: read_varbinary(row, "tag_key")?,
        tag_value: read_varbinary(row, "tag_value")?,
    };
    tag.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(tag)
}

/// Decode a `vault_secret_version_tag` row.
pub fn row_to_version_tag(row: &Row) -> Result<VaultSecretVersionTag, StoreError> {
    Ok(VaultSecretVersionTag {
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "secret_id")?,
        row_version: read_u64(row, "row_version")?,
        tag_key: read_varbinary(row, "tag_key")?,
        tag_value: read_varbinary(row, "tag_value")?,
    })
}

/// Decode a `vault_attachment_blob` row.
pub fn row_to_attachment_blob(row: &Row) -> Result<VaultAttachmentBlob, StoreError> {
    Ok(VaultAttachmentBlob {
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "secret_id")?,
        attachment_id: read_id(row, "attachment_id")?,
        seal_id: read_id(row, "seal_id")?,
        key_id: read_id(row, "key_id")?,
        outer_key_id: read_opt_id(row, "outer_key_id")?,
        ciphertext: row.read("ciphertext").map_err(map_db_error)?,
    })
}

/// Decode a `vault_attachment` manifest row (no ciphertext).
pub fn row_to_attachment_meta(row: &Row) -> Result<VaultAttachmentMeta, StoreError> {
    let name = read_varbinary(row, "name")?;
    Ok(VaultAttachmentMeta {
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "secret_id")?,
        attachment_id: read_id(row, "attachment_id")?,
        name: attachment_key(&name)?,
        filename: row.read("filename").map_err(map_db_error)?,
        media_type: row.read("media_type").map_err(map_db_error)?,
        sort_order: read_i64(row, "sort_order")?,
        byte_len: read_u64(row, "byte_len")?,
        seal_id: read_id(row, "seal_id")?,
    })
}

/// Decode a joined `vault_attachment` + `vault_attachment_blob` row.
pub fn row_to_attachment(row: &Row) -> Result<VaultAttachment, StoreError> {
    let attachment = VaultAttachment {
        meta: row_to_attachment_meta(row)?,
        blob: row_to_attachment_blob(row)?,
    };
    attachment.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(attachment)
}

/// Decode a `vault_secret_version_attachment` row.
pub fn row_to_version_attachment(row: &Row) -> Result<VaultSecretVersionAttachment, StoreError> {
    let name = read_varbinary(row, "name")?;
    Ok(VaultSecretVersionAttachment {
        vault_id: read_id(row, "vault_id")?,
        secret_id: read_id(row, "secret_id")?,
        row_version: read_u64(row, "row_version")?,
        attachment_id: read_id(row, "attachment_id")?,
        name: attachment_key(&name)?,
        filename: row.read("filename").map_err(map_db_error)?,
        media_type: row.read("media_type").map_err(map_db_error)?,
        sort_order: read_i64(row, "sort_order")?,
        byte_len: read_u64(row, "byte_len")?,
        seal_id: read_id(row, "seal_id")?,
    })
}

/// Decode a full `vault_cert` row, validating name/validity invariants.
pub fn row_to_cert(row: &Row) -> Result<VaultCert, StoreError> {
    let encoding: String = row.read("encoding").map_err(map_db_error)?;
    let name = read_varbinary(row, "name")?;
    let cert = VaultCert {
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        name,
        description: row.read("description").map_err(map_db_error)?,
        encoding: CertEncoding::parse(&encoding)?,
        fingerprint: row.read("fingerprint").map_err(map_db_error)?,
        subject: row.read("subject").map_err(map_db_error)?,
        issuer: row.read("issuer").map_err(map_db_error)?,
        serial: row.read("serial").map_err(map_db_error)?,
        not_before: read_ts(row, "not_before")?,
        not_after: read_ts(row, "not_after")?,
        key_id: read_opt_id(row, "key_id")?,
        cert_cipher: row.read("cert_cipher").map_err(map_db_error)?,
        seal_id: read_id(row, "seal_id")?,
        key_id_dek: read_id(row, "key_id_dek")?,
        outer_key_id: read_opt_id(row, "outer_key_id")?,
        disabled: read_bool(row, "disabled")?,
        expires_at: read_opt_ts(row, "expires_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    };
    cert.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(cert)
}

/// Decode a `vault_cert` metadata projection (no sealed cells).
pub fn row_to_cert_meta(row: &Row) -> Result<VaultCertMeta, StoreError> {
    let encoding: String = row.read("encoding").map_err(map_db_error)?;
    let name = read_varbinary(row, "name")?;
    Ok(VaultCertMeta {
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        name,
        description: row.read("description").map_err(map_db_error)?,
        encoding: CertEncoding::parse(&encoding)?,
        fingerprint: row.read("fingerprint").map_err(map_db_error)?,
        subject: row.read("subject").map_err(map_db_error)?,
        issuer: row.read("issuer").map_err(map_db_error)?,
        serial: row.read("serial").map_err(map_db_error)?,
        not_before: read_ts(row, "not_before")?,
        not_after: read_ts(row, "not_after")?,
        key_id: read_opt_id(row, "key_id")?,
        disabled: read_bool(row, "disabled")?,
        expires_at: read_opt_ts(row, "expires_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a full `vault_key` row, validating name/visibility invariants.
pub fn row_to_key(row: &Row) -> Result<VaultKey, StoreError> {
    let usage: String = row.read("key_usage").map_err(map_db_error)?;
    let visibility: String = row.read("visibility").map_err(map_db_error)?;
    let key_kind_raw: Option<String> = row.read("key_kind").map_err(map_db_error)?;
    let name = read_varbinary(row, "name")?;
    let key = VaultKey {
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        name,
        description: row.read("description").map_err(map_db_error)?,
        key_usage: KeyUsage::parse(&usage)?,
        key_kind: key_kind_raw.as_deref().map(KeyKind::parse).transpose()?,
        visibility: KeyVisibility::parse(&visibility)?,
        algorithm: row.read("algorithm").map_err(map_db_error)?,
        fingerprint: row.read("fingerprint").map_err(map_db_error)?,
        public_blob: row.read("public_blob").map_err(map_db_error)?,
        comment: row.read("comment").map_err(map_db_error)?,
        private_cipher: row.read("private_cipher").map_err(map_db_error)?,
        seal_id: read_opt_id(row, "seal_id")?,
        key_id_dek: read_opt_id(row, "key_id_dek")?,
        outer_key_id: read_opt_id(row, "outer_key_id")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        disabled: read_bool(row, "disabled")?,
        expires_at: read_opt_ts(row, "expires_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    };
    key.validate().map_err(|_| StoreError::Corrupt)?;
    Ok(key)
}

/// Decode a `vault_key` metadata projection (no sealed private cells).
pub fn row_to_key_meta(row: &Row) -> Result<VaultKeyMeta, StoreError> {
    let usage: String = row.read("key_usage").map_err(map_db_error)?;
    let visibility: String = row.read("visibility").map_err(map_db_error)?;
    let key_kind_raw: Option<String> = row.read("key_kind").map_err(map_db_error)?;
    let name = read_varbinary(row, "name")?;
    Ok(VaultKeyMeta {
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        name,
        description: row.read("description").map_err(map_db_error)?,
        key_usage: KeyUsage::parse(&usage)?,
        key_kind: key_kind_raw.as_deref().map(KeyKind::parse).transpose()?,
        visibility: KeyVisibility::parse(&visibility)?,
        algorithm: row.read("algorithm").map_err(map_db_error)?,
        fingerprint: row.read("fingerprint").map_err(map_db_error)?,
        public_blob: row.read("public_blob").map_err(map_db_error)?,
        comment: row.read("comment").map_err(map_db_error)?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        disabled: read_bool(row, "disabled")?,
        expires_at: read_opt_ts(row, "expires_at")?,
        deleted_at: read_opt_ts(row, "deleted_at")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a `vault_member` row.
pub fn row_to_member(row: &Row) -> Result<VaultMember, StoreError> {
    let role: String = row.read("role").map_err(map_db_error)?;
    let state: String = row.read("state").map_err(map_db_error)?;
    Ok(VaultMember {
        scope_id: read_id(row, "scope_id")?,
        principal_id: read_id(row, "principal_id")?,
        role: MemberRole::parse(&role)?,
        state: MemberState::parse(&state)?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a `vault_member_group` row.
pub fn row_to_member_group(row: &Row) -> Result<VaultMemberGroup, StoreError> {
    Ok(VaultMemberGroup {
        scope_id: read_id(row, "scope_id")?,
        id: read_id(row, "id")?,
        name: row.read("name").map_err(map_db_error)?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a `vault_member_group_member` row.
pub fn row_to_member_group_member(row: &Row) -> Result<VaultMemberGroupMember, StoreError> {
    Ok(VaultMemberGroupMember {
        scope_id: read_id(row, "scope_id")?,
        group_id: read_id(row, "group_id")?,
        principal_id: read_id(row, "principal_id")?,
    })
}

/// Decode a `vault_grant` row.
pub fn row_to_grant(row: &Row) -> Result<VaultGrant, StoreError> {
    let scope: String = row.read("grant_scope").map_err(map_db_error)?;
    let principal_kind: String = row.read("principal_kind").map_err(map_db_error)?;
    let effect: String = row.read("effect").map_err(map_db_error)?;
    let perms_json: String = row.read("permissions").map_err(map_db_error)?;
    let granted_by_kind: String = row.read("granted_by_kind").map_err(map_db_error)?;
    Ok(VaultGrant {
        scope_id: read_id(row, "scope_id")?,
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        grant_scope: GrantScopeKind::parse(&scope)?,
        group_id: read_opt_id(row, "group_id")?,
        secret_id: read_opt_id(row, "secret_id")?,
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
        row_version: read_u64(row, "row_version")?,
    })
}

/// Decode a `vault_member_share` row.
pub fn row_to_member_share(row: &Row) -> Result<VaultMemberShare, StoreError> {
    let domain: String = row.read("domain").map_err(map_db_error)?;
    Ok(VaultMemberShare {
        scope_id: read_id(row, "scope_id")?,
        id: read_id(row, "id")?,
        token_digest: read_bytes32(row, "token_digest")?,
        issuer_principal_id: read_id(row, "issuer_principal_id")?,
        recipient_principal_id: read_id(row, "recipient_principal_id")?,
        vault_id: read_id(row, "vault_id")?,
        domain: ShareDomain::parse(&domain)?,
        item_id: read_id(row, "item_id")?,
        pinned_row_version: read_u64(row, "pinned_row_version")?,
        projection_json: row.read("projection_json").map_err(map_db_error)?,
        created_at: read_ts(row, "created_at")?,
        expires_at: read_ts(row, "expires_at")?,
        max_views: read_opt_u64(row, "max_views")?,
        view_count: read_u64(row, "view_count")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
    })
}

/// Decode a `vault_audit` row, validating the chain-scope invariant.
pub fn row_to_audit(row: &Row) -> Result<VaultAudit, StoreError> {
    let scope_id = read_opt_id(row, "scope_id")?;
    let chain_scope = read_id(row, "chain_scope")?;
    if chain_scope != crate::params::slot_for_optional(scope_id) {
        return Err(StoreError::Corrupt);
    }
    let actor_kind: String = row.read("actor_kind").map_err(map_db_error)?;
    let outcome: String = row.read("outcome").map_err(map_db_error)?;
    Ok(VaultAudit {
        id: read_id(row, "id")?,
        chain_scope,
        chain_seq: read_u64(row, "chain_seq")?,
        scope_id,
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

/// Decode a `vault_change_log` row.
pub fn row_to_change_log(row: &Row) -> Result<VaultChangeLog, StoreError> {
    let entity_kind: String = row.read("entity_kind").map_err(map_db_error)?;
    let op: String = row.read("op").map_err(map_db_error)?;
    Ok(VaultChangeLog {
        vault_id: read_id(row, "vault_id")?,
        sync_seq: read_u64(row, "sync_seq")?,
        scope_id: read_id(row, "scope_id")?,
        group_id: read_opt_id(row, "group_id")?,
        entity_kind: ChangeEntityKind::parse(&entity_kind)?,
        entity_id: read_id(row, "entity_id")?,
        op: ChangeOp::parse(&op)?,
        created_at: read_ts(row, "created_at")?,
    })
}

/// Decode a `vault_sync_cursor` row.
pub fn row_to_sync_cursor(row: &Row) -> Result<VaultSyncCursor, StoreError> {
    Ok(VaultSyncCursor {
        scope_id: read_id(row, "scope_id")?,
        vault_id: read_id(row, "vault_id")?,
        device_id: read_id(row, "device_id")?,
        last_sync_seq: read_u64(row, "last_sync_seq")?,
        last_synced_at: read_ts(row, "last_synced_at")?,
    })
}

/// Decode a `vault_agent_policy` row, validating its closed-field invariants.
pub fn row_to_agent_policy(row: &Row) -> Result<VaultAgentPolicy, StoreError> {
    let effect_str: String = row.read("effect").map_err(map_db_error)?;
    let fields_json: String = row.read("allowed_fields").map_err(map_db_error)?;
    let cmds_json: String = row.read("allowed_commands").map_err(map_db_error)?;
    let policy = VaultAgentPolicy {
        scope_id: read_id(row, "scope_id")?,
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        name: row.read("name").map_err(map_db_error)?,
        description: row.read("description").map_err(map_db_error)?,
        effect: GrantEffect::parse(&effect_str)?,
        group_id: read_opt_id(row, "group_id")?,
        include_subgroups: read_bool(row, "include_subgroups")?,
        secret_id: read_opt_id(row, "secret_id")?,
        path_pattern: row.read("path_pattern").map_err(map_db_error)?,
        tag_key: read_opt_varbinary(row, "tag_key")?,
        tag_value: read_opt_varbinary(row, "tag_value")?,
        allowed_fields: parse_agent_allowed_fields(&fields_json)?,
        can_use: read_bool(row, "can_use")?,
        can_read_meta: read_bool(row, "can_read_meta")?,
        can_reveal: read_bool(row, "can_reveal")?,
        can_write: read_bool(row, "can_write")?,
        allowed_commands: parse_agent_allowed_commands(&cmds_json)?,
        priority: read_i64(row, "priority")?,
        disabled: read_bool(row, "disabled")?,
        created_at: read_ts(row, "created_at")?,
        updated_at: read_ts(row, "updated_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        row_version: read_u64(row, "row_version")?,
    };
    validate_agent_policy(&policy).map_err(|_| StoreError::CorruptAcl)?;
    Ok(policy)
}

/// Decode a `vault_agent_token` row.
pub fn row_to_agent_token(row: &Row) -> Result<VaultAgentToken, StoreError> {
    let policy_json: String = row.read("policy_ids").map_err(map_db_error)?;
    Ok(VaultAgentToken {
        scope_id: read_id(row, "scope_id")?,
        vault_id: read_id(row, "vault_id")?,
        id: read_id(row, "id")?,
        label: row.read("label").map_err(map_db_error)?,
        token_prefix: row.read("token_prefix").map_err(map_db_error)?,
        token_hash: KeyBytes::new(read_bytes32(row, "token_hash")?),
        policy_ids: parse_agent_policy_ids(&policy_json)?,
        expires_at: read_opt_ts(row, "expires_at")?,
        max_uses: read_opt_u64(row, "max_uses")?,
        used_count: read_u64(row, "used_count")?,
        last_used_at: read_opt_ts(row, "last_used_at")?,
        created_at: read_ts(row, "created_at")?,
        revoked_at: read_opt_ts(row, "revoked_at")?,
        row_version: read_u64(row, "row_version")?,
    })
}
