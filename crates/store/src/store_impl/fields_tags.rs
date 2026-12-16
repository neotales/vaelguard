//! Unified custom fields (`vault_secret_field`) and strict `key=value` tags
//! (`vault_secret_tag`), including stateful `hotp` / `recovery_codes` CAS.

use neotales_dbapi::query::prelude::{Delete, Insert, Select, Update};
use sha2::{Digest, Sha256};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, FieldKey, FieldStorage, FieldTypeHint, Id, MAX_FIELDS_PER_SECRET,
    StatefulFieldAdvanceRequest, StoreError, Timestamp, VaultAuditInput, VaultSecretField,
    VaultSecretTag, VaultSecretVersionField,
};

use super::{
    DbapiVaultStore, DialectExec, append_audit_opt, bump_and_log, cas_check,
    lock_and_require_writable, normalize_field, normalize_tags, row_limit, values,
};
use crate::params::{
    bytes, i64_p, id, map_db_error, opt_bytes, opt_id, opt_text, text, u64_p, varbinary,
};
use crate::provider::VaultSessionProvider;
use crate::rows::{row_to_secret_field, row_to_tag};

/// Live field columns (schema order).
pub(crate) const FIELD_COLS: [&str; 14] = [
    "vault_id",
    "secret_id",
    "field_id",
    "field_key",
    "label",
    "type_hint",
    "sort_order",
    "storage",
    "plain_value",
    "plain_digest",
    "sealed_value",
    "seal_id",
    "key_id",
    "outer_key_id",
];

/// Historical field columns (schema order, `row_version` after `secret_id`).
pub(crate) const VERSION_FIELD_COLS: [&str; 15] = [
    "vault_id",
    "secret_id",
    "row_version",
    "field_id",
    "field_key",
    "label",
    "type_hint",
    "sort_order",
    "storage",
    "plain_value",
    "plain_digest",
    "sealed_value",
    "seal_id",
    "key_id",
    "outer_key_id",
];

fn field_values(field: &VaultSecretField) -> Vec<neotales_dbapi::Parameter> {
    vec![
        id(field.vault_id),
        id(field.secret_id),
        id(field.field_id),
        varbinary(field.field_key.as_str()),
        opt_text(field.label.as_deref()),
        text(field.type_hint.as_str()),
        i64_p(field.sort_order),
        text(field.storage.as_str()),
        opt_text(field.plain_value.as_deref()),
        opt_bytes(field.plain_digest.as_ref().map(<[u8; 32]>::as_slice)),
        opt_bytes(field.sealed_value.as_deref()),
        opt_id(field.seal_id),
        opt_id(field.key_id),
        opt_id(field.outer_key_id),
    ]
}

/// Parameters for a historical field row at `row_version`.
pub(crate) fn field_params_with_version(
    field: &VaultSecretField,
    row_version: u64,
) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    let mut base = field_values(field);
    base.insert(2, u64_p(row_version)?);
    Ok(base)
}

/// Convert a historical field row back to live shape.
pub(crate) fn version_field_to_live(field: &VaultSecretVersionField) -> VaultSecretField {
    VaultSecretField {
        vault_id: field.vault_id,
        secret_id: field.secret_id,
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

/// Load live field rows for a secret ordered by `(sort_order, field_id)`.
pub(crate) async fn load_live_fields_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
) -> Result<Vec<VaultSecretField>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_secret_field")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .order_asc("sort_order")
                .order_asc("field_id"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_secret_field).collect()
}

/// Load live tag rows for a secret.
pub(crate) async fn load_live_tags_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
) -> Result<Vec<VaultSecretTag>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_secret_tag")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .order_asc("tag_key")
                .order_asc("tag_value"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_tag).collect()
}

/// Insert one normalized live field row.
pub(crate) async fn insert_live_field_tx(
    tx: &mut dyn DialectExec,
    field: &VaultSecretField,
) -> Result<(), StoreError> {
    tx.execute_query_async(
        &Insert::into("vault_secret_field")
            .columns(FIELD_COLS)
            .values(values(&field_values(field))),
        None,
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// Replace all live fields of a secret with normalized rows.
pub(crate) async fn replace_live_fields_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    fields: &[VaultSecretField],
) -> Result<(), StoreError> {
    tx.execute_query_async(
        &Delete::from("vault_secret_field")
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("secret_id", id(secret_id).value().clone()),
        None,
    )
    .await
    .map_err(map_db_error)?;
    for field in fields {
        insert_live_field_tx(tx, field).await?;
    }
    Ok(())
}

/// Replace all live tags of a secret with normalized pairs.
pub(crate) async fn replace_live_tags_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    tags: &[VaultSecretTag],
) -> Result<(), StoreError> {
    tx.execute_query_async(
        &Delete::from("vault_secret_tag")
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("secret_id", id(secret_id).value().clone()),
        None,
    )
    .await
    .map_err(map_db_error)?;
    for tag in tags {
        let params = [
            id(tag.vault_id),
            id(tag.secret_id),
            varbinary(&tag.tag_key),
            varbinary(&tag.tag_value),
        ];
        tx.execute_query_async(
            &Insert::into("vault_secret_tag")
                .columns(["vault_id", "secret_id", "tag_key", "tag_value"])
                .values(values(&params)),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(())
}

/// Merge a possibly-stubbed sealed field with its stored sealed cell.
///
/// A partial update may carry a sealed field row whose sealed columns are
/// all `None` (`Keep`/`Unchanged`); the stored sealed cell is preserved
/// byte-for-byte instead of failing storage-parity validation.
pub(crate) fn merge_sealed_stub(
    incoming: &VaultSecretField,
    existing: &[VaultSecretField],
) -> VaultSecretField {
    if incoming.storage != FieldStorage::Sealed {
        return incoming.clone();
    }
    if incoming.sealed_value.is_some()
        || incoming.seal_id.is_some()
        || incoming.key_id.is_some()
        || incoming.outer_key_id.is_some()
    {
        return incoming.clone();
    }
    if let Some(found) = existing.iter().find(|f| f.field_id == incoming.field_id) {
        let mut merged = incoming.clone();
        merged.sealed_value.clone_from(&found.sealed_value);
        merged.seal_id = found.seal_id;
        merged.key_id = found.key_id;
        merged.outer_key_id = found.outer_key_id;
        return merged;
    }
    incoming.clone()
}

/// Validate incoming fields against the pinned template's reserved/alias sets.
pub(crate) fn check_fields_against_template(
    template: &vaelguard_core::SecretTemplateManifest,
    fields: &[VaultSecretField],
) -> Result<(), StoreError> {
    for field in fields {
        let key = field.field_key.as_str();
        if matches!(key, "value" | "username" | "url" | "notes") {
            return Err(StoreError::Invalid);
        }
        if let Some(def) = template.field(key)
            && def.target != vaelguard_core::TemplateFieldTarget::Custom
        {
            return Err(StoreError::Invalid);
        }
        if template.aliases.iter().any(|a| a.alias.as_str() == key) {
            return Err(StoreError::Invalid);
        }
    }
    Ok(())
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn put_secret_field_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        field: &VaultSecretField,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, vault_id, secret_id).await?;
        cas_check(secret.row_version, expected_row_version)?;
        if secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let existing_fields = load_live_fields_tx(&mut tx, vault_id, secret_id).await?;
        let merged = merge_sealed_stub(field, &existing_fields);
        let normalized = normalize_field(&merged, vault_id, secret_id)?;
        let template = super::templates::load_template_tx(
            &mut tx,
            &secret.secret_type,
            secret.template_revision,
        )
        .await?;
        check_fields_against_template(&template, std::slice::from_ref(&normalized))?;
        // Field-key collision with a different field_id, and the field cap.
        let by_id = existing_fields
            .iter()
            .find(|f| f.field_id == normalized.field_id);
        if let Some(other) = existing_fields
            .iter()
            .find(|f| f.field_key == normalized.field_key && f.field_id != normalized.field_id)
        {
            let _ = other;
            return Err(StoreError::Conflict);
        }
        if by_id.is_none() && existing_fields.len() >= MAX_FIELDS_PER_SECRET {
            return Err(StoreError::Invalid);
        }
        secret.row_version = expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.updated_at = now;
        super::secrets::update_secret_row_tx(&mut tx, &secret, expected_row_version).await?;
        if by_id.is_some() {
            let vals = field_values(&normalized);
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_secret_field")
                        .set("field_key", vals[3].value().clone())
                        .set("label", vals[4].value().clone())
                        .set("type_hint", vals[5].value().clone())
                        .set("sort_order", vals[6].value().clone())
                        .set("storage", vals[7].value().clone())
                        .set("plain_value", vals[8].value().clone())
                        .set("plain_digest", vals[9].value().clone())
                        .set("sealed_value", vals[10].value().clone())
                        .set("seal_id", vals[11].value().clone())
                        .set("key_id", vals[12].value().clone())
                        .set("outer_key_id", vals[13].value().clone())
                        .where_eq("vault_id", id(vault_id).value().clone())
                        .where_eq("secret_id", id(secret_id).value().clone())
                        .where_eq("field_id", id(normalized.field_id).value().clone()),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }
        } else {
            insert_live_field_tx(&mut tx, &normalized).await?;
        }
        super::versions::append_snapshot_tx(&mut tx, &secret, now).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            secret.group_id,
            ChangeEntityKind::Secret,
            secret_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn delete_secret_field_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        field_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, vault_id, secret_id).await?;
        cas_check(secret.row_version, expected_row_version)?;
        if secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let params = [id(vault_id), id(secret_id), id(field_id)];
        let affected = tx
            .execute_query_async(
                &Delete::from("vault_secret_field")
                    .where_eq("vault_id", params[0].value().clone())
                    .where_eq("secret_id", params[1].value().clone())
                    .where_eq("field_id", params[2].value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::NotFound);
        }
        secret.row_version = expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.updated_at = now;
        super::secrets::update_secret_row_tx(&mut tx, &secret, expected_row_version).await?;
        super::versions::append_snapshot_tx(&mut tx, &secret, now).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            secret.group_id,
            ChangeEntityKind::Secret,
            secret_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_secret_field_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        field_key: &FieldKey,
    ) -> Result<VaultSecretField, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        super::load_secret_tx(&mut session, vault_id, secret_id).await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_secret_field")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("secret_id", id(secret_id).value().clone())
                    .where_eq("field_key", varbinary(field_key.as_str()).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let field = row_to_secret_field(&row)?;
        Ok(field)
    }

    pub(crate) async fn list_secret_fields_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretField>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        super::load_secret_tx(&mut session, vault_id, secret_id).await?;
        let fields = load_live_fields_tx(&mut session, vault_id, secret_id).await?;
        Ok(fields)
    }

    /// Atomic CAS advance of a stateful (`hotp` / `recovery_codes`) field.
    ///
    /// The owning secret's `row_version` is bumped inside the same
    /// transaction **before** the caller may return the generated/consumed
    /// code, and a post-write history snapshot is appended.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn cas_update_stateful_field_impl(
        &self,
        req: StatefulFieldAdvanceRequest,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, req.scope_id, req.vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, req.vault_id, req.secret_id).await?;
        cas_check(secret.row_version, req.expected_row_version)?;
        if secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let existing = load_live_fields_tx(&mut tx, req.vault_id, req.secret_id)
            .await?
            .into_iter()
            .find(|f| f.field_id == req.field_id)
            .ok_or(StoreError::NotFound)?;
        if !matches!(
            existing.type_hint,
            FieldTypeHint::Hotp | FieldTypeHint::RecoveryCodes
        ) {
            return Err(StoreError::Invalid);
        }
        let mut updated = existing.clone();
        match existing.storage {
            FieldStorage::Sealed => {
                let sealed = req.sealed_value.clone().ok_or(StoreError::Invalid)?;
                let seal_id = req.seal_id.ok_or(StoreError::Invalid)?;
                let key_id = req.key_id.ok_or(StoreError::Invalid)?;
                updated.sealed_value = Some(sealed);
                updated.seal_id = Some(seal_id);
                updated.key_id = Some(key_id);
                updated.outer_key_id = req.outer_key_id;
                updated.plain_value = None;
                updated.plain_digest = None;
            }
            FieldStorage::Plain => {
                let plain = req.plain_value.clone().ok_or(StoreError::Invalid)?;
                updated.plain_digest = Some(Sha256::digest(plain.as_bytes()).into());
                updated.plain_value = Some(plain);
                updated.sealed_value = None;
                updated.seal_id = None;
                updated.key_id = None;
                updated.outer_key_id = None;
            }
        }
        let normalized = normalize_field(&updated, req.vault_id, req.secret_id)?;
        secret.row_version = req
            .expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.updated_at = req.now;
        super::secrets::update_secret_row_tx(&mut tx, &secret, req.expected_row_version).await?;
        let vals = field_values(&normalized);
        let affected = tx
            .execute_query_async(
                &Update::table("vault_secret_field")
                    .set("storage", vals[7].value().clone())
                    .set("plain_value", vals[8].value().clone())
                    .set("plain_digest", vals[9].value().clone())
                    .set("sealed_value", vals[10].value().clone())
                    .set("seal_id", vals[11].value().clone())
                    .set("key_id", vals[12].value().clone())
                    .set("outer_key_id", vals[13].value().clone())
                    .where_eq("vault_id", id(req.vault_id).value().clone())
                    .where_eq("secret_id", id(req.secret_id).value().clone())
                    .where_eq("field_id", id(req.field_id).value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::Conflict);
        }
        super::versions::append_snapshot_tx(&mut tx, &secret, req.now).await?;
        let seq = bump_and_log(
            &mut tx,
            req.scope_id,
            req.vault_id,
            req.now,
            secret.group_id,
            ChangeEntityKind::Secret,
            req.secret_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, req.audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn find_secret_ids_by_field_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        field_key: &FieldKey,
        plain_digest: &[u8; 32],
    ) -> Result<Vec<Id>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let rows = session
            .fetch_all_query_async(
                &Select::from_table("vault_secret_field")
                    .select_all()
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("field_key", varbinary(field_key.as_str()).value().clone())
                    .where_eq("plain_digest", bytes(plain_digest).value().clone()),
                row_limit(16384),
            )
            .await
            .map_err(map_db_error)?;
        let mut fields: Vec<VaultSecretField> = Vec::new();
        for row in &rows {
            fields.push(row_to_secret_field(row)?);
        }
        // Exact bytewise recheck inside the store before returning an id:
        // recompute SHA-256(plain_value) and require the live secret to be
        // non-trashed.
        let mut ids: Vec<Id> = Vec::new();
        for field in &fields {
            let Some(plain) = &field.plain_value else {
                continue;
            };
            let digest: [u8; 32] = Sha256::digest(plain.as_bytes()).into();
            if digest != *plain_digest {
                continue;
            }
            let secret = super::load_secret_tx(&mut session, vault_id, field.secret_id).await?;
            if secret.deleted_at.is_some() {
                continue;
            }
            if !ids.contains(&secret.id) {
                ids.push(secret.id);
            }
        }
        ids.sort();
        Ok(ids)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn set_secret_tags_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        tags: &[VaultSecretTag],
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        let normalized = normalize_tags(tags, vault_id, secret_id)?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, vault_id, secret_id).await?;
        cas_check(secret.row_version, expected_row_version)?;
        if secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        secret.row_version = expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.updated_at = now;
        super::secrets::update_secret_row_tx(&mut tx, &secret, expected_row_version).await?;
        replace_live_tags_tx(&mut tx, vault_id, secret_id, &normalized).await?;
        super::versions::append_snapshot_tx(&mut tx, &secret, now).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            secret.group_id,
            ChangeEntityKind::Secret,
            secret_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn list_secret_tags_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretTag>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        // Metadata-only existence check: never select `value_cipher` or
        // `notes_cipher` merely to list tags (search calls this per hit).
        let exists = session
            .fetch_first_query_async(
                &Select::from_table("vault_secret")
                    .select("id")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(secret_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        let tags = load_live_tags_tx(&mut session, vault_id, secret_id).await?;
        Ok(tags)
    }

    pub(crate) async fn find_secret_ids_by_tag_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<Id>, StoreError> {
        vaelguard_core::validate_tag_key(tag_key)?;
        if let Some(value) = tag_value {
            vaelguard_core::validate_tag_value(value)?;
        }
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let mut query = Select::from_table("vault_secret_tag")
            .select("secret_id")
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("tag_key", varbinary(tag_key).value().clone());
        if let Some(value) = tag_value {
            query = query.where_eq("tag_value", varbinary(value).value().clone());
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(16384))
            .await
            .map_err(map_db_error)?;
        let mut ids: Vec<Id> = Vec::new();
        for row in &rows {
            let sid = crate::params::read_id(row, "secret_id")?;
            if ids.contains(&sid) {
                continue;
            }
            let secret = super::load_secret_tx(&mut session, vault_id, sid).await?;
            if secret.deleted_at.is_none() {
                ids.push(sid);
            }
        }
        ids.sort();
        Ok(ids)
    }
}
