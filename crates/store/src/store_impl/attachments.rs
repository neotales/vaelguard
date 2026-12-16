//! Attachments (`vault_attachment` manifests + `vault_attachment_blob`
//! deduplicated blobs keyed by `seal_id`).

use neotales_dbapi::query::prelude::{Delete, Insert, Select, Update};
use vaelguard_core::{
    AttachmentKey, ChangeEntityKind, ChangeOp, Id, MAX_ATTACHMENTS_PER_SECRET, StoreError,
    Timestamp, VaultAttachment, VaultAttachmentMeta, VaultAuditInput, VaultSecretVersionAttachment,
};

use super::{
    DbapiVaultStore, DialectExec, append_audit_opt, bump_and_log, cas_check,
    lock_and_require_writable, row_limit, values,
};
use crate::params::{bytes, i64_p, id, map_db_error, opt_id, opt_text, u64_p, varbinary};
use crate::provider::VaultSessionProvider;
use crate::rows::{row_to_attachment_meta, row_to_version_attachment};

/// Byte budget for a single `vault_attachment_blob` row fetch.
///
/// Blob ciphertexts run up to the 16 MiB attachment maximum (plus envelope
/// overhead), far above the generic one-row budget from [`row_limit`]
/// (8 KiB): fetching a large blob under that budget fails with a dbapi
/// overflow (`StoreError::Store`) on reveal. Size single-blob fetches to
/// the attachment maximum instead.
const MAX_BLOB_ROW_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;

fn blob_row_limit() -> Result<neotales_dbapi::RowLimit, StoreError> {
    neotales_dbapi::RowLimit::new(1, MAX_BLOB_ROW_BYTES).map_err(map_db_error)
}

const MANIFEST_COLS: [&str; 9] = [
    "vault_id",
    "secret_id",
    "attachment_id",
    "name",
    "filename",
    "media_type",
    "sort_order",
    "byte_len",
    "seal_id",
];

fn manifest_params(
    meta: &VaultAttachmentMeta,
) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(meta.vault_id),
        id(meta.secret_id),
        id(meta.attachment_id),
        varbinary(meta.name.as_str()),
        opt_text(meta.filename.as_deref()),
        opt_text(meta.media_type.as_deref()),
        i64_p(meta.sort_order),
        u64_p(meta.byte_len)?,
        id(meta.seal_id),
    ])
}

fn blob_params(att: &VaultAttachment) -> Vec<neotales_dbapi::Parameter> {
    vec![
        id(att.blob.vault_id),
        id(att.blob.secret_id),
        id(att.blob.attachment_id),
        id(att.blob.seal_id),
        id(att.blob.key_id),
        opt_id(att.blob.outer_key_id),
        bytes(&att.blob.ciphertext),
    ]
}

const BLOB_COLS: [&str; 7] = [
    "vault_id",
    "secret_id",
    "attachment_id",
    "seal_id",
    "key_id",
    "outer_key_id",
    "ciphertext",
];

/// Load live attachment manifests for a secret.
pub(crate) async fn load_live_attachment_metas_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
) -> Result<Vec<VaultAttachmentMeta>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_attachment")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .order_asc("sort_order")
                .order_asc("attachment_id"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_attachment_meta).collect()
}

/// Load historical attachment manifests for one version.
pub(crate) async fn load_version_attachment_metas_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    row_version: u64,
) -> Result<Vec<VaultSecretVersionAttachment>, StoreError> {
    let rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_secret_version_attachment")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .where_eq("row_version", u64_p(row_version)?.value().clone())
                .order_asc("sort_order")
                .order_asc("attachment_id"),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    rows.iter().map(row_to_version_attachment).collect()
}

/// Replace live attachment manifests with historical manifests
/// `(vault_id, secret_id, attachment_id, seal_id)` tuples.
pub(crate) async fn replace_live_attachment_metas_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    metas: &[VaultSecretVersionAttachment],
) -> Result<(), StoreError> {
    tx.execute_query_async(
        &Delete::from("vault_attachment")
            .where_eq("vault_id", id(vault_id).value().clone())
            .where_eq("secret_id", id(secret_id).value().clone()),
        None,
    )
    .await
    .map_err(map_db_error)?;
    for old in metas {
        let meta = VaultAttachmentMeta {
            vault_id: old.vault_id,
            secret_id: old.secret_id,
            attachment_id: old.attachment_id,
            name: old.name.clone(),
            filename: old.filename.clone(),
            media_type: old.media_type.clone(),
            sort_order: old.sort_order,
            byte_len: old.byte_len,
            seal_id: old.seal_id,
        };
        tx.execute_query_async(
            &Insert::into("vault_attachment")
                .columns(MANIFEST_COLS)
                .values(values(&manifest_params(&meta)?)),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(())
}

/// Purge blobs for `(vault_id, secret_id)` that are referenced by neither a
/// live manifest nor any historical version manifest.
pub(crate) async fn purge_unreferenced_blobs_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
) -> Result<(), StoreError> {
    let blob_rows = tx
        .fetch_all_query_async(
            &Select::from_table("vault_attachment_blob")
                .select(["attachment_id", "seal_id"])
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone()),
            row_limit(4096),
        )
        .await
        .map_err(map_db_error)?;
    let mut blobs: Vec<(Id, Id)> = Vec::with_capacity(blob_rows.len());
    for row in &blob_rows {
        blobs.push((
            crate::params::read_id(row, "attachment_id")?,
            crate::params::read_id(row, "seal_id")?,
        ));
    }
    for (attachment_id, seal_id) in blobs {
        // NOTE: fetch up to two rows instead of `fetch_first`: historical
        // manifests legitimately match once per retained snapshot, and a
        // one-row bounded fetch drains into an Overflow error on the
        // second match instead of reporting existence.
        let live = tx
            .fetch_all_query_async(
                &Select::from_table("vault_attachment")
                    .select("attachment_id")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("secret_id", id(secret_id).value().clone())
                    .where_eq("attachment_id", id(attachment_id).value().clone())
                    .where_eq("seal_id", id(seal_id).value().clone()),
                row_limit(2),
            )
            .await
            .map_err(map_db_error)?;
        if !live.is_empty() {
            continue;
        }
        let hist = tx
            .fetch_all_query_async(
                &Select::from_table("vault_secret_version_attachment")
                    .select("attachment_id")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("secret_id", id(secret_id).value().clone())
                    .where_eq("attachment_id", id(attachment_id).value().clone())
                    .where_eq("seal_id", id(seal_id).value().clone()),
                row_limit(2),
            )
            .await
            .map_err(map_db_error)?;
        if !hist.is_empty() {
            continue;
        }
        tx.execute_query_async(
            &Delete::from("vault_attachment_blob")
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .where_eq("attachment_id", id(attachment_id).value().clone())
                .where_eq("seal_id", id(seal_id).value().clone()),
            None,
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(())
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn put_secret_attachment_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        attachment: &VaultAttachment,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        attachment.validate()?;
        let meta = &attachment.meta;
        if meta.vault_id != vault_id {
            return Err(StoreError::Invalid);
        }
        if meta.byte_len > 16 * 1024 * 1024 || attachment.blob.ciphertext.is_empty() {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let mut secret = super::load_secret_tx(&mut tx, vault_id, meta.secret_id).await?;
        cas_check(secret.row_version, expected_row_version)?;
        if secret.deleted_at.is_some() {
            return Err(StoreError::Conflict);
        }
        let live = load_live_attachment_metas_tx(&mut tx, vault_id, meta.secret_id).await?;
        let replacing = live.iter().any(|m| m.attachment_id == meta.attachment_id);
        if !replacing && live.len() >= MAX_ATTACHMENTS_PER_SECRET {
            return Err(StoreError::Invalid);
        }
        if live
            .iter()
            .any(|m| m.name == meta.name && m.attachment_id != meta.attachment_id)
        {
            return Err(StoreError::Conflict);
        }
        // Deduplicated blob insert keyed by seal_id.
        let blob_exists = tx
            .fetch_first_query_async(
                &Select::from_table("vault_attachment_blob")
                    .select(["ciphertext", "key_id"])
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("secret_id", id(meta.secret_id).value().clone())
                    .where_eq("attachment_id", id(meta.attachment_id).value().clone())
                    .where_eq("seal_id", id(meta.seal_id).value().clone()),
                blob_row_limit()?,
            )
            .await
            .map_err(map_db_error)?;
        if let Some(row) = &blob_exists {
            let stored: Vec<u8> = row.read("ciphertext").map_err(map_db_error)?;
            let stored_key = crate::params::read_id(row, "key_id")?;
            if stored != attachment.blob.ciphertext || stored_key != attachment.blob.key_id {
                return Err(StoreError::Conflict);
            }
        } else {
            tx.execute_query_async(
                &Insert::into("vault_attachment_blob")
                    .columns(BLOB_COLS)
                    .values(values(&blob_params(attachment))),
                None,
            )
            .await
            .map_err(map_db_error)?;
        }
        if replacing {
            let vals = manifest_params(meta)?;
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_attachment")
                        .set("name", vals[3].value().clone())
                        .set("filename", vals[4].value().clone())
                        .set("media_type", vals[5].value().clone())
                        .set("sort_order", vals[6].value().clone())
                        .set("byte_len", vals[7].value().clone())
                        .set("seal_id", vals[8].value().clone())
                        .where_eq("vault_id", id(vault_id).value().clone())
                        .where_eq("secret_id", id(meta.secret_id).value().clone())
                        .where_eq("attachment_id", id(meta.attachment_id).value().clone()),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::Conflict);
            }
        } else {
            tx.execute_query_async(
                &Insert::into("vault_attachment")
                    .columns(MANIFEST_COLS)
                    .values(values(&manifest_params(meta)?)),
                None,
            )
            .await
            .map_err(map_db_error)?;
        }
        secret.row_version = expected_row_version
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        secret.updated_at = audit.as_ref().map_or_else(meta_now_wall, |a| a.created_at);
        super::secrets::update_secret_row_tx(&mut tx, &secret, expected_row_version).await?;
        super::versions::append_snapshot_tx(&mut tx, &secret, secret.updated_at).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            secret.updated_at,
            secret.group_id,
            ChangeEntityKind::Attachment,
            meta.attachment_id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn list_secret_attachments_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultAttachmentMeta>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        super::load_secret_tx(&mut session, vault_id, secret_id).await?;
        let metas = load_live_attachment_metas_tx(&mut session, vault_id, secret_id).await?;
        Ok(metas)
    }

    pub(crate) async fn get_secret_attachment_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<VaultAttachment, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let att = load_attachment_tx(&mut session, vault_id, secret_id, None, Some(attachment_id))
            .await?;
        Ok(att)
    }

    pub(crate) async fn get_secret_attachment_by_name_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        name: &AttachmentKey,
    ) -> Result<VaultAttachment, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let att = load_attachment_tx(&mut session, vault_id, secret_id, Some(name), None).await?;
        Ok(att)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn delete_secret_attachment_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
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
        let affected = tx
            .execute_query_async(
                &Delete::from("vault_attachment")
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("secret_id", id(secret_id).value().clone())
                    .where_eq("attachment_id", id(attachment_id).value().clone()),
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
        // Blob purge only once no live AND no historical manifest references it.
        purge_unreferenced_blobs_tx(&mut tx, vault_id, secret_id).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            secret.group_id,
            ChangeEntityKind::Attachment,
            attachment_id,
            ChangeOp::Delete,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }
}

/// Join a manifest with its deduplicated blob (by id or by name).
pub(crate) async fn load_attachment_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    secret_id: Id,
    name: Option<&AttachmentKey>,
    attachment_id: Option<Id>,
) -> Result<VaultAttachment, StoreError> {
    let mut query = Select::from_table("vault_attachment")
        .select_all()
        .where_eq("vault_id", id(vault_id).value().clone())
        .where_eq("secret_id", id(secret_id).value().clone());
    if let Some(aid) = attachment_id {
        query = query.where_eq("attachment_id", id(aid).value().clone());
    }
    if let Some(name) = name {
        query = query.where_eq("name", varbinary(name.as_str()).value().clone());
    }
    let row = tx
        .fetch_first_query_async(&query, row_limit(1))
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    let meta = row_to_attachment_meta(&row)?;
    let blob_row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_attachment_blob")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("secret_id", id(secret_id).value().clone())
                .where_eq("attachment_id", id(meta.attachment_id).value().clone())
                .where_eq("seal_id", id(meta.seal_id).value().clone()),
            blob_row_limit()?,
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Corrupt)?;
    let blob = crate::rows::row_to_attachment_blob(&blob_row)?;
    let att = VaultAttachment { meta, blob };
    att.validate()?;
    Ok(att)
}

fn meta_now_wall() -> Timestamp {
    // Attachment manifests carry no timestamp and `put_secret_attachment`
    // takes no `now`; prefer the audit timestamp when present (handled by
    // the caller), otherwise stamp wall-clock UTC.
    vaelguard_core::floor_micros(Timestamp::now_utc()).unwrap_or_else(|_| Timestamp::now_utc())
}
