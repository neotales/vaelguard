//! Standalone certificates (`vault_cert`) and keys (`vault_key`).

use neotales_dbapi::query::prelude::{Delete, Select, Update, col};
use vaelguard_core::{
    ChangeEntityKind, ChangeOp, Id, KeyVisibility, StoreError, Timestamp, VaultAuditInput,
    VaultCert, VaultCertMeta, VaultKey, VaultKeyMeta,
};

use super::{
    DbapiVaultStore, DialectExec, append_audit_opt, bump_and_log, cas_check, insert_row,
    lock_and_require_writable, row_limit,
};
use crate::params::{
    bool_p, bytes, id, map_db_error, opt_bytes, opt_id, opt_text, opt_ts_p, text, ts_p, u64_p,
    varbinary,
};
use crate::provider::VaultSessionProvider;
use crate::rows::{row_to_cert, row_to_cert_meta, row_to_key, row_to_key_meta};

const CERT_COLS: [&str; 22] = [
    "vault_id",
    "id",
    "name",
    "description",
    "encoding",
    "fingerprint",
    "subject",
    "issuer",
    "serial",
    "not_before",
    "not_after",
    "key_id",
    "cert_cipher",
    "seal_id",
    "key_id_dek",
    "outer_key_id",
    "disabled",
    "expires_at",
    "deleted_at",
    "created_at",
    "updated_at",
    "row_version",
];

const CERT_META_COLS: [&str; 18] = [
    "vault_id",
    "id",
    "name",
    "description",
    "encoding",
    "fingerprint",
    "subject",
    "issuer",
    "serial",
    "not_before",
    "not_after",
    "key_id",
    "disabled",
    "expires_at",
    "deleted_at",
    "created_at",
    "updated_at",
    "row_version",
];

const KEY_META_COLS: [&str; 18] = [
    "vault_id",
    "id",
    "name",
    "description",
    "key_usage",
    "key_kind",
    "visibility",
    "algorithm",
    "fingerprint",
    "public_blob",
    "comment",
    "revoked_at",
    "disabled",
    "expires_at",
    "deleted_at",
    "created_at",
    "updated_at",
    "row_version",
];

fn cert_params(cert: &VaultCert) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(cert.vault_id),
        id(cert.id),
        varbinary(&cert.name),
        opt_text(cert.description.as_deref()),
        text(cert.encoding.as_str()),
        text(&cert.fingerprint),
        text(&cert.subject),
        text(&cert.issuer),
        text(&cert.serial),
        ts_p(cert.not_before)?,
        ts_p(cert.not_after)?,
        opt_id(cert.key_id),
        bytes(&cert.cert_cipher),
        id(cert.seal_id),
        id(cert.key_id_dek),
        opt_id(cert.outer_key_id),
        bool_p(cert.disabled),
        opt_ts_p(cert.expires_at)?,
        opt_ts_p(cert.deleted_at)?,
        ts_p(cert.created_at)?,
        ts_p(cert.updated_at)?,
        u64_p(cert.row_version)?,
    ])
}

const KEY_COLS: [&str; 22] = [
    "vault_id",
    "id",
    "name",
    "description",
    "key_usage",
    "key_kind",
    "visibility",
    "algorithm",
    "fingerprint",
    "public_blob",
    "comment",
    "private_cipher",
    "seal_id",
    "key_id_dek",
    "outer_key_id",
    "revoked_at",
    "disabled",
    "expires_at",
    "deleted_at",
    "created_at",
    "updated_at",
    "row_version",
];

fn key_params(key: &VaultKey) -> Result<Vec<neotales_dbapi::Parameter>, StoreError> {
    Ok(vec![
        id(key.vault_id),
        id(key.id),
        varbinary(&key.name),
        opt_text(key.description.as_deref()),
        text(key.key_usage.as_str()),
        opt_text(key.key_kind.as_ref().map(|k| k.as_str())),
        text(key.visibility.as_str()),
        text(&key.algorithm),
        text(&key.fingerprint),
        opt_bytes(key.public_blob.as_deref()),
        opt_text(key.comment.as_deref()),
        opt_bytes(key.private_cipher.as_deref()),
        opt_id(key.seal_id),
        opt_id(key.key_id_dek),
        opt_id(key.outer_key_id),
        opt_ts_p(key.revoked_at)?,
        bool_p(key.disabled),
        opt_ts_p(key.expires_at)?,
        opt_ts_p(key.deleted_at)?,
        ts_p(key.created_at)?,
        ts_p(key.updated_at)?,
        u64_p(key.row_version)?,
    ])
}

impl<P: VaultSessionProvider> DbapiVaultStore<P> {
    pub(crate) async fn create_cert_impl(
        &self,
        scope_id: Id,
        cert: &VaultCert,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        cert.validate()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, cert.vault_id).await?;
        if let Some(key_id) = cert.key_id {
            load_key_raw_tx(&mut tx, cert.vault_id, key_id).await?;
        }
        insert_row(&mut tx, "vault_cert", &CERT_COLS, &cert_params(cert)?).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            cert.vault_id,
            cert.created_at,
            None,
            ChangeEntityKind::Cert,
            cert.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_cert_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
    ) -> Result<VaultCert, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let cert = load_cert_tx(&mut session, vault_id, cert_id).await?;
        Ok(cert)
    }

    pub(crate) async fn get_cert_meta_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
    ) -> Result<VaultCertMeta, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_cert")
                    .select(CERT_META_COLS)
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(cert_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let meta = row_to_cert_meta(&row)?;
        Ok(meta)
    }

    pub(crate) async fn list_certs_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultCertMeta>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let mut query = Select::from_table("vault_cert")
            .select(CERT_META_COLS)
            .where_eq("vault_id", id(vault_id).value().clone())
            .order_asc("created_at")
            .order_asc("id");
        if !include_deleted {
            query = query.where_null("deleted_at");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(8192))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_cert_meta).collect()
    }

    pub(crate) async fn update_cert_impl(
        &self,
        scope_id: Id,
        cert: &VaultCert,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        cert.validate()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, cert.vault_id).await?;
        let existing = load_cert_tx(&mut tx, cert.vault_id, cert.id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        if let Some(key_id) = cert.key_id {
            load_key_raw_tx(&mut tx, cert.vault_id, key_id).await?;
        }
        let params = cert_params(cert)?;
        let affected = tx
            .execute_query_async(
                &Update::table("vault_cert")
                    .set("name", params[2].value().clone())
                    .set("description", params[3].value().clone())
                    .set("encoding", params[4].value().clone())
                    .set("fingerprint", params[5].value().clone())
                    .set("subject", params[6].value().clone())
                    .set("issuer", params[7].value().clone())
                    .set("serial", params[8].value().clone())
                    .set("not_before", params[9].value().clone())
                    .set("not_after", params[10].value().clone())
                    .set("key_id", params[11].value().clone())
                    .set("cert_cipher", params[12].value().clone())
                    .set("seal_id", params[13].value().clone())
                    .set("key_id_dek", params[14].value().clone())
                    .set("outer_key_id", params[15].value().clone())
                    .set("disabled", params[16].value().clone())
                    .set("expires_at", params[17].value().clone())
                    .set("deleted_at", params[18].value().clone())
                    .set("updated_at", params[20].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("vault_id", id(cert.vault_id).value().clone())
                    .where_eq("id", id(cert.id).value().clone())
                    .where_eq("row_version", u64_p(expected_row_version)?.value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            cert.vault_id,
            cert.updated_at,
            None,
            ChangeEntityKind::Cert,
            cert.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    async fn set_cert_deleted_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
        purge: bool,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let existing = load_cert_tx(&mut tx, vault_id, cert_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        if purge {
            let params = [id(vault_id), id(cert_id), u64_p(expected_row_version)?];
            let affected = tx
                .execute_query_async(
                    &Delete::from("vault_cert")
                        .where_eq("vault_id", params[0].value().clone())
                        .where_eq("id", params[1].value().clone())
                        .where_eq("row_version", params[2].value().clone()),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::PreconditionFailed);
            }
        } else {
            if existing.deleted_at.is_some() {
                return Err(StoreError::Conflict);
            }
            let params = [
                ts_p(now)?,
                id(vault_id),
                id(cert_id),
                u64_p(expected_row_version)?,
            ];
            let affected = tx
                .execute_query_async(
                    &Update::table("vault_cert")
                        .set("deleted_at", params[0].value().clone())
                        .set("updated_at", params[0].value().clone())
                        .set("row_version", col("row_version").plus(1_i64))
                        .where_eq("vault_id", params[1].value().clone())
                        .where_eq("id", params[2].value().clone())
                        .where_eq("row_version", params[3].value().clone()),
                    None,
                )
                .await
                .map_err(map_db_error)?;
            if affected != 1 {
                return Err(StoreError::PreconditionFailed);
            }
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            None,
            ChangeEntityKind::Cert,
            cert_id,
            if purge {
                ChangeOp::Delete
            } else {
                ChangeOp::Trash
            },
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        if purge {
            self.provider.post_purge_hook().await?;
        }
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn trash_cert_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_cert_deleted_impl(
            scope_id,
            vault_id,
            cert_id,
            expected_row_version,
            now,
            audit,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn purge_cert_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        cert_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_cert_deleted_impl(
            scope_id,
            vault_id,
            cert_id,
            expected_row_version,
            now,
            audit,
            true,
        )
        .await
    }

    pub(crate) async fn create_key_impl(
        &self,
        scope_id: Id,
        key: &VaultKey,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        key.validate()?;
        if key.visibility == KeyVisibility::Public
            && (key.private_cipher.is_some()
                || key.seal_id.is_some()
                || key.key_id_dek.is_some()
                || key.outer_key_id.is_some())
        {
            return Err(StoreError::Invalid);
        }
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, key.vault_id).await?;
        insert_row(&mut tx, "vault_key", &KEY_COLS, &key_params(key)?).await?;
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            key.vault_id,
            key.created_at,
            None,
            ChangeEntityKind::Key,
            key.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    pub(crate) async fn get_key_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
    ) -> Result<VaultKey, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let key = load_key_raw_tx(&mut session, vault_id, key_id).await?;
        // Private material fails closed once revoked; public material and
        // metadata remain readable through get_key_meta.
        if key.revoked_at.is_some() && key.visibility == KeyVisibility::Private {
            return Err(StoreError::Revoked);
        }
        Ok(key)
    }

    pub(crate) async fn get_key_meta_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
    ) -> Result<VaultKeyMeta, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let row = session
            .fetch_first_query_async(
                &Select::from_table("vault_key")
                    .select(KEY_META_COLS)
                    .where_eq("vault_id", id(vault_id).value().clone())
                    .where_eq("id", id(key_id).value().clone()),
                row_limit(1),
            )
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        let meta = row_to_key_meta(&row)?;
        Ok(meta)
    }

    pub(crate) async fn list_keys_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<VaultKeyMeta>, StoreError> {
        let mut session = self.acquire_session().await?;
        super::load_vault_tx(&mut session, scope_id, vault_id).await?;
        let mut query = Select::from_table("vault_key")
            .select(KEY_META_COLS)
            .where_eq("vault_id", id(vault_id).value().clone())
            .order_asc("created_at")
            .order_asc("id");
        if !include_deleted {
            query = query.where_null("deleted_at");
        }
        let rows = session
            .fetch_all_query_async(&query, row_limit(8192))
            .await
            .map_err(map_db_error)?;
        rows.iter().map(row_to_key_meta).collect()
    }

    pub(crate) async fn update_key_impl(
        &self,
        scope_id: Id,
        key: &VaultKey,
        expected_row_version: u64,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        key.validate()?;
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, key.vault_id).await?;
        let existing = load_key_raw_tx(&mut tx, key.vault_id, key.id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        let params = key_params(key)?;
        let affected = tx
            .execute_query_async(
                &Update::table("vault_key")
                    .set("name", params[2].value().clone())
                    .set("description", params[3].value().clone())
                    .set("key_usage", params[4].value().clone())
                    .set("key_kind", params[5].value().clone())
                    .set("visibility", params[6].value().clone())
                    .set("algorithm", params[7].value().clone())
                    .set("fingerprint", params[8].value().clone())
                    .set("public_blob", params[9].value().clone())
                    .set("comment", params[10].value().clone())
                    .set("private_cipher", params[11].value().clone())
                    .set("seal_id", params[12].value().clone())
                    .set("key_id_dek", params[13].value().clone())
                    .set("outer_key_id", params[14].value().clone())
                    .set("revoked_at", params[15].value().clone())
                    .set("disabled", params[16].value().clone())
                    .set("expires_at", params[17].value().clone())
                    .set("deleted_at", params[18].value().clone())
                    .set("updated_at", params[20].value().clone())
                    .set("row_version", col("row_version").plus(1_i64))
                    .where_eq("vault_id", id(key.vault_id).value().clone())
                    .where_eq("id", id(key.id).value().clone())
                    .where_eq("row_version", u64_p(expected_row_version)?.value().clone()),
                None,
            )
            .await
            .map_err(map_db_error)?;
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            key.vault_id,
            key.updated_at,
            None,
            ChangeEntityKind::Key,
            key.id,
            ChangeOp::Upsert,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    async fn set_key_state_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
        action: KeyAction,
    ) -> Result<u64, StoreError> {
        let mut session = self.acquire_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        lock_and_require_writable(&mut tx, scope_id, vault_id).await?;
        let existing = load_key_raw_tx(&mut tx, vault_id, key_id).await?;
        cas_check(existing.row_version, expected_row_version)?;
        let (op, affected) = match action {
            KeyAction::Revoke => {
                if existing.revoked_at.is_some() {
                    return Err(StoreError::Conflict);
                }
                let params = [
                    ts_p(now)?,
                    id(vault_id),
                    id(key_id),
                    u64_p(expected_row_version)?,
                ];
                let affected = tx
                    .execute_query_async(
                        &Update::table("vault_key")
                            .set("revoked_at", params[0].value().clone())
                            .set("updated_at", params[0].value().clone())
                            .set("row_version", col("row_version").plus(1_i64))
                            .where_eq("vault_id", params[1].value().clone())
                            .where_eq("id", params[2].value().clone())
                            .where_eq("row_version", params[3].value().clone()),
                        None,
                    )
                    .await
                    .map_err(map_db_error)?;
                (ChangeOp::Upsert, affected)
            }
            KeyAction::Trash => {
                if existing.deleted_at.is_some() {
                    return Err(StoreError::Conflict);
                }
                let params = [
                    ts_p(now)?,
                    id(vault_id),
                    id(key_id),
                    u64_p(expected_row_version)?,
                ];
                let affected = tx
                    .execute_query_async(
                        &Update::table("vault_key")
                            .set("deleted_at", params[0].value().clone())
                            .set("updated_at", params[0].value().clone())
                            .set("row_version", col("row_version").plus(1_i64))
                            .where_eq("vault_id", params[1].value().clone())
                            .where_eq("id", params[2].value().clone())
                            .where_eq("row_version", params[3].value().clone()),
                        None,
                    )
                    .await
                    .map_err(map_db_error)?;
                (ChangeOp::Trash, affected)
            }
            KeyAction::Purge => {
                let params = [id(vault_id), id(key_id), u64_p(expected_row_version)?];
                let affected = tx
                    .execute_query_async(
                        &Delete::from("vault_key")
                            .where_eq("vault_id", params[0].value().clone())
                            .where_eq("id", params[1].value().clone())
                            .where_eq("row_version", params[2].value().clone()),
                        None,
                    )
                    .await
                    .map_err(map_db_error)?;
                (ChangeOp::Delete, affected)
            }
        };
        if affected != 1 {
            return Err(StoreError::PreconditionFailed);
        }
        let seq = bump_and_log(
            &mut tx,
            scope_id,
            vault_id,
            now,
            None,
            ChangeEntityKind::Key,
            key_id,
            op,
        )
        .await?;
        append_audit_opt(&mut tx, audit).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        if matches!(action, KeyAction::Purge) {
            self.provider.post_purge_hook().await?;
        }
        Ok(seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn revoke_key_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_key_state_impl(
            scope_id,
            vault_id,
            key_id,
            expected_row_version,
            now,
            audit,
            KeyAction::Revoke,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn trash_key_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_key_state_impl(
            scope_id,
            vault_id,
            key_id,
            expected_row_version,
            now,
            audit,
            KeyAction::Trash,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn purge_key_impl(
        &self,
        scope_id: Id,
        vault_id: Id,
        key_id: Id,
        expected_row_version: u64,
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError> {
        self.set_key_state_impl(
            scope_id,
            vault_id,
            key_id,
            expected_row_version,
            now,
            audit,
            KeyAction::Purge,
        )
        .await
    }
}

#[derive(Clone, Copy)]
enum KeyAction {
    Revoke,
    Trash,
    Purge,
}

/// Load a cert row inside a transaction.
pub(crate) async fn load_cert_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    cert_id: Id,
) -> Result<VaultCert, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_cert")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(cert_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_cert(&row)
}

/// Load a full key row (including revoked private material) for internal use.
pub(crate) async fn load_key_raw_tx(
    tx: &mut dyn DialectExec,
    vault_id: Id,
    key_id: Id,
) -> Result<VaultKey, StoreError> {
    let row = tx
        .fetch_first_query_async(
            &Select::from_table("vault_key")
                .select_all()
                .where_eq("vault_id", id(vault_id).value().clone())
                .where_eq("id", id(key_id).value().clone()),
            row_limit(1),
        )
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::NotFound)?;
    row_to_key(&row)
}
