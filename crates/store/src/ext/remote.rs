//! Tenant-scoped, optimistic KDBX ciphertext persistence.
#![allow(clippy::missing_errors_doc)]

use crate::params::{
    bytes, id, map_db_error, opt_bytes, read_bytes32, read_id, read_ts, read_u64, text, ts_p, u64_p,
};
use neotales_dbapi::{Dialect, Parameter, Pool, QueryOptions};
use std::sync::Arc;
use vaelguard_core::{Id, StoreError, Timestamp, VaultSlug, validate_uuid_v7};

/// A sealed KDBX snapshot. Every credential column is a VG01 ciphertext.
#[derive(Clone)]
pub struct KdbxBlob {
    /// Row UUID.
    pub id: Id,
    /// Tenant UUID.
    pub tenant_id: Id,
    /// Configured mount name.
    pub backend_name: String,
    /// Wrapping KEK identifier.
    pub kek_id: String,
    /// Sealed KDBX bytes.
    pub blob_cipher: Vec<u8>,
    /// Sealed master password.
    pub passphrase_cipher: Vec<u8>,
    /// Optional sealed key-file bytes.
    pub keyfile_cipher: Option<Vec<u8>>,
    /// SHA-256 of blob ciphertext.
    pub sha256: [u8; 32],
    /// Creation time.
    pub created_at: Timestamp,
    /// Last update time.
    pub updated_at: Timestamp,
    /// Revision bound by the envelope AAD.
    pub row_version: u64,
}

impl std::fmt::Debug for KdbxBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdbxBlob")
            .field("id", &self.id)
            .field("row_version", &self.row_version)
            .finish_non_exhaustive()
    }
}

/// Vault-pool extension, independent of identity storage.
#[derive(Clone)]
pub struct RemoteBlobStore {
    pool: Arc<dyn Pool>,
    dialect: Dialect,
}

fn options(params: &[Parameter]) -> QueryOptions {
    QueryOptions::new().bind_all(params).indexed([])
}

fn validate(b: &KdbxBlob) -> Result<(), StoreError> {
    if !validate_uuid_v7(b.id)
        || b.tenant_id.is_nil()
        || VaultSlug::parse(&b.backend_name).is_err()
        || b.kek_id.is_empty()
        || b.kek_id.len() > 64
        || !b
            .kek_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        || [&b.blob_cipher, &b.passphrase_cipher]
            .iter()
            .any(|v| !(73..=8 * 1024 * 1024).contains(&v.len()) || !v.starts_with(b"VG01"))
        || b.keyfile_cipher
            .as_ref()
            .is_some_and(|v| !(73..=8 * 1024 * 1024).contains(&v.len()) || !v.starts_with(b"VG01"))
    {
        return Err(StoreError::Invalid);
    }
    Ok(())
}

impl RemoteBlobStore {
    async fn write_session(&self) -> Result<crate::DialectSession, StoreError> {
        let provider = crate::PoolVaultSessionProvider::new(
            Arc::clone(&self.pool),
            crate::SqlDialect::from_dbapi(self.dialect).ok_or(StoreError::Unsupported)?,
            vaelguard_core::StoreKind::Server,
        );
        crate::provider::acquire_dialect_session(&provider).await
    }

    /// Keyset list of live rows, shared by unlock verification and KEK rotation.
    /// One row per page bounds memory even when all three envelopes are large.
    pub async fn list_live_page(
        &self,
        tenant: Id,
        after: Option<Id>,
    ) -> Result<Vec<KdbxBlob>, StoreError> {
        use neotales_dbapi::query::prelude::{Query, Select, col};
        let mut q = Select::from_table("vault_kdbx_blob")
            .select_all()
            .where_eq("tenant_id", id(tenant).value().clone())
            .where_null("deleted_at")
            .order_asc("id")
            .limit(1);
        if let Some(after) = after {
            q = q.where_expr(col("id").gt(id(after).value().clone()));
        }
        let built = q.render(self.dialect).map_err(map_db_error)?;
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        session
            .fetch_all_async(
                built.sql(),
                QueryOptions::new().bind_all(built.parameters()).limit(
                    neotales_dbapi::RowLimit::new(1, 32 * 1024 * 1024).map_err(map_db_error)?,
                ),
            )
            .await
            .map_err(map_db_error)?
            .iter()
            .map(row_to_blob)
            .collect()
    }
    /// Fetch current ciphertext only while the authorized metadata revision is
    /// still live. This couples native export authorization to the item snapshot.
    pub async fn current_native_ciphertext(
        &self,
        secret: &vaelguard_core::VaultSecret,
        version: &vaelguard_core::VaultSecretVersion,
        now: Timestamp,
    ) -> Result<Vec<u8>, StoreError> {
        if version.tenant_id != secret.tenant_id
            || version.vault_id != secret.vault_id
            || version.secret_id != secret.id
            || version.secret_kind != secret.secret_kind
            || Some(version.id) != secret.current_version_id
            || version.version_num != secret.current_version_num
        {
            return Err(StoreError::Conflict);
        }
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let row = session.fetch_first_async(
            "SELECT v.ciphertext FROM vault_secret_versions v INNER JOIN vault_secrets s ON s.tenant_id = v.tenant_id AND s.vault_id = v.vault_id AND s.id = v.item_id AND s.current_version_id = v.id WHERE s.tenant_id = ?1 AND s.vault_id = ?2 AND s.id = ?3 AND s.row_version = ?4 AND v.id = ?5 AND s.deleted_at IS NULL AND s.disabled = 0 AND (s.expires_at IS NULL OR s.expires_at > ?6) AND (s.item_kind <> 'key' OR EXISTS (SELECT 1 FROM vault_key_meta k WHERE k.tenant_id = s.tenant_id AND k.vault_id = s.vault_id AND k.item_id = s.id AND k.revoked_at IS NULL)) AND EXISTS (SELECT 1 FROM vault w WHERE w.tenant_id = s.tenant_id AND w.id = s.vault_id AND w.deleted_at IS NULL)",
            options(&[id(secret.tenant_id),id(secret.vault_id),id(secret.id),u64_p(secret.row_version)?,id(version.id),ts_p(now)?]),
        ).await.map_err(map_db_error)?.ok_or(StoreError::Conflict)?;
        row.read("ciphertext").map_err(map_db_error)
    }
    /// Construct from the vault pool, never the identity pool.
    #[must_use]
    pub fn new(pool: Arc<dyn Pool>, dialect: Dialect) -> Self {
        Self { pool, dialect }
    }

    /// Native dialect.
    #[must_use]
    pub const fn dialect(&self) -> Dialect {
        self.dialect
    }

    /// Read only a live snapshot in the requested tenant.
    pub async fn get(&self, tenant: Id, backend: &str) -> Result<KdbxBlob, StoreError> {
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let r = session.fetch_first_async(
            "SELECT * FROM vault_kdbx_blob WHERE tenant_id = ?1 AND backend_name = ?2 AND deleted_at IS NULL",
            options(&[id(tenant), text(backend)])
                .limit(neotales_dbapi::RowLimit::new(1, 32 * 1024 * 1024).map_err(map_db_error)?),
        ).await.map_err(map_db_error)?.ok_or(StoreError::NotFound)?;
        row_to_blob(&r)
    }

    /// Insert an initial revision; duplicate live mounts conflict.
    pub async fn insert(&self, b: &KdbxBlob) -> Result<(), StoreError> {
        validate(b)?;
        if b.row_version != 0 {
            return Err(StoreError::Invalid);
        }
        let params = [
            id(b.id),
            id(b.tenant_id),
            text(&b.backend_name),
            text(&b.kek_id),
            bytes(&b.blob_cipher),
            bytes(&b.passphrase_cipher),
            opt_bytes(b.keyfile_cipher.as_deref()),
            bytes(&b.sha256),
            ts_p(b.created_at)?,
            ts_p(b.updated_at)?,
        ];
        let mut session = self.write_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        crate::tx_helpers::lock_vault_meta(&mut tx).await?;
        tx.execute_async("INSERT INTO vault_kdbx_blob (id, tenant_id, backend_name, kek_id, blob_cipher, passphrase_cipher, keyfile_cipher, sha256, created_at, updated_at, row_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)", options(&params)).await.map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Replace the expected revision. Caller re-seals all columns for expected+1 AAD.
    pub async fn update(&self, b: &KdbxBlob, expected: u64) -> Result<(), StoreError> {
        validate(b)?;
        if expected.checked_add(1) != Some(b.row_version) {
            return Err(StoreError::Invalid);
        }
        let params = [
            text(&b.kek_id),
            bytes(&b.blob_cipher),
            bytes(&b.passphrase_cipher),
            opt_bytes(b.keyfile_cipher.as_deref()),
            bytes(&b.sha256),
            ts_p(b.updated_at)?,
            id(b.tenant_id),
            id(b.id),
            text(&b.backend_name),
            u64_p(expected)?,
        ];
        let mut session = self.write_session().await?;
        let mut tx = session.begin_write_tx().await.map_err(map_db_error)?;
        crate::tx_helpers::lock_vault_meta(&mut tx).await?;
        let n = tx.execute_async("UPDATE vault_kdbx_blob SET kek_id = ?1, blob_cipher = ?2, passphrase_cipher = ?3, keyfile_cipher = ?4, sha256 = ?5, updated_at = ?6, row_version = row_version + 1 WHERE tenant_id = ?7 AND id = ?8 AND backend_name = ?9 AND row_version = ?10 AND deleted_at IS NULL", options(&params)).await.map_err(map_db_error)?;
        if n != 1 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }

    /// Soft delete only the expected live revision.
    pub async fn delete(
        &self,
        tenant: Id,
        backend: &str,
        expected: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let mut session = self.pool.acquire_async().await.map_err(map_db_error)?;
        let n = session.execute_async("UPDATE vault_kdbx_blob SET deleted_at = ?1, updated_at = ?2, row_version = row_version + 1 WHERE tenant_id = ?3 AND backend_name = ?4 AND row_version = ?5 AND deleted_at IS NULL",
            options(&[ts_p(now)?, ts_p(now)?, id(tenant), text(backend), u64_p(expected)?])).await.map_err(map_db_error)?;
        if n != 1 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
}

fn row_to_blob(r: &neotales_dbapi::Row) -> Result<KdbxBlob, StoreError> {
    Ok(KdbxBlob {
        id: read_id(r, "id")?,
        tenant_id: read_id(r, "tenant_id")?,
        backend_name: r.read("backend_name").map_err(map_db_error)?,
        kek_id: r.read("kek_id").map_err(map_db_error)?,
        blob_cipher: r.read("blob_cipher").map_err(map_db_error)?,
        passphrase_cipher: r.read("passphrase_cipher").map_err(map_db_error)?,
        keyfile_cipher: r.read("keyfile_cipher").map_err(map_db_error)?,
        sha256: read_bytes32(r, "sha256")?,
        created_at: read_ts(r, "created_at")?,
        updated_at: read_ts(r, "updated_at")?,
        row_version: read_u64(r, "row_version")?,
    })
}
