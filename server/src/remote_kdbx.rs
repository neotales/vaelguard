//! Server-KEK-sealed KDBX persistence; no plaintext credentials in the database.
use crate::vault_state::VaultServerState;
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use vaelguard_core::{Id, KeyBytes, StoreError};
use vaelguard_remote::kdbx_store::{KdbxSnapshot, KdbxStorage};
use vaelguard_remote::{KdbxCredentialsInput, MAX_OBJECT_BYTES, RemoteError};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
};
use vaelguard_store::ext::remote::KdbxBlob;
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct DatabaseKdbxStorage {
    pub state: VaultServerState,
    pub tenant: Id,
    pub backend: String,
}
fn store_error(e: StoreError) -> RemoteError {
    match e {
        StoreError::NotFound => RemoteError::NotFound,
        StoreError::Conflict => RemoteError::Conflict,
        _ => RemoteError::Unavailable,
    }
}
fn seal(
    key: &KeyBytes,
    tenant: Id,
    backend: &str,
    version: u64,
    purpose: &str,
    bytes: &[u8],
) -> Result<Vec<u8>, RemoteError> {
    if bytes.len() > MAX_OBJECT_BYTES {
        return Err(RemoteError::Invalid);
    }
    let aad = ContextAad::kdbx_blob(tenant, backend, version, purpose)
        .map_err(|_| RemoteError::Invalid)?;
    let mut config = SealConfig::attachment_default();
    config.max_plaintext_len = MAX_OBJECT_BYTES;
    config.max_envelope_bytes = MAX_OBJECT_BYTES;
    VgEnvelope::seal(
        &config,
        KeyMaterial::Symmetric(key),
        // The row carries the KEK label (as CA rows do). Keep the historical
        // fixed-size header so a longer label cannot grow a near-limit blob
        // beyond the frozen database ciphertext bound during rotation.
        &HeaderExt::default(),
        &aad,
        bytes,
    )
    .map_err(|_| RemoteError::Unavailable)
}
fn open(
    key: &KeyBytes,
    b: &KdbxBlob,
    purpose: &str,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    if bytes.len() > MAX_OBJECT_BYTES {
        return Err(RemoteError::Invalid);
    }
    let aad = ContextAad::kdbx_blob(b.tenant_id, &b.backend_name, b.row_version, purpose)
        .map_err(|_| RemoteError::Invalid)?;
    let (header, plain) = VgEnvelope::open(
        KeyMaterial::Symmetric(key),
        KeyKind::SymmetricKey,
        &OpenLimits::for_attachment(),
        &aad,
        bytes,
    )
    .map_err(|_| RemoteError::Unavailable)?;
    // Historical KDBX envelopes have no header label; when present, it must
    // agree with the authenticated key selected by the persisted row label.
    if header
        .header_ext
        .kek_id
        .as_deref()
        .is_some_and(|id| id != b.kek_id)
    {
        return Err(RemoteError::Unavailable);
    }
    Ok(Zeroizing::new(plain.expose().to_vec()))
}

impl DatabaseKdbxStorage {
    pub async fn upload(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        credentials: KdbxCredentialsInput,
    ) -> Result<(), RemoteError> {
        let storage = self.clone();
        tokio::spawn(async move { storage.upload_owned(bytes, credentials).await })
            .await
            .map_err(|_| RemoteError::Unavailable)?
    }

    async fn upload_owned(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        credentials: KdbxCredentialsInput,
    ) -> Result<(), RemoteError> {
        // Fence rotation from key selection through database commit.
        let lease = self.state.lock_key.read().await;
        let active = lease.as_ref().ok_or(RemoteError::Locked)?;
        let b = self.sealed_row(
            active.kek_id.clone(),
            &active.kek,
            Id::now_v7(),
            0,
            &bytes,
            &credentials,
        )?;
        self.state
            .ext
            .remote_blobs()
            .insert(&b)
            .await
            .map_err(store_error)
    }
    fn sealed_row(
        &self,
        kek_id: String,
        key: &KeyBytes,
        id: Id,
        version: u64,
        bytes: &[u8],
        credentials: &KdbxCredentialsInput,
    ) -> Result<KdbxBlob, RemoteError> {
        let blob_cipher = seal(key, self.tenant, &self.backend, version, "blob", bytes)?;
        let passphrase_cipher = seal(
            key,
            self.tenant,
            &self.backend,
            version,
            "passphrase",
            credentials.password().ok_or(RemoteError::Invalid)?,
        )?;
        let keyfile_cipher = credentials
            .keyfile()
            .map(|b| seal(key, self.tenant, &self.backend, version, "keyfile", b))
            .transpose()?;
        let now =
            vaelguard_core::floor_micros(time::OffsetDateTime::now_utc()).map_err(store_error)?;
        Ok(KdbxBlob {
            id,
            tenant_id: self.tenant,
            backend_name: self.backend.clone(),
            kek_id,
            sha256: Sha256::digest(&blob_cipher).into(),
            blob_cipher,
            passphrase_cipher,
            keyfile_cipher,
            created_at: now,
            updated_at: now,
            row_version: version,
        })
    }

    async fn save_owned(
        &self,
        snapshot: KdbxSnapshot,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), RemoteError> {
        let lease = self.state.lock_key.read().await;
        let active = lease.as_ref().ok_or(RemoteError::Locked)?;
        let existing = self
            .state
            .ext
            .remote_blobs()
            .get(self.tenant, &self.backend)
            .await
            .map_err(store_error)?;
        if existing.row_version != snapshot.version {
            return Err(RemoteError::Conflict);
        }
        let version = snapshot
            .version
            .checked_add(1)
            .ok_or(RemoteError::Conflict)?;
        let mut b = self.sealed_row(
            active.kek_id.clone(),
            &active.kek,
            existing.id,
            version,
            &bytes,
            &snapshot.credentials,
        )?;
        b.created_at = existing.created_at;
        self.state
            .ext
            .remote_blobs()
            .update(&b, snapshot.version)
            .await
            .map_err(store_error)
    }
}

#[async_trait]
impl KdbxStorage for DatabaseKdbxStorage {
    async fn load(&self) -> Result<KdbxSnapshot, RemoteError> {
        // Keep the key and database revision consistent even across rotation.
        let lease = self.state.lock_key.read().await;
        let active = lease.as_ref().ok_or(RemoteError::Locked)?;
        let (kek_id, key) = (&active.kek_id, &active.kek);
        let b = self
            .state
            .ext
            .remote_blobs()
            .get(self.tenant, &self.backend)
            .await
            .map_err(store_error)?;
        if &b.kek_id != kek_id || <[u8; 32]>::from(Sha256::digest(&b.blob_cipher)) != b.sha256 {
            return Err(RemoteError::Unavailable);
        }
        let password = open(key, &b, "passphrase", &b.passphrase_cipher)?;
        let keyfile = b
            .keyfile_cipher
            .as_ref()
            .map(|v| open(key, &b, "keyfile", v))
            .transpose()?;
        Ok(KdbxSnapshot {
            bytes: open(key, &b, "blob", &b.blob_cipher)?,
            credentials: KdbxCredentialsInput::new(Some(password), keyfile),
            version: b.row_version,
            guard: None,
        })
    }

    async fn save(
        &self,
        snapshot: KdbxSnapshot,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), RemoteError> {
        let storage = self.clone();
        tokio::spawn(async move { storage.save_owned(snapshot, bytes).await })
            .await
            .map_err(|_| RemoteError::Unavailable)?
    }
}

/// Authenticate all live-row envelopes, not just the database credentials.
pub(crate) fn verify_blob(
    b: &KdbxBlob,
    expected_id: Option<&str>,
    key: &KeyBytes,
) -> Result<(), RemoteError> {
    if expected_id.is_some_and(|id| id != b.kek_id)
        || <[u8; 32]>::from(Sha256::digest(&b.blob_cipher)) != b.sha256
    {
        return Err(RemoteError::Unavailable);
    }
    open(key, b, "blob", &b.blob_cipher)?;
    open(key, b, "passphrase", &b.passphrase_cipher)?;
    if let Some(cipher) = &b.keyfile_cipher {
        open(key, b, "keyfile", cipher)?;
    }
    Ok(())
}

/// Rebind all three ciphertexts to the incremented persisted revision.
pub(crate) fn rewrap_blob(
    b: &KdbxBlob,
    old_id: &str,
    old_key: &KeyBytes,
    new_id: &str,
    new_key: &KeyBytes,
) -> Result<KdbxBlob, RemoteError> {
    verify_blob(b, Some(old_id), old_key)?;
    let version = b.row_version.checked_add(1).ok_or(RemoteError::Conflict)?;
    let rewrap = |purpose, cipher: &[u8]| {
        let plain = open(old_key, b, purpose, cipher)?;
        seal(
            new_key,
            b.tenant_id,
            &b.backend_name,
            version,
            purpose,
            &plain,
        )
    };
    let mut row = b.clone();
    row.blob_cipher = rewrap("blob", &b.blob_cipher)?;
    row.passphrase_cipher = rewrap("passphrase", &b.passphrase_cipher)?;
    row.keyfile_cipher = b
        .keyfile_cipher
        .as_deref()
        .map(|v| rewrap("keyfile", v))
        .transpose()?;
    row.sha256 = Sha256::digest(&row.blob_cipher).into();
    row.row_version = version;
    new_id.clone_into(&mut row.kek_id);
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
        #[cfg(target_os = "macos")]
        {
            tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
        }
        #[cfg(not(target_os = "macos"))]
        {
            tempfile::tempdir()
        }
    }

    #[tokio::test]
    async fn cancelled_upload_retains_lease_and_recovery_waits_for_database_barrier() {
        let dir = canonical_tempdir().unwrap();
        let built = crate::app_with_handles(
            crate::Settings::new(dir.path().join("auth.sqlite"))
                .with_vault_database(dir.path().join("vault.sqlite"))
                .with_key([31; 32])
                .with_admin("owner@cancelled.test", "cancelled-fixture-passphrase-123")
                .with_initial_vault_kek(KeyBytes::new([23; 32])),
        )
        .await
        .unwrap();
        let state = built.vault_state;
        let mut db = state.ext.pool.acquire_async().await.unwrap();
        let mut tx = db
            .begin_async(neotales_dbapi::TxOptions::default())
            .await
            .unwrap();
        tx.execute_async(
            "UPDATE vault_meta SET updated_at = updated_at WHERE singleton = 1",
            neotales_dbapi::QueryOptions::new(),
        )
        .await
        .unwrap();
        let storage = DatabaseKdbxStorage {
            state: state.clone(),
            tenant: state.tenant_id,
            backend: "cancelled".into(),
        };
        let caller = tokio::spawn(async move {
            storage
                .upload(
                    Zeroizing::new(b"fixture-bytes".to_vec()),
                    KdbxCredentialsInput::password_only(b"fixture-password"),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if state.lock_key.try_write().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(
            state.lock_key.try_write().is_err(),
            "worker retains its read lease"
        );

        let verifier_state = state.clone();
        let mut verification = tokio::spawn(async move {
            verifier_state
                .verify_kek_against_existing_slots(&KeyBytes::new([23; 32]))
                .await
        });
        let early =
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut verification).await;
        let pending = match early {
            Err(_) => true,
            Ok(result) => {
                // Providers may report Busy immediately instead of waiting.
                // Either behavior must deny verification of an unsettled view.
                assert_eq!(
                    result.unwrap(),
                    Err(crate::vault_state::UnlockError::Internal)
                );
                false
            }
        };
        tx.rollback_async().await.unwrap();
        drop(db);
        // Queue behind the writer's read lease, thereby waiting for its commit.
        let lease =
            tokio::time::timeout(std::time::Duration::from_secs(10), state.lock_key.write())
                .await
                .unwrap();
        drop(lease);
        if pending {
            assert_ne!(
                verification.await.unwrap(),
                Err(crate::vault_state::UnlockError::InvalidKey)
            );
        }
        // The write either committed under its lease or failed closed on Busy.
        match state
            .ext
            .remote_blobs()
            .get(state.tenant_id, "cancelled")
            .await
        {
            Ok(row) => verify_blob(&row, Some("kek-v1"), &KeyBytes::new([23; 32])).unwrap(),
            Err(error) => assert_eq!(error, StoreError::NotFound),
        }
        state
            .verify_kek_against_existing_slots(&KeyBytes::new([23; 32]))
            .await
            .unwrap();
    }

    #[test]
    fn rotation_preserves_a_full_size_legacy_envelope_with_a_longer_kek_label() {
        let tenant = Id::now_v7();
        let old_key = KeyBytes::new([31; 32]);
        let new_key = KeyBytes::new([32; 32]);
        let probe = seal(&old_key, tenant, "large", 0, "blob", b"x").unwrap();
        let plain = Zeroizing::new(vec![7; MAX_OBJECT_BYTES - (probe.len() - 1)]);
        let blob_cipher = seal(&old_key, tenant, "large", 0, "blob", &plain).unwrap();
        assert_eq!(blob_cipher.len(), MAX_OBJECT_BYTES);
        let now = time::OffsetDateTime::now_utc();
        let row = KdbxBlob {
            id: Id::now_v7(),
            tenant_id: tenant,
            backend_name: "large".into(),
            kek_id: "old".into(),
            sha256: Sha256::digest(&blob_cipher).into(),
            blob_cipher,
            passphrase_cipher: seal(&old_key, tenant, "large", 0, "passphrase", b"fixture")
                .unwrap(),
            keyfile_cipher: Some(
                seal(&old_key, tenant, "large", 0, "keyfile", b"fixture-keyfile").unwrap(),
            ),
            created_at: now,
            updated_at: now,
            row_version: 0,
        };
        let new_id = "n".repeat(64);
        let rotated = rewrap_blob(&row, "old", &old_key, &new_id, &new_key).unwrap();
        assert_eq!(rotated.blob_cipher.len(), MAX_OBJECT_BYTES);
        assert_eq!(rotated.row_version, 1);
        verify_blob(&rotated, Some(&new_id), &new_key).unwrap();
        assert_eq!(
            &*open(&new_key, &rotated, "blob", &rotated.blob_cipher).unwrap(),
            &*plain
        );
    }
}
