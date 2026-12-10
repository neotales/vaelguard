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
    let (_, plain) = VgEnvelope::open(
        KeyMaterial::Symmetric(key),
        KeyKind::SymmetricKey,
        &OpenLimits::for_attachment(),
        &aad,
        bytes,
    )
    .map_err(|_| RemoteError::Unavailable)?;
    Ok(Zeroizing::new(plain.expose().to_vec()))
}

impl DatabaseKdbxStorage {
    pub async fn upload(
        &self,
        bytes: Zeroizing<Vec<u8>>,
        credentials: KdbxCredentialsInput,
    ) -> Result<(), RemoteError> {
        let (kek_id, key) = self
            .state
            .require_unlocked_kek()
            .await
            .map_err(|_| RemoteError::Locked)?;
        let b = self.sealed_row(kek_id, &key, Id::now_v7(), 0, &bytes, &credentials)?;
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
}

#[async_trait]
impl KdbxStorage for DatabaseKdbxStorage {
    async fn load(&self) -> Result<KdbxSnapshot, RemoteError> {
        let (kek_id, key) = self
            .state
            .require_unlocked_kek()
            .await
            .map_err(|_| RemoteError::Locked)?;
        let b = self
            .state
            .ext
            .remote_blobs()
            .get(self.tenant, &self.backend)
            .await
            .map_err(store_error)?;
        if b.kek_id != kek_id || <[u8; 32]>::from(Sha256::digest(&b.blob_cipher)) != b.sha256 {
            return Err(RemoteError::Unavailable);
        }
        let password = open(&key, &b, "passphrase", &b.passphrase_cipher)?;
        let keyfile = b
            .keyfile_cipher
            .as_ref()
            .map(|v| open(&key, &b, "keyfile", v))
            .transpose()?;
        Ok(KdbxSnapshot {
            bytes: open(&key, &b, "blob", &b.blob_cipher)?,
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
        let (kek_id, key) = self
            .state
            .require_unlocked_kek()
            .await
            .map_err(|_| RemoteError::Locked)?;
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
            kek_id,
            &key,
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
