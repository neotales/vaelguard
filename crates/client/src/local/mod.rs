//! Local singleton vault client (Mark 2 `local_sqlite`, one vault per `.vgdb`).
//!
//! The client opens strictly with [`vaelguard_core::StoreFormat::LocalSqlite`], loads the sole
//! `vault_scope` (`InstanceFlavor::User`) and sole `vault`, unwraps `local_mk`
//! from a composite unlock slot, and unwraps the inner DEK from its
//! `PrincipalKind::LocalMk` key slot. All sealed cells follow the server
//! conventions in `server/src/vault_api/`: `VGPM2` bodies under
//! [`ContextAad`] domains `vaelguard-mk2-{value,notes,field,attachment,cert,key}`.

pub mod agent;
pub mod certs_keys;
pub mod groups;
pub mod lifecycle;
pub mod ops;
pub mod secrets;

pub use certs_keys::{ImportBundleOutcome, KeyOrCertExportFormat};
pub use secrets::{
    LocalSecretMetadataPatch, LocalSshIdentity, RevealedLocalField, RevealedLocalSecret,
};

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use vaelguard_core::{
    ActorKind, AuditOutcome, CertificateBody, Id, KeyBody, KeyBytes, PrincipalKind, SecretBytes,
    SecretText, SlotLayer, StoreError, Timestamp, Vault, VaultAuditInput, VaultSecret,
    VaultSecretField, VaultStore, Vgpm2Codec, Vgpm2Payload, WrappedDekBody, builtin_templates,
    floor_micros, vgpm2_tag,
};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind as SealKeyKind, KeyMaterial, LocalFactorInput, OpenLimits,
    SealConfig, VgEnvelope, YubiKeyResponse,
};
use vaelguard_store::sqlite::{RamSqlitePool, SqliteVaultStore, VaultSqlitePool};
use zeroize::Zeroizing;

use crate::error::ClientError;
use crate::vgdb1_io::{DetectedContainer, Vgdb1DiskPersister, sniff_container_format};

/// Maximum KDF unlock evaluations attempted during an unpinned (`slot_id = None`) unlock.
pub(crate) const MAX_UNPINNED_KDF_TRIALS: usize = 8;

/// Container format selected when initializing a new `.vgdb` database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VgdbContainerMode {
    /// Whole-file `VGDB1` encrypted container with RAM-only SQLite (default, standard KDF).
    #[default]
    Vgdb1Default,
    /// Strict `FIPS_MODE` `VGDB1` encrypted container (`FLAG_FIPS_MODE`, PBKDF2 password factors).
    Vgdb1Fips,
    /// Legacy plaintext SQLite database file (required for `--litestream`).
    PlainSqlite,
}

impl VgdbContainerMode {
    /// Whether this mode seals the whole file as an encrypted `VGDB1` container.
    #[must_use]
    pub const fn is_encrypted_vgdb1(self) -> bool {
        matches!(self, Self::Vgdb1Default | Self::Vgdb1Fips)
    }
}

/// Options controlling [`LocalVaultClient::init_with_options`] /
/// [`LocalVaultClient::init_vgdb_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitVgdbOptions {
    /// Container encryption mode (`Vgdb1Default`, `Vgdb1Fips`, or `PlainSqlite`).
    pub container: VgdbContainerMode,
    /// `VGDB1` chunk cipher suite (defaults to `XChaCha20Poly1305` for standard,
    /// `Aes256CtrHmacSha256` for FIPS; ignored for `PlainSqlite`).
    pub cipher_suite: Option<vaelguard_seal::Vgdb1CipherSuite>,
    /// `VGDB1` chunk plaintext size (`4096..=1_048_576`, `% 16 == 0`, default `65_536`).
    pub chunk_size: u32,
    /// Enable `PRAGMA wal_autocheckpoint = 0` for Litestream (`PlainSqlite` only).
    pub litestream_managed: bool,
    /// `PBKDF2-HMAC-SHA256` iteration count for FIPS password factors (`>= 600_000`).
    pub fips_pbkdf2_iterations: u32,
}

impl Default for InitVgdbOptions {
    fn default() -> Self {
        Self {
            container: VgdbContainerMode::Vgdb1Default,
            cipher_suite: None,
            chunk_size: vaelguard_seal::DEFAULT_VGDB1_CHUNK_SIZE,
            litestream_managed: false,
            fips_pbkdf2_iterations: vaelguard_seal::DEFAULT_FIPS_PBKDF2_ITERATIONS,
        }
    }
}

/// Passphrase resolution policy retained for import callers (Mark 2 import takes
/// an explicit decryption passphrase instead of storing passphrase link secrets;
/// `LinkedSecret*` variants resolve the passphrase by revealing that secret).
#[derive(Clone)]
pub enum ImportPassphraseSource {
    /// Input is unencrypted, or no passphrase is supplied.
    None,
    /// Decrypt using an existing `Secret` item in the same vault.
    LinkedSecret {
        /// Existing `Secret` item ID holding the passphrase.
        secret_id: Id,
    },
    /// Decrypt using a new passphrase (not stored by the Mark 2 importer).
    ExplicitNew {
        /// Import passphrase (zeroized on drop).
        passphrase: SecretText,
    },
    /// Decrypt using `override_passphrase` only.
    LinkedSecretWithOverride {
        /// Existing `Secret` item ID (validated, not modified).
        secret_id: Id,
        /// Override passphrase (zeroized on drop).
        override_passphrase: SecretText,
    },
}

impl fmt::Debug for ImportPassphraseSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ImportPassphraseSource::None"),
            Self::LinkedSecret { secret_id } => f
                .debug_struct("ImportPassphraseSource::LinkedSecret")
                .field("secret_id", secret_id)
                .finish(),
            Self::ExplicitNew { .. } => {
                f.write_str("ImportPassphraseSource::ExplicitNew([redacted])")
            }
            Self::LinkedSecretWithOverride { secret_id, .. } => f
                .debug_struct("ImportPassphraseSource::LinkedSecretWithOverride")
                .field("secret_id", secret_id)
                .field("override_passphrase", &"[redacted]")
                .finish(),
        }
    }
}

/// Decrypted non-blob summary of an encrypted attachment (retained export type).
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentMetaSummary {
    /// Attachment `UUIDv7` identifier.
    pub id: Id,
    /// Owning secret ID.
    pub secret_id: Id,
    /// Attachment name (selector key).
    pub filename: SecretText,
    /// Advisory MIME content type.
    pub content_type: String,
    /// Plaintext byte length (`0..=16 MiB`).
    pub byte_len: u64,
    /// SHA-256 digest of plaintext bytes.
    pub sha256: [u8; 32],
    /// Creation timestamp.
    pub created_at: Timestamp,
}

impl fmt::Debug for AttachmentMetaSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentMetaSummary")
            .field("id", &self.id)
            .field("secret_id", &self.secret_id)
            .field("filename", &"[redacted]")
            .field("content_type", &self.content_type)
            .field("byte_len", &self.byte_len)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// Owned unlock-factor material (zeroizing copies of borrowed inputs).
pub(crate) enum OwnedLocalFactor {
    Password(SecretBytes),
    KeyFilePath(PathBuf),
    KeyFileBytes(SecretBytes),
    Fido2(KeyBytes),
    OsKeyring(KeyBytes),
    Recovery(KeyBytes),
    YubiKey(YubiKeyResponse),
}

impl OwnedLocalFactor {
    pub(crate) fn from_input(factor: &LocalFactorInput<'_>) -> Self {
        match factor {
            LocalFactorInput::Password(s) => Self::Password(SecretBytes::from_slice(s.expose())),
            LocalFactorInput::KeyFilePath(p) => Self::KeyFilePath(p.to_path_buf()),
            LocalFactorInput::KeyFileBytes(b) => {
                Self::KeyFileBytes(SecretBytes::from_slice(b.expose()))
            }
            LocalFactorInput::Fido2HmacSecret(k) => Self::Fido2(KeyBytes::new(*k.expose())),
            LocalFactorInput::OsKeyring(k) => Self::OsKeyring(KeyBytes::new(*k.expose())),
            LocalFactorInput::Recovery(k) => Self::Recovery(KeyBytes::new(*k.expose())),
            LocalFactorInput::YubiKeyResponse(r) => {
                Self::YubiKey(YubiKeyResponse::new(*r.expose()))
            }
        }
    }

    pub(crate) fn as_input(&self) -> LocalFactorInput<'_> {
        match self {
            Self::Password(s) => LocalFactorInput::Password(s),
            Self::KeyFilePath(p) => LocalFactorInput::KeyFilePath(p),
            Self::KeyFileBytes(b) => LocalFactorInput::KeyFileBytes(b),
            Self::Fido2(k) => LocalFactorInput::Fido2HmacSecret(k),
            Self::OsKeyring(k) => LocalFactorInput::OsKeyring(k),
            Self::Recovery(k) => LocalFactorInput::Recovery(k),
            Self::YubiKey(r) => LocalFactorInput::YubiKeyResponse(r),
        }
    }
}

pub(crate) fn to_owned_factors(factors: &[LocalFactorInput<'_>]) -> Vec<OwnedLocalFactor> {
    factors.iter().map(OwnedLocalFactor::from_input).collect()
}

pub(crate) fn ensure_existing_regular_vgdb(path: &Path) -> Result<(), ClientError> {
    if path == Path::new(":memory:") {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ClientError::NotFound
        } else {
            ClientError::Io("failed inspecting vault database path")
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "vault database path must be a regular non-symlink file",
        ));
    }
    Ok(())
}

pub(crate) fn now_micros() -> Result<Timestamp, ClientError> {
    Ok(floor_micros(OffsetDateTime::now_utc())?)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn random_key() -> Result<KeyBytes, ClientError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw).map_err(|_| ClientError::Io("rng failure"))?;
    Ok(KeyBytes::from_zeroizing(raw))
}

/// Local singleton vault client: strictly one scope + one vault per database.
///
/// There is deliberately no `create_vault` / `delete_vault` on this type; the
/// singleton vault is materialized once by `init*` bootstrap.
pub struct LocalVaultClient {
    pub(crate) store: SqliteVaultStore<VaultSqlitePool>,
    pub(crate) scope_id: Id,
    pub(crate) vault_id: Id,
    pub(crate) db_id: [u8; 16],
    pub(crate) slot_id: Option<Id>,
    pub(crate) local_mk: Option<KeyBytes>,
    pub(crate) fips_mode: bool,
    pub(crate) container_mode: VgdbContainerMode,
    pub(crate) persister: Option<Arc<Vgdb1DiskPersister>>,
    pub(crate) db_path: PathBuf,
    pub(crate) ram_pool: Option<Arc<RamSqlitePool>>,
}

impl Drop for LocalVaultClient {
    fn drop(&mut self) {
        self.local_mk = None;
        if let Some(p) = &self.persister {
            p.wipe_mk();
        }
        if let Some(ram) = &self.ram_pool {
            ram.close_and_zeroize();
        }
    }
}

impl fmt::Debug for LocalVaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalVaultClient")
            .field("scope_id", &self.scope_id)
            .field("vault_id", &self.vault_id)
            .field("slot_id", &self.slot_id)
            .field("fips_mode", &self.fips_mode)
            .field("container_mode", &self.container_mode)
            .field("is_locked", &self.local_mk.is_none())
            .finish_non_exhaustive()
    }
}

impl LocalVaultClient {
    /// Zeroize `local_mk` (and any persister copy) and destroy RAM-only state.
    pub fn lock(&mut self) {
        self.local_mk = None;
        if let Some(p) = &self.persister {
            p.wipe_mk();
        }
        if let Some(ram) = &self.ram_pool {
            ram.close_and_zeroize();
        }
    }

    /// Whether the client is locked (`local_mk` wiped).
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.local_mk.is_none()
    }

    /// Whether the client is unlocked and can seal/open cells.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.local_mk.is_some()
    }

    /// Sole `vault_scope.id` of this local database.
    #[must_use]
    pub const fn scope_id(&self) -> Id {
        self.scope_id
    }

    /// Sole `vault.id` of this local database.
    #[must_use]
    pub const fn vault_id(&self) -> Id {
        self.vault_id
    }

    /// Whether this vault enforces strict `FIPS_MODE`.
    #[must_use]
    pub const fn fips_mode(&self) -> bool {
        self.fips_mode
    }

    /// Alias for [`Self::fips_mode`].
    #[must_use]
    pub const fn is_fips_mode(&self) -> bool {
        self.fips_mode
    }

    /// Container mode this client was opened with.
    #[must_use]
    pub const fn container_mode(&self) -> VgdbContainerMode {
        self.container_mode
    }

    /// Whether this vault is backed by a whole-file `VGDB1` container.
    #[must_use]
    pub const fn is_vgdb1_container(&self) -> bool {
        self.container_mode.is_encrypted_vgdb1()
    }

    /// Filesystem path of the database (`:memory:` for in-memory stores).
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Stable 16-byte database identifier bound into unlock slots / keyring entries.
    #[must_use]
    pub const fn db_id(&self) -> &[u8; 16] {
        &self.db_id
    }

    /// Active unlock slot used to open this client, when known.
    #[must_use]
    pub const fn active_slot_id(&self) -> Option<Id> {
        self.slot_id
    }

    /// Borrow the underlying store (crate-internal; providers use this).
    pub(crate) const fn store(&self) -> &SqliteVaultStore<VaultSqlitePool> {
        &self.store
    }

    pub(crate) fn vgdb1_persister(&self) -> Option<&Arc<Vgdb1DiskPersister>> {
        self.persister.as_ref()
    }

    /// Load the singleton vault row.
    ///
    /// # Errors
    /// Returns [`ClientError`] on store failure.
    pub async fn vault(&self) -> Result<Vault, ClientError> {
        Ok(self.store.get_vault(self.scope_id, self.vault_id).await?)
    }

    /// Resolve `(scope_id, vault_id)` of the local singleton from an open store.
    pub(crate) async fn scope_and_vault_of(
        store: &SqliteVaultStore<VaultSqlitePool>,
    ) -> Result<(Id, Id), ClientError> {
        let scopes = store.list_scopes().await?;
        let scope = scopes
            .into_iter()
            .find(|s| s.flavor == vaelguard_core::InstanceFlavor::User)
            .ok_or(ClientError::Store(StoreError::CorruptSchema))?;
        let vaults = store.list_vaults(scope.id).await?;
        let vault = vaults
            .into_iter()
            .find(|v| v.deleted_at.is_none())
            .ok_or(ClientError::Store(StoreError::CorruptSchema))?;
        Ok((scope.id, vault.id))
    }

    /// Construct a client from already-opened parts (used by provider unlock).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        store: SqliteVaultStore<VaultSqlitePool>,
        scope_id: Id,
        vault_id: Id,
        db_id: [u8; 16],
        slot_id: Id,
        local_mk: KeyBytes,
        fips_mode: bool,
        container_mode: VgdbContainerMode,
        persister: Option<Arc<Vgdb1DiskPersister>>,
        db_path: PathBuf,
        ram_pool: Option<Arc<RamSqlitePool>>,
    ) -> Self {
        Self {
            store,
            scope_id,
            vault_id,
            db_id,
            slot_id: Some(slot_id),
            local_mk: Some(local_mk),
            fips_mode,
            container_mode,
            persister,
            db_path,
            ram_pool,
        }
    }

    pub(crate) fn require_mk(&self) -> Result<&KeyBytes, ClientError> {
        self.local_mk.as_ref().ok_or(ClientError::Locked)
    }

    pub(crate) const fn seal_config_symmetric(&self) -> SealConfig {
        if self.fips_mode {
            SealConfig::symmetric_fips()
        } else {
            SealConfig::symmetric_default()
        }
    }

    pub(crate) const fn seal_config_attachment(&self) -> SealConfig {
        if self.fips_mode {
            SealConfig::attachment_fips()
        } else {
            SealConfig::attachment_default()
        }
    }

    pub(crate) const fn open_limits(&self) -> OpenLimits {
        if self.fips_mode {
            OpenLimits::fips()
        } else {
            OpenLimits::standard()
        }
    }

    pub(crate) const fn open_limits_attachment(&self) -> OpenLimits {
        if self.fips_mode {
            OpenLimits::for_attachment_fips()
        } else {
            OpenLimits::for_attachment()
        }
    }

    pub(crate) fn make_audit(
        &self,
        vault_id: Option<Id>,
        action: &str,
        subject_kind: Option<&str>,
        subject_id: Option<Id>,
        now: Timestamp,
    ) -> VaultAuditInput {
        VaultAuditInput {
            id: Id::now_v7(),
            scope_id: Some(self.scope_id),
            vault_id,
            actor_kind: ActorKind::User,
            actor_id: Some(self.scope_id),
            token_id: None,
            action: action.to_owned(),
            subject_kind: subject_kind.map(str::to_owned),
            subject_id,
            outcome: AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: None,
            created_at: now,
        }
    }

    /// Unwrap one inner DEK epoch key `(epoch, dek)` via its `LocalMk` slot.
    pub(crate) async fn dek_for_key(&self, key_id: Id) -> Result<(u32, KeyBytes), ClientError> {
        let mk = self.require_mk()?;
        let epoch_row = self
            .store
            .get_key_epoch(self.scope_id, self.vault_id, key_id)
            .await?;
        let epoch = u32::try_from(epoch_row.epoch)
            .map_err(|_| ClientError::InvalidInput("key epoch overflow"))?;
        let slots = self
            .store
            .list_key_slots(self.scope_id, self.vault_id)
            .await?;
        let slot = slots
            .into_iter()
            .find(|s| {
                s.key_id == key_id
                    && s.layer == vaelguard_core::KeyEpochLayer::Inner
                    && s.principal_kind == PrincipalKind::LocalMk
                    && s.revoked_at.is_none()
            })
            .ok_or(ClientError::Store(StoreError::NotFound))?;
        let aad = ContextAad::key_slot(
            self.scope_id,
            self.vault_id,
            SlotLayer::VaultDek,
            slot.id,
            slot.key_id,
            epoch,
            slot.principal_kind,
            slot.principal_id,
            slot.recipient_key_id,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(mk),
            SealKeyKind::SymmetricKey,
            &self.open_limits(),
            &aad,
            &slot.wrapped_key,
        )?;
        let dek = WrappedDekBody::decode(pt.expose())?.dek;
        Ok((epoch, dek))
    }

    /// Current inner DEK epoch key `(key_id, epoch, dek)`.
    pub(crate) async fn current_dek(&self) -> Result<(Id, u32, KeyBytes), ClientError> {
        let vault = self.vault().await?;
        let key_id = vault.current_inner_key_id;
        let (epoch, dek) = self.dek_for_key(key_id).await?;
        Ok((key_id, epoch, dek))
    }

    fn seal_with_aad(
        &self,
        dek: &KeyBytes,
        key_id: Id,
        epoch: u32,
        aad: &ContextAad,
        plaintext: &[u8],
        attachment: bool,
    ) -> Result<Vec<u8>, ClientError> {
        let config = if attachment {
            self.seal_config_attachment()
        } else {
            self.seal_config_symmetric()
        };
        let ext = HeaderExt {
            dek_id: Some(key_id),
            dek_epoch: Some(epoch),
            ..HeaderExt::default()
        };
        Ok(VgEnvelope::seal(
            &config,
            KeyMaterial::Symmetric(dek),
            &ext,
            aad,
            plaintext,
        )?)
    }

    pub(crate) fn seal_value(
        &self,
        dek: &KeyBytes,
        key_id: Id,
        epoch: u32,
        secret_id: Id,
        seal_id: Id,
        plain: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(plain)))?;
        let aad = ContextAad::secret_value(
            self.scope_id,
            self.vault_id,
            secret_id,
            seal_id,
            key_id,
            epoch,
        )?;
        self.seal_with_aad(dek, key_id, epoch, &aad, encoded.expose(), false)
    }

    pub(crate) fn seal_notes(
        &self,
        dek: &KeyBytes,
        key_id: Id,
        epoch: u32,
        secret_id: Id,
        seal_id: Id,
        text: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Notes(SecretText::new(text)))?;
        let aad = ContextAad::secret_notes(
            self.scope_id,
            self.vault_id,
            secret_id,
            seal_id,
            key_id,
            epoch,
        )?;
        self.seal_with_aad(dek, key_id, epoch, &aad, encoded.expose(), false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_field(
        &self,
        dek: &KeyBytes,
        key_id: Id,
        epoch: u32,
        secret_id: Id,
        field_id: Id,
        seal_id: Id,
        text: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Field(SecretText::new(text)))?;
        let aad = ContextAad::secret_field(
            self.scope_id,
            self.vault_id,
            secret_id,
            field_id,
            seal_id,
            key_id,
            epoch,
        )?;
        self.seal_with_aad(dek, key_id, epoch, &aad, encoded.expose(), false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_attachment(
        &self,
        dek: &KeyBytes,
        key_id: Id,
        epoch: u32,
        secret_id: Id,
        attachment_id: Id,
        seal_id: Id,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let aad = ContextAad::secret_attachment(
            self.scope_id,
            self.vault_id,
            secret_id,
            attachment_id,
            seal_id,
            key_id,
            epoch,
        )?;
        self.seal_with_aad(dek, key_id, epoch, &aad, plaintext, true)
    }

    pub(crate) fn seal_cert(
        &self,
        dek: &KeyBytes,
        key_id: Id,
        epoch: u32,
        cert_id: Id,
        seal_id: Id,
        body: CertificateBody,
    ) -> Result<Vec<u8>, ClientError> {
        let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Certificate(body))?;
        let aad = ContextAad::vault_cert(
            self.scope_id,
            self.vault_id,
            cert_id,
            seal_id,
            key_id,
            epoch,
        )?;
        self.seal_with_aad(dek, key_id, epoch, &aad, encoded.expose(), false)
    }

    pub(crate) fn seal_key(
        &self,
        dek: &KeyBytes,
        key_id: Id,
        epoch: u32,
        item_id: Id,
        seal_id: Id,
        body: KeyBody,
    ) -> Result<Vec<u8>, ClientError> {
        let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Key(body))?;
        let aad = ContextAad::vault_key(
            self.scope_id,
            self.vault_id,
            item_id,
            seal_id,
            key_id,
            epoch,
        )?;
        self.seal_with_aad(dek, key_id, epoch, &aad, encoded.expose(), false)
    }

    async fn open_cell(
        &self,
        key_id: Id,
        aad: ContextAad,
        cipher: &[u8],
        limits: &OpenLimits,
    ) -> Result<SecretBytes, ClientError> {
        let (_epoch, dek) = self.dek_for_key(key_id).await?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            SealKeyKind::SymmetricKey,
            limits,
            &aad,
            cipher,
        )?;
        Ok(pt)
    }

    pub(crate) async fn decrypt_value(
        &self,
        secret_id: Id,
        cipher: &[u8],
        seal_id: Id,
        key_id: Id,
    ) -> Result<SecretBytes, ClientError> {
        let (epoch, _dek) = self.dek_for_key(key_id).await?;
        let aad = ContextAad::secret_value(
            self.scope_id,
            self.vault_id,
            secret_id,
            seal_id,
            key_id,
            epoch,
        )?;
        let pt = self
            .open_cell(key_id, aad, cipher, &self.open_limits())
            .await?;
        match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::VALUE)? {
            Vgpm2Payload::Value(bytes) => Ok(bytes),
            _ => Err(ClientError::Store(StoreError::Corrupt)),
        }
    }

    pub(crate) async fn decrypt_notes(
        &self,
        secret_id: Id,
        cipher: &[u8],
        seal_id: Id,
        key_id: Id,
    ) -> Result<SecretText, ClientError> {
        let (epoch, _dek) = self.dek_for_key(key_id).await?;
        let aad = ContextAad::secret_notes(
            self.scope_id,
            self.vault_id,
            secret_id,
            seal_id,
            key_id,
            epoch,
        )?;
        let pt = self
            .open_cell(key_id, aad, cipher, &self.open_limits())
            .await?;
        match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::NOTES)? {
            Vgpm2Payload::Notes(text) => Ok(text),
            _ => Err(ClientError::Store(StoreError::Corrupt)),
        }
    }

    pub(crate) async fn decrypt_field_text(
        &self,
        secret_id: Id,
        field_id: Id,
        cipher: &[u8],
        seal_id: Id,
        key_id: Id,
    ) -> Result<SecretText, ClientError> {
        let (epoch, _dek) = self.dek_for_key(key_id).await?;
        let aad = ContextAad::secret_field(
            self.scope_id,
            self.vault_id,
            secret_id,
            field_id,
            seal_id,
            key_id,
            epoch,
        )?;
        let pt = self
            .open_cell(key_id, aad, cipher, &self.open_limits())
            .await?;
        match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::FIELD)? {
            Vgpm2Payload::Field(text) => Ok(text),
            _ => Err(ClientError::Store(StoreError::Corrupt)),
        }
    }

    pub(crate) async fn decrypt_attachment(
        &self,
        secret_id: Id,
        attachment_id: Id,
        cipher: &[u8],
        seal_id: Id,
        key_id: Id,
    ) -> Result<SecretBytes, ClientError> {
        let (epoch, _dek) = self.dek_for_key(key_id).await?;
        let aad = ContextAad::secret_attachment(
            self.scope_id,
            self.vault_id,
            secret_id,
            attachment_id,
            seal_id,
            key_id,
            epoch,
        )?;
        let limits = self.open_limits_attachment();
        self.open_cell(key_id, aad, cipher, &limits).await
    }

    pub(crate) async fn decrypt_cert(
        &self,
        cert_id: Id,
        cipher: &[u8],
        seal_id: Id,
        key_id: Id,
    ) -> Result<CertificateBody, ClientError> {
        let (epoch, _dek) = self.dek_for_key(key_id).await?;
        let aad = ContextAad::vault_cert(
            self.scope_id,
            self.vault_id,
            cert_id,
            seal_id,
            key_id,
            epoch,
        )?;
        let pt = self
            .open_cell(key_id, aad, cipher, &self.open_limits())
            .await?;
        match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::CERTIFICATE)? {
            Vgpm2Payload::Certificate(body) => Ok(body),
            _ => Err(ClientError::Store(StoreError::Corrupt)),
        }
    }

    pub(crate) async fn decrypt_key(
        &self,
        item_id: Id,
        cipher: &[u8],
        seal_id: Id,
        key_id: Id,
    ) -> Result<KeyBody, ClientError> {
        let (epoch, _dek) = self.dek_for_key(key_id).await?;
        let aad = ContextAad::vault_key(
            self.scope_id,
            self.vault_id,
            item_id,
            seal_id,
            key_id,
            epoch,
        )?;
        let pt = self
            .open_cell(key_id, aad, cipher, &self.open_limits())
            .await?;
        match Vgpm2Codec::decode_expected(pt.expose(), vgpm2_tag::KEY)? {
            Vgpm2Payload::Key(body) => Ok(body),
            _ => Err(ClientError::Store(StoreError::Corrupt)),
        }
    }

    /// Resolve a template by `(secret_type, revision)` from the store, falling
    /// back to the seeded built-ins.
    pub(crate) async fn template_for(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<vaelguard_core::SecretTemplateManifest, ClientError> {
        match self.store.get_template(secret_type, revision).await {
            Ok(t) => Ok(t),
            Err(StoreError::NotFound) => builtin_templates()
                .into_iter()
                .find(|t| t.secret_type == secret_type && t.revision == revision)
                .ok_or(ClientError::InvalidInput("unknown secret template")),
            Err(e) => Err(ClientError::Store(e)),
        }
    }

    pub(crate) async fn group_prefix_map(&self) -> Result<HashMap<Id, String>, ClientError> {
        let groups = self.store.list_groups(self.scope_id, self.vault_id).await?;
        Ok(groups
            .into_iter()
            .map(|g| (g.id, g.full_prefix.as_str().to_owned()))
            .collect())
    }

    pub(crate) fn secret_key_for(
        secret: &VaultSecret,
        prefixes: &HashMap<Id, String>,
    ) -> Option<vaelguard_core::SecretKey> {
        let prefix = secret.group_id.and_then(|gid| prefixes.get(&gid));
        let full = match prefix {
            Some(p) => format!("{p}/{}", secret.leaf_key.as_str()),
            None => secret.leaf_key.as_str().to_owned(),
        };
        vaelguard_core::SecretKey::parse(&full).ok()
    }

    pub(crate) async fn field_text(
        &self,
        secret_id: Id,
        field: &VaultSecretField,
    ) -> Result<SecretText, ClientError> {
        match field.storage {
            vaelguard_core::FieldStorage::Plain => Ok(SecretText::new(
                field.plain_value.clone().unwrap_or_default(),
            )),
            vaelguard_core::FieldStorage::Sealed => {
                let cipher = field.sealed_value.as_deref().ok_or(ClientError::NotFound)?;
                let seal_id = field.seal_id.ok_or(ClientError::NotFound)?;
                let key_id = field.key_id.ok_or(ClientError::NotFound)?;
                self.decrypt_field_text(secret_id, field.field_id, cipher, seal_id, key_id)
                    .await
            }
        }
    }
}

/// Generate a valid Litestream YAML configuration for continuous WAL replication.
///
/// # Errors
/// Returns [`ClientError::FipsDisallowed`] in FIPS mode, [`ClientError::InvalidInput`]
/// for invalid paths/URLs, or [`ClientError`] on container sniffing/I/O failure.
pub fn generate_litestream_config(
    db_path: &Path,
    replica_url: &str,
) -> Result<String, ClientError> {
    if (db_path.exists() || std::fs::symlink_metadata(db_path).is_ok())
        && sniff_container_format(db_path)? == DetectedContainer::Vgdb1
    {
        let hdr = crate::vgdb1_io::read_vgdb1_header_unverified(db_path)?;
        if hdr.fips_mode() {
            return Err(ClientError::FipsDisallowed(
                "litestream replication is disallowed on FIPS VGDB1 containers",
            ));
        }
    }
    let db_str = db_path
        .to_str()
        .ok_or(ClientError::InvalidInput("db_path must be valid UTF-8"))?;
    if db_str.is_empty()
        || db_str == ":memory:"
        || db_str
            .chars()
            .any(|c| c != '\\' && is_unsafe_yaml_scalar_char(c))
    {
        return Err(ClientError::InvalidInput("invalid db_path for litestream"));
    }
    if replica_url.is_empty() || replica_url.chars().any(is_unsafe_yaml_scalar_char) {
        return Err(ClientError::InvalidInput(
            "invalid replica_url for litestream",
        ));
    }
    let parsed = url::Url::parse(replica_url)
        .map_err(|_| ClientError::InvalidInput("replica_url must be a valid URL"))?;
    if !matches!(
        parsed.scheme(),
        "s3" | "gcs" | "abs" | "sftp" | "file" | "nats"
    ) {
        return Err(ClientError::InvalidInput(
            "unsupported replica_url scheme for litestream",
        ));
    }
    let path_yaml = serde_json::to_string(db_str)
        .map_err(|_| ClientError::InvalidInput("invalid db_path for litestream"))?
        .replace('$', "\\u0024");
    let url_yaml = serde_json::to_string(replica_url)
        .map_err(|_| ClientError::InvalidInput("invalid replica_url for litestream"))?
        .replace('$', "\\u0024");
    Ok(format!(
        "dbs:\n  - path: {path_yaml}\n    replicas:\n      - url: {url_yaml}\n"
    ))
}

fn is_unsafe_yaml_scalar_char(c: char) -> bool {
    c == '\\' || c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')
}
