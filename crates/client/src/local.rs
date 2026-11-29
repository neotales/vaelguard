//! Local single-user 1-file SQLite vault client with composite multi-factor unlock,
//! `VACUUM INTO` backups, and Litestream YAML generation.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest, Sha256};
use time::Duration;
use url::Url;
use vaelsguard_core::api::{
    CertMetaDto, CertMetaInputDto, CreateItemRequestDto, FolderDto, ItemDetailDto, ItemLinkDto,
    ItemPayloadDto, ItemSummaryDto, KeyMetaDto, KeyMetaInputDto, UpdateItemRequestDto,
};
use vaelsguard_core::{
    ActorKind, AgentCapability, AgentTokenConsumeRequest, AgentTokenConsumeResult,
    AttachmentMetaBody, AuditOutcome, CreateItemRequest, CustomField, EncryptionMode,
    FolderLabelBody, Id, ItemLinkKind, ItemMetadataBody, KeyBody, KeyBodyFormat, KeyBytes,
    KeyStatus, KeyVisibility, MAX_ATTACHMENT_BYTES, PasskeyBody, Payload, PayloadCodec,
    PrincipalKind, PutItemVersionRequest, SecretBytes, SecretText, SlotLayer, StoreError,
    StoreKind, Timestamp, Vault, VaultAgentPolicy, VaultAgentToken, VaultAttachment, VaultAudit,
    VaultAuditInput, VaultCertMeta, VaultFolder, VaultIcon, VaultItem, VaultItemKind,
    VaultItemLink, VaultItemVersion, VaultItemVersionMeta, VaultKeyMeta, VaultKeySlot, VaultKind,
    VaultLocalUnlockSlot, VaultOwnerKind, VaultPasskeyIndex, VaultPath, VaultSecretTag, VaultSlug,
    VaultStore, VgUri, WrappedDekBody, floor_micros, format_rfc3339_micros, parse_rfc3339_micros,
    validate_and_normalize_icon, validate_icon_id, validate_rp_id,
};
use vaelsguard_seal::{
    BreachResult, CipherId, ContextAad, FactorManifest, HeaderExt, KeyKind, KeyMaterial,
    LocalFactorInput, LocalPasswordParams, OpenLimits, SealConfig, TotpCode, VgEnvelope,
    YubiKeyResponse, combine_factors_and_seal_local_mk, compute_hotp, compute_totp,
    unlock_local_mk,
};
use vaelsguard_store_sqlite::{OpenOptions, SqliteVaultStore, open_with_options};
use zeroize::Zeroizing;

use crate::error::ClientError;
use crate::hibp;
use crate::uri_extract::extract_vg_field_from_payload;

/// Decrypted non-blob summary of an encrypted attachment (`vault_secret_files`).
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentMetaSummary {
    /// Attachment `UUIDv7` identifier.
    pub id: Id,
    /// Owning item ID.
    pub item_id: Id,
    /// Decrypted attachment filename (`SecretText`, redacted in `Debug`).
    pub filename: SecretText,
    /// Decrypted MIME content type.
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
            .field("item_id", &self.item_id)
            .field("filename", &"[redacted]")
            .field("content_type", &self.content_type)
            .field("byte_len", &self.byte_len)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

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

/// Local single-user 1-file SQLite vault client (`StoreKind::LocalSingleUser`).
pub struct LocalVaultClient {
    store: SqliteVaultStore,
    db_id: [u8; 16],
    slot_id: Id,
    local_tenant_id: Id,
    local_mk: Option<KeyBytes>,
}

impl fmt::Debug for LocalVaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalVaultClient")
            .field("slot_id", &self.slot_id)
            .field("local_tenant_id", &self.local_tenant_id)
            .field("is_locked", &self.local_mk.is_none())
            .finish_non_exhaustive()
    }
}

impl LocalVaultClient {
    /// Initialize a brand-new `local_single_user` SQLite vault database at `path` with an initial
    /// composite unlock slot (`1..=8` AND-combined factors).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if the database already has unlock slots,
    /// [`ClientError::Seal`] if factor validation/sealing fails, or [`ClientError`] on DB failure.
    pub async fn init(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        let slot_label = slot_label.trim();
        if slot_label.is_empty() || slot_label.len() > 128 {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }

        let mut mk_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *mk_raw).map_err(|_| ClientError::InvalidInput("rng failure"))?;
        let local_mk = KeyBytes::from_zeroizing(mk_raw);

        let slot_id = Id::now_v7();
        let db_id = *slot_id.as_bytes();
        let now = floor_micros(Timestamp::now_utc())?;

        // Seal local_mk BEFORE creating/opening the SQLite file so invalid factors/params
        // never leave an orphan .vgdb file on disk.
        let owned_factors = to_owned_factors(factors);
        let mk_for_seal = KeyBytes::new(*local_mk.expose());
        let (factor_manifest, wrapped_local_mk) = tokio::task::spawn_blocking(move || {
            let borrowed: Vec<LocalFactorInput<'_>> = owned_factors
                .iter()
                .map(OwnedLocalFactor::as_input)
                .collect();
            combine_factors_and_seal_local_mk(
                &db_id,
                slot_id,
                1,
                &mk_for_seal,
                &borrowed,
                password_params,
                CipherId::XChaCha20Poly1305,
            )
        })
        .await
        .map_err(|_| ClientError::Io("local mk seal task failed"))??;

        let existed_before =
            path_ref != Path::new(":memory:") && std::fs::symlink_metadata(path_ref).is_ok();

        let store = open_with_options(
            path_ref,
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed,
                ..OpenOptions::default()
            },
        )
        .await?;

        let init_res = async {
            if !store.list_local_unlock_slots().await?.is_empty() {
                return Err(ClientError::Conflict);
            }

            store
                .create_local_unlock_slot(&VaultLocalUnlockSlot {
                    id: slot_id,
                    slot_label: slot_label.to_owned(),
                    factor_manifest,
                    wrapped_local_mk,
                    status: KeyStatus::Active,
                    created_at: now,
                    updated_at: now,
                    revoked_at: None,
                    row_version: 1,
                })
                .await?;

            store
                .append_audit(VaultAuditInput {
                    id: Id::now_v7(),
                    tenant_id: Some(slot_id),
                    vault_id: None,
                    actor_kind: ActorKind::User,
                    actor_id: Some(slot_id),
                    token_id: None,
                    action: "local.init".to_owned(),
                    subject_kind: Some("local_unlock_slot".to_owned()),
                    subject_id: Some(slot_id),
                    outcome: AuditOutcome::Ok,
                    ip: None,
                    user_agent: None,
                    detail_code: None,
                    created_at: now,
                })
                .await?;
            Ok(())
        }
        .await;

        if let Err(err) = init_res {
            drop(store);
            if !existed_before && path_ref != Path::new(":memory:") {
                let _ = std::fs::remove_file(path_ref);
            }
            return Err(err);
        }

        Ok(Self {
            store,
            db_id,
            slot_id,
            local_tenant_id: slot_id,
            local_mk: Some(local_mk),
        })
    }

    /// Initialize a brand-new `.vgdb` database at `path` with an initial composite unlock slot
    /// AND automatically create the `"default"` personal vault so entries can be stored immediately.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the database already has unlock slots, sealing fails, or DB fails.
    pub async fn init_vgdb(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        let existed_before =
            path_ref != Path::new(":memory:") && std::fs::symlink_metadata(path_ref).is_ok();
        let client = Self::init(
            path_ref,
            slot_label,
            factors,
            password_params,
            litestream_managed,
        )
        .await?;
        if let Err(err) = client
            .create_vault("default", "Default", None, VaultKind::Personal)
            .await
        {
            drop(client);
            if !existed_before && path_ref != Path::new(":memory:") {
                let _ = std::fs::remove_file(path_ref);
            }
            return Err(err);
        }
        Ok(client)
    }

    /// Open and unlock an existing `local_single_user` SQLite database using `factors`.
    ///
    /// If `slot_id` is `None`, tries active slots whose manifest factor kinds match `factors`.
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] if no matching slot unlocks, or [`ClientError`] on DB error.
    pub async fn unlock(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        ensure_existing_regular_vgdb(path_ref)?;
        let store = open_with_options(
            path_ref,
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed,
                ..OpenOptions::default()
            },
        )
        .await?;

        let slots = store.list_local_unlock_slots().await?;
        let root_slot = slots
            .iter()
            .min_by_key(|s| (s.created_at, s.id))
            .ok_or(ClientError::NotFound)?;
        let db_id = *root_slot.id.as_bytes();
        let local_tenant_id = root_slot.id;
        let limits = OpenLimits::default();

        if let Some(target_id) = slot_id {
            let slot = slots
                .iter()
                .find(|s| s.id == target_id && s.status == KeyStatus::Active)
                .ok_or(ClientError::NotFound)?;
            let mk = unlock_slot_blocking(db_id, slot, factors, limits).await?;
            return Ok(Self {
                store,
                db_id,
                slot_id: slot.id,
                local_tenant_id,
                local_mk: Some(mk),
            });
        }

        for slot in &slots {
            if slot.status != KeyStatus::Active {
                continue;
            }
            let Ok(manifest) = FactorManifest::decode(&slot.factor_manifest, &limits) else {
                continue;
            };
            if manifest.descriptors.len() != factors.len()
                || !manifest
                    .descriptors
                    .iter()
                    .zip(factors.iter())
                    .all(|(d, f)| d.kind() == f.kind())
            {
                continue;
            }
            if let Ok(mk) = unlock_slot_blocking(db_id, slot, factors, limits).await {
                return Ok(Self {
                    store,
                    db_id,
                    slot_id: slot.id,
                    local_tenant_id,
                    local_mk: Some(mk),
                });
            }
        }

        Err(ClientError::AuthFailed)
    }

    /// Zeroize `local_mk` in memory; subsequent operations return [`ClientError::Locked`].
    pub fn lock(&mut self) {
        self.local_mk = None;
    }

    /// Returns `true` if `local_mk` has been zeroized via [`Self::lock`].
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.local_mk.is_none()
    }

    /// Borrow the underlying [`SqliteVaultStore`].
    #[must_use]
    pub const fn store(&self) -> &SqliteVaultStore {
        &self.store
    }

    /// Deterministic local tenant/owner UUID derived from the initial database unlock slot.
    #[must_use]
    pub const fn tenant_id(&self) -> Id {
        self.local_tenant_id
    }

    /// Active unlock slot UUID used to open this client.
    #[must_use]
    pub const fn active_slot_id(&self) -> Id {
        self.slot_id
    }

    /// Stable 16-byte database identifier bound into local unlock slots and keyring entries.
    #[must_use]
    pub const fn db_id(&self) -> &[u8; 16] {
        &self.db_id
    }

    pub(crate) fn require_mk(&self) -> Result<&KeyBytes, ClientError> {
        self.local_mk.as_ref().ok_or(ClientError::Locked)
    }

    /// Construct a [`LocalVaultClient`] from already-opened parts (used by provider-based unlock).
    pub(crate) const fn from_parts(
        store: SqliteVaultStore,
        db_id: [u8; 16],
        slot_id: Id,
        local_tenant_id: Id,
        local_mk: KeyBytes,
    ) -> Self {
        Self {
            store,
            db_id,
            slot_id,
            local_tenant_id,
            local_mk: Some(local_mk),
        }
    }

    /// Add an additional composite or recovery unlock slot (`vault_local_unlock_slot`).
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if locked, or [`ClientError`] on sealing/DB error.
    pub async fn add_unlock_slot(
        &self,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
    ) -> Result<VaultLocalUnlockSlot, ClientError> {
        let mk = self.require_mk()?;
        let label = slot_label.trim();
        if label.is_empty() || label.len() > 128 {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }
        let existing = self.store.list_local_unlock_slots().await?;
        let mut now = floor_micros(Timestamp::now_utc())?;
        if let Some(max_ts) = existing.iter().map(|s| s.created_at).max()
            && now <= max_ts
        {
            now = floor_micros(max_ts + Duration::microseconds(1))?;
        }
        let slot_id = Id::now_v7();
        let db_id = self.db_id;
        let owned_factors = to_owned_factors(factors);
        let mk_for_seal = KeyBytes::new(*mk.expose());
        let (factor_manifest, wrapped_local_mk) = tokio::task::spawn_blocking(move || {
            let borrowed: Vec<LocalFactorInput<'_>> = owned_factors
                .iter()
                .map(OwnedLocalFactor::as_input)
                .collect();
            combine_factors_and_seal_local_mk(
                &db_id,
                slot_id,
                1,
                &mk_for_seal,
                &borrowed,
                password_params,
                CipherId::XChaCha20Poly1305,
            )
        })
        .await
        .map_err(|_| ClientError::Io("local mk seal task failed"))??;
        let slot = VaultLocalUnlockSlot {
            id: slot_id,
            slot_label: label.to_owned(),
            factor_manifest,
            wrapped_local_mk,
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        self.store.create_local_unlock_slot(&slot).await?;
        Ok(slot)
    }

    /// List all local unlock slots (active and revoked).
    ///
    /// # Errors
    /// Returns [`ClientError::Store`] on DB error.
    pub async fn list_unlock_slots(&self) -> Result<Vec<VaultLocalUnlockSlot>, ClientError> {
        Ok(self.store.list_local_unlock_slots().await?)
    }

    /// Revoke a local unlock slot (enforcing the no-lockout guard against revoking the last active slot).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lockout refusal, conflict, or DB error.
    pub async fn revoke_unlock_slot(
        &self,
        slot_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        self.store
            .revoke_local_unlock_slot(slot_id, expected_row_version, now)
            .await?;
        Ok(())
    }

    /// Create a new local vault inside the single SQLite file.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, invalid input, duplicate slug, or DB failure.
    pub async fn create_vault(
        &self,
        slug: &str,
        name: &str,
        description: Option<&str>,
        vault_kind: VaultKind,
    ) -> Result<Vault, ClientError> {
        let mk = self.require_mk()?;
        let slug = VaultSlug::parse(slug)?;
        let name = name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(ClientError::InvalidInput("invalid vault name"));
        }
        if description.is_some_and(|d| d.len() > 512) {
            return Err(ClientError::InvalidInput("invalid vault description"));
        }

        let now = floor_micros(Timestamp::now_utc())?;
        let vault_id = Id::now_v7();
        let dek_id = Id::now_v7();
        let mut dek_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *dek_raw).map_err(|_| ClientError::InvalidInput("rng failure"))?;
        let dek = KeyBytes::from_zeroizing(dek_raw);

        let key_slot_id = Id::now_v7();
        let wrapped_body = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
            dek: KeyBytes::new(*dek.expose()),
        }))?;
        let slot_aad = ContextAad::key_slot(
            self.local_tenant_id,
            vault_id,
            SlotLayer::VaultDek,
            key_slot_id,
            dek_id,
            1,
            PrincipalKind::LocalMk,
            self.local_tenant_id,
            None,
        )?;
        let wrapped_dek = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(mk),
            &HeaderExt {
                kek_id: Some("local-mk-v1".to_owned()),
                dek_id: Some(dek_id),
                dek_epoch: Some(1),
                slot_id: Some(key_slot_id),
                ..HeaderExt::default()
            },
            &slot_aad,
            wrapped_body.expose(),
        )?;

        let slot = VaultKeySlot {
            id: key_slot_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            slot_layer: SlotLayer::VaultDek,
            dek_id,
            dek_epoch: 1,
            principal_kind: PrincipalKind::LocalMk,
            principal_id: self.local_tenant_id,
            recipient_key_id: None,
            wrapped_dek,
            status: KeyStatus::Active,
            expires_at: None,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };

        let vault = Vault {
            id: vault_id,
            tenant_id: self.local_tenant_id,
            vault_kind,
            owner_kind: VaultOwnerKind::User,
            owner_id: self.local_tenant_id,
            slug,
            name: name.to_owned(),
            description: description.map(str::to_owned),
            encryption_mode: EncryptionMode::ClientE2eeDouble,
            current_dek_id: dek_id,
            current_dek_epoch: 1,
            outer_dek_id: None,
            outer_dek_epoch: None,
            rekey_required: false,
            sync_seq: 0,
            min_sync_seq: 0,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
            updated_at: now,
            deleted_at: None,
            row_version: 1,
        };

        let audit = self.make_audit(
            Some(vault_id),
            "vault.create",
            Some("vault"),
            Some(vault_id),
            now,
        );
        self.store
            .create_vault(&vault, &[slot], Some(audit))
            .await?;
        Ok(vault)
    }

    /// List live local vaults.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked or on DB failure.
    pub async fn list_vaults(&self) -> Result<Vec<Vault>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self.store.list_vaults(self.local_tenant_id).await?)
    }

    /// Fetch a local vault by ID.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing, or on DB failure.
    pub async fn get_vault(&self, vault_id: Id) -> Result<Vault, ClientError> {
        let _ = self.require_mk()?;
        Ok(self.store.get_vault(self.local_tenant_id, vault_id).await?)
    }

    /// Fetch a live local vault by slug.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing, or on DB failure.
    pub async fn get_vault_by_slug(&self, slug: &str) -> Result<Vault, ClientError> {
        let _ = self.require_mk()?;
        let slug = VaultSlug::parse(slug)?;
        Ok(self
            .store
            .get_vault_by_slug(self.local_tenant_id, &slug)
            .await?)
    }

    pub(crate) async fn unwrap_vault_dek(
        &self,
        vault_id: Id,
        epoch: u32,
    ) -> Result<KeyBytes, ClientError> {
        let _ = self.require_mk()?;
        let slots = self
            .store
            .list_key_slots(self.local_tenant_id, vault_id)
            .await?;
        self.unwrap_vault_dek_from_slots(&slots, epoch)
    }

    pub(crate) fn unwrap_vault_dek_from_slots(
        &self,
        slots: &[VaultKeySlot],
        epoch: u32,
    ) -> Result<KeyBytes, ClientError> {
        let mk = self.require_mk()?;
        let slot = slots
            .iter()
            .find(|s| {
                s.slot_layer == SlotLayer::VaultDek
                    && s.principal_kind == PrincipalKind::LocalMk
                    && s.dek_epoch == epoch
                    && s.status != KeyStatus::Revoked
            })
            .ok_or(ClientError::NotFound)?;
        let aad = ContextAad::key_slot(
            slot.tenant_id,
            slot.vault_id,
            slot.slot_layer,
            slot.id,
            slot.dek_id,
            slot.dek_epoch,
            slot.principal_kind,
            slot.principal_id,
            slot.recipient_key_id,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(mk),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &slot.wrapped_dek,
        )?;
        match PayloadCodec::decode(pt.expose())? {
            Payload::WrappedDek(w) => Ok(w.dek),
            _ => Err(ClientError::Store(StoreError::Corrupt)),
        }
    }

    pub(crate) fn unwrap_vault_dek_cached<'c>(
        &self,
        slots: &[VaultKeySlot],
        cache: &'c mut HashMap<u32, KeyBytes>,
        epoch: u32,
    ) -> Result<&'c KeyBytes, ClientError> {
        match cache.entry(epoch) {
            std::collections::hash_map::Entry::Occupied(entry) => Ok(entry.into_mut()),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let dek = self.unwrap_vault_dek_from_slots(slots, epoch)?;
                Ok(entry.insert(dek))
            }
        }
    }

    /// Create an encrypted folder inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid input, or DB failure.
    pub async fn create_folder(
        &self,
        vault_id: Id,
        parent_id: Option<Id>,
        name: &str,
        icon: Option<&str>,
        notes: Option<&str>,
    ) -> Result<FolderDto, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let folder_id = Id::now_v7();
        let now = floor_micros(Timestamp::now_utc())?;

        let encoded = PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
            name: SecretText::new(name),
            icon: SecretText::new(icon.unwrap_or("")),
            notes: SecretText::new(notes.unwrap_or("")),
        }))?;
        let aad = ContextAad::folder_label(
            self.local_tenant_id,
            vault_id,
            folder_id,
            vault.current_dek_epoch,
            1,
        )?;
        let label_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &aad,
            encoded.expose(),
        )?;

        let folder = VaultFolder {
            id: folder_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            parent_id,
            icon_id: None,
            label_cipher,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_epoch: None,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            row_version: 1,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "folder.create",
            Some("folder"),
            Some(folder_id),
            now,
        );
        self.store.create_folder(&folder, Some(audit)).await?;
        Self::folder_to_dto(&folder, &dek)
    }

    /// List and decrypt folder labels in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_folders(
        &self,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<FolderDto>, ClientError> {
        let _ = self.require_mk()?;
        let folders = self
            .store
            .list_folders(self.local_tenant_id, vault_id, include_deleted)
            .await?;
        if folders.is_empty() {
            return Ok(Vec::new());
        }
        let slots = self
            .store
            .list_key_slots(self.local_tenant_id, vault_id)
            .await?;
        let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();
        let mut out = Vec::with_capacity(folders.len());
        for f in folders {
            let dek = self.unwrap_vault_dek_cached(&slots, &mut dek_cache, f.dek_epoch)?;
            out.push(Self::folder_to_dto(&f, dek)?);
        }
        Ok(out)
    }

    /// Soft-delete a folder in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn delete_folder(
        &self,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "folder.delete",
            Some("folder"),
            Some(folder_id),
            now,
        );
        Ok(self
            .store
            .trash_folder(
                self.local_tenant_id,
                vault_id,
                folder_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Create an encrypted item (any of the 5 kinds) inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation, encryption, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn create_item(
        &self,
        vault_id: Id,
        req: CreateItemRequestDto,
    ) -> Result<ItemSummaryDto, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let path = VaultPath::parse(&req.path)?;
        let expires_at = req
            .expires_at
            .as_deref()
            .map(parse_rfc3339_micros)
            .transpose()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let item_id = req.id.unwrap_or_else(Id::now_v7);
        let version_id = req.version_id.unwrap_or_else(Id::now_v7);

        let payload_dto = req
            .payload
            .ok_or(ClientError::InvalidInput("missing payload"))?;
        if payload_dto.item_kind() != req.item_kind {
            return Err(ClientError::InvalidInput("item_kind mismatch"));
        }
        let payload = payload_dto.into_payload()?;
        let encoded_payload = PayloadCodec::encode(&payload)?;

        let (key_meta, cert_meta) = build_local_aux_meta(
            self.local_tenant_id,
            vault_id,
            item_id,
            req.item_kind,
            &payload,
            req.key_meta.as_ref(),
            req.cert_meta.as_ref(),
            now,
            false,
        )?;

        let ver_aad = ContextAad::item_version(
            self.local_tenant_id,
            vault_id,
            req.item_kind,
            item_id,
            version_id,
            1,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::ItemMetadata(ItemMetadataBody {
            path: path.clone(),
            folder_id: req.folder_id,
            title: SecretText::new(req.title.as_deref().unwrap_or("")),
            tags: req.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(req.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::item_metadata(
            self.local_tenant_id,
            vault_id,
            req.folder_id,
            req.item_kind,
            item_id,
            vault.current_dek_epoch,
            1,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let item = VaultItem {
            id: item_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            folder_id: req.folder_id,
            item_kind: req.item_kind,
            path,
            title: None, // LocalSingleUser uses ClientE2eeDouble -> plaintext title column stays NULL.
            icon_id: None,
            metadata_cipher,
            current_version_id: Some(version_id),
            current_version_num: 1,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_epoch: None,
            disabled: req.disabled,
            expires_at,
            deleted_at: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(self.local_tenant_id),
            created_at: now,
            updated_at: now,
            row_version: 1,
        };
        let version = VaultItemVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            item_kind: req.item_kind,
            version_num: 1,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            ciphertext,
            field_manifest: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "item.create",
            Some("item"),
            Some(item_id),
            now,
        );

        self.store
            .create_item(CreateItemRequest {
                item: item.clone(),
                version,
                key_meta,
                cert_meta,
                login_index: Vec::new(),
                audit: Some(audit),
            })
            .await?;

        Self::item_to_summary(&item, &dek)
    }

    /// Update an item in a local vault (appends a new version and re-seals metadata).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, optimistic conflict, validation, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn update_item(
        &self,
        vault_id: Id,
        item_id: Id,
        req: UpdateItemRequestDto,
    ) -> Result<ItemSummaryDto, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let existing = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let new_path = VaultPath::parse(&req.path)?;
        let now = floor_micros(Timestamp::now_utc())?;
        if req.expected_row_version != existing.row_version {
            return Err(ClientError::Conflict);
        }
        let next_ver_num = existing
            .current_version_num
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let next_row_ver = existing
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let version_id = req.version_id.unwrap_or_else(Id::now_v7);

        let payload_dto = req
            .payload
            .ok_or(ClientError::InvalidInput("missing payload"))?;
        if payload_dto.item_kind() != existing.item_kind {
            return Err(ClientError::InvalidInput("item_kind mismatch"));
        }
        let payload = payload_dto.into_payload()?;
        let encoded_payload = PayloadCodec::encode(&payload)?;
        let (key_meta, cert_meta) = build_local_aux_meta(
            self.local_tenant_id,
            vault_id,
            item_id,
            existing.item_kind,
            &payload,
            req.key_meta.as_ref(),
            req.cert_meta.as_ref(),
            now,
            false,
        )?;

        let ver_aad = ContextAad::item_version(
            self.local_tenant_id,
            vault_id,
            existing.item_kind,
            item_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::ItemMetadata(ItemMetadataBody {
            path: new_path.clone(),
            folder_id: req.folder_id,
            title: SecretText::new(req.title.as_deref().unwrap_or("")),
            tags: req.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(req.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::item_metadata(
            self.local_tenant_id,
            vault_id,
            req.folder_id,
            existing.item_kind,
            item_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultItemVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            item_kind: existing.item_kind,
            version_num: next_ver_num,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            ciphertext,
            field_manifest: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "item.update",
            Some("item"),
            Some(item_id),
            now,
        );
        self.store
            .put_item_version(PutItemVersionRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                item_id,
                new_version,
                new_folder_id: req.folder_id,
                new_path,
                new_title: None,
                new_metadata_cipher: metadata_cipher,
                key_meta,
                cert_meta,
                login_index: Vec::new(),
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                expected_row_version: req.expected_row_version,
                now,
                audit: Some(audit),
            })
            .await?;

        let updated = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        Self::item_to_summary(&updated, &dek)
    }

    /// List item metadata in a local vault (decrypting `metadata_cipher` only, never secret payload).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_items(
        &self,
        vault_id: Id,
        kind: Option<VaultItemKind>,
        include_deleted: bool,
        query: Option<&str>,
    ) -> Result<Vec<ItemSummaryDto>, ClientError> {
        let _ = self.require_mk()?;
        let items = self
            .store
            .list_items(self.local_tenant_id, vault_id, include_deleted)
            .await?;
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut slots: Option<Vec<VaultKeySlot>> = None;
        let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();
        let q_lower = query.map(str::to_ascii_lowercase);
        let mut out = Vec::new();
        for item in items {
            if let Some(k) = kind
                && item.item_kind != k
            {
                continue;
            }
            let slots_ref = if let Some(s) = slots.as_deref() {
                s
            } else {
                let loaded = self
                    .store
                    .list_key_slots(self.local_tenant_id, vault_id)
                    .await?;
                slots.insert(loaded).as_slice()
            };
            let dek = self.unwrap_vault_dek_cached(slots_ref, &mut dek_cache, item.dek_epoch)?;
            let dto = Self::item_to_summary(&item, dek)?;
            if let Some(q) = &q_lower {
                let path_match = dto.path.to_ascii_lowercase().contains(q);
                let title_match = dto
                    .title
                    .as_deref()
                    .is_some_and(|t| t.to_ascii_lowercase().contains(q));
                if !path_match && !title_match {
                    continue;
                }
            }
            out.push(dto);
        }
        Ok(out)
    }

    /// Fetch item metadata + aux metadata + links (never secret payload).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing item, or DB failure.
    pub async fn get_item(&self, vault_id: Id, item_id: Id) -> Result<ItemDetailDto, ClientError> {
        let _ = self.require_mk()?;
        let item = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let summary = Self::item_to_summary(&item, &dek)?;

        let key_meta = if item.item_kind == VaultItemKind::Key {
            match self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, item_id)
                .await
            {
                Ok(km) => Some(KeyMetaDto {
                    key_usage: km.key_usage,
                    visibility: km.visibility,
                    algorithm: km.algorithm,
                    fingerprint: km.fingerprint,
                    public_blob: km.public_blob.map(vaelsguard_core::api::Base64Bytes),
                    comment: km.comment,
                    revoked_at: km.revoked_at.map(format_rfc3339_micros).transpose()?,
                    row_version: km.row_version,
                }),
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let cert_meta = if item.item_kind == VaultItemKind::Certificate {
            match self
                .store
                .read_cert_meta(self.local_tenant_id, vault_id, item_id)
                .await
            {
                Ok(cm) => Some(CertMetaDto {
                    encoding: cm.encoding,
                    fingerprint: cm.fingerprint,
                    subject: cm.subject,
                    issuer: cm.issuer,
                    serial: cm.serial,
                    not_before: format_rfc3339_micros(cm.not_before)?,
                    not_after: format_rfc3339_micros(cm.not_after)?,
                }),
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let links_raw = self
            .store
            .list_item_links(self.local_tenant_id, vault_id, item_id)
            .await?;
        let mut links = Vec::with_capacity(links_raw.len());
        for l in links_raw {
            links.push(ItemLinkDto {
                link_kind: l.link_kind,
                source_id: l.source_id,
                source_kind: l.source_kind,
                target_id: l.target_id,
                target_kind: l.target_kind,
                created_at: format_rfc3339_micros(l.created_at)?,
            });
        }

        Ok(ItemDetailDto {
            item: summary,
            field_manifest: None,
            key_meta,
            cert_meta,
            links,
        })
    }

    /// Decrypt and return an item's payload as an API DTO, appending a `vault_audit` `item.reveal` entry.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if the key is revoked, [`ClientError::Locked`] if
    /// locked, or [`ClientError`] on decryption/DB failure.
    pub async fn reveal_item(
        &self,
        vault_id: Id,
        item_id: Id,
        version_num: Option<u64>,
    ) -> Result<ItemPayloadDto, ClientError> {
        let payload = self
            .reveal_item_payload(vault_id, item_id, version_num)
            .await?;
        Ok(ItemPayloadDto::from_payload(payload)?)
    }

    /// Decrypt and return a domain [`Payload`] (supporting all 6 item kinds including `Passkey` and
    /// `CODEC_VERSION = 2` [`Payload::Extended`]), appending a `vault_audit` `item.reveal` entry.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if the key is revoked, [`ClientError::Locked`] if
    /// locked, or [`ClientError`] on decryption/DB failure.
    pub async fn reveal_item_payload(
        &self,
        vault_id: Id,
        item_id: Id,
        version_num: Option<u64>,
    ) -> Result<Payload, ClientError> {
        let payload = self
            .reveal_item_payload_raw(vault_id, item_id, version_num, true)
            .await?;
        let now = floor_micros(Timestamp::now_utc())?;
        self.store
            .append_audit(self.make_audit(
                Some(vault_id),
                "item.reveal",
                Some("item"),
                Some(item_id),
                now,
            ))
            .await?;
        Ok(payload)
    }

    /// Decrypt an item's [`Payload`] for an already-audited service-account / daemon operation.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if revoked, [`ClientError::Locked`] if locked, or
    /// [`ClientError`] on decryption/DB failure.
    pub async fn reveal_item_payload_for_agent(
        &self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Payload, ClientError> {
        self.reveal_item_payload_raw(vault_id, item_id, None, false)
            .await
    }

    pub(crate) async fn reveal_item_payload_raw(
        &self,
        vault_id: Id,
        item_id: Id,
        version_num: Option<u64>,
        audit_denied_on_revoked: bool,
    ) -> Result<Payload, ClientError> {
        let _ = self.require_mk()?;
        let version = match self
            .store
            .get_item_version(self.local_tenant_id, vault_id, item_id, version_num)
            .await
        {
            Ok(v) => v,
            Err(StoreError::Revoked) => {
                if audit_denied_on_revoked {
                    let now = floor_micros(Timestamp::now_utc())?;
                    self.store
                        .append_audit(VaultAuditInput {
                            id: Id::now_v7(),
                            tenant_id: Some(self.local_tenant_id),
                            vault_id: Some(vault_id),
                            actor_kind: ActorKind::User,
                            actor_id: Some(self.local_tenant_id),
                            token_id: None,
                            action: "item.reveal".to_owned(),
                            subject_kind: Some("item".to_owned()),
                            subject_id: Some(item_id),
                            outcome: AuditOutcome::Denied,
                            ip: None,
                            user_agent: None,
                            detail_code: Some("key_revoked".to_owned()),
                            created_at: now,
                        })
                        .await?;
                }
                return Err(ClientError::KeyRevoked);
            }
            Err(e) => return Err(e.into()),
        };

        let dek = self.unwrap_vault_dek(vault_id, version.dek_epoch).await?;
        let aad = ContextAad::item_version(
            version.tenant_id,
            version.vault_id,
            version.item_kind,
            version.item_id,
            version.id,
            version.version_num,
            version.dek_id,
            version.dek_epoch,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &version.ciphertext,
        )?;
        Ok(PayloadCodec::decode_for_item_kind(
            pt.expose(),
            version.item_kind,
        )?)
    }

    /// List version metadata history for a local item.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_item_versions(
        &self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Vec<VaultItemVersionMeta>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_item_versions(self.local_tenant_id, vault_id, item_id)
            .await?)
    }

    /// Soft-delete (Trash) a local item.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn trash_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.trash",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .trash_item(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Restore a trashed local item.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn restore_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.restore",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .restore_item(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Hard-purge a local item and its ciphertext versions.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, link conflict, or DB failure.
    pub async fn purge_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.purge",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .purge_item(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Revoke a `Key` item inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn revoke_key_item(
        &self,
        vault_id: Id,
        item_id: Id,
        expected_key_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "key.revoke",
            Some("key"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .revoke_key(
                self.local_tenant_id,
                vault_id,
                item_id,
                expected_key_row_version,
                ActorKind::User,
                Some(self.local_tenant_id),
                now,
                Some(audit),
            )
            .await?)
    }

    /// Create a directional link between two items in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, kind mismatch, or DB failure.
    pub async fn create_link(
        &self,
        vault_id: Id,
        link_kind: ItemLinkKind,
        source_id: Id,
        source_kind: VaultItemKind,
        target_id: Id,
        target_kind: VaultItemKind,
    ) -> Result<VaultItemLink, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let link = VaultItemLink {
            tenant_id: self.local_tenant_id,
            vault_id,
            link_kind,
            source_id,
            source_kind,
            target_id,
            target_kind,
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "link.create",
            Some("item"),
            Some(source_id),
            now,
        );
        self.store.create_item_link(&link, Some(audit)).await?;
        Ok(link)
    }

    /// Delete an item link in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing link, or DB failure.
    pub async fn delete_link(
        &self,
        vault_id: Id,
        link_kind: ItemLinkKind,
        source_id: Id,
        target_id: Id,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "link.delete",
            Some("item"),
            Some(source_id),
            now,
        );
        Ok(self
            .store
            .delete_item_link(
                self.local_tenant_id,
                vault_id,
                link_kind,
                source_id,
                target_id,
                now,
                Some(audit),
            )
            .await?)
    }

    /// List links in a local vault (optionally filtered to `item_id`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_links(
        &self,
        vault_id: Id,
        item_id: Option<Id>,
    ) -> Result<Vec<VaultItemLink>, ClientError> {
        let _ = self.require_mk()?;
        match item_id {
            Some(id) => Ok(self
                .store
                .list_item_links(self.local_tenant_id, vault_id, id)
                .await?),
            None => Ok(self
                .store
                .list_vault_links(self.local_tenant_id, vault_id)
                .await?),
        }
    }

    /// List local tamper-evident audit chain entries.
    ///
    /// # Errors
    /// Returns [`ClientError`] on DB failure.
    pub async fn list_audit(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<VaultAudit>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_audit(self.local_tenant_id, None, after_seq, limit)
            .await?)
    }

    /// Resolve a `vg://<vault-slug>/<kind>/<path>[#<field>]` URI against the local database.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing, disabled, revoked, or `#field` not found.
    pub async fn resolve_vg_uri(&self, uri: &VgUri) -> Result<SecretBytes, ClientError> {
        let _ = self.require_mk()?;
        let vault = self.get_vault_by_slug(uri.vault_slug.as_str()).await?;
        let item = self
            .store
            .get_item_by_path(self.local_tenant_id, vault.id, uri.kind, &uri.path)
            .await?;
        if item.disabled {
            return Err(ClientError::Forbidden);
        }
        if let Some(exp) = item.expires_at {
            let now = floor_micros(Timestamp::now_utc())?;
            if exp <= now {
                return Err(ClientError::Forbidden);
            }
        }
        let payload = self.reveal_item_payload(vault.id, item.id, None).await?;
        extract_vg_field_from_payload(payload, uri.field.as_deref())
    }

    /// Create a crash-safe single-file SQLite backup via `VACUUM INTO`, integrity check, and atomic rename.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, invalid path, or backup fails.
    pub async fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        self.store.backup_to(dest_path.as_ref()).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Rich L2 Local Operations: Groups, Tags, Icons, Attachments, Custom Fields,
    // Passkeys, OTP, Breach Check, and Agent Policies / vgc_* Tokens
    // -------------------------------------------------------------------------

    /// Create an encrypted nested group (folder) inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid input, or DB failure.
    pub async fn create_group(
        &self,
        vault_id: Id,
        parent_id: Option<Id>,
        name: &str,
        icon: Option<&str>,
        notes: Option<&str>,
    ) -> Result<FolderDto, ClientError> {
        self.create_folder(vault_id, parent_id, name, icon, notes)
            .await
    }

    /// List encrypted groups (folders) in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_groups(
        &self,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<FolderDto>, ClientError> {
        self.list_folders(vault_id, include_deleted).await
    }

    /// Move a group (folder) to a new parent, preserving its decrypted label and re-sealing AAD
    /// for `row_version + 1`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, cycle/depth violation, conflict, or DB failure.
    pub async fn move_group(
        &self,
        vault_id: Id,
        folder_id: Id,
        new_parent_id: Option<Id>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let folder = self
            .store
            .get_folder(self.local_tenant_id, vault_id, folder_id)
            .await?;
        if folder.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let next_row_ver = folder
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let dek = self.unwrap_vault_dek(vault_id, folder.dek_epoch).await?;
        let old_aad = ContextAad::folder_label(
            folder.tenant_id,
            folder.vault_id,
            folder.id,
            folder.dek_epoch,
            folder.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &old_aad,
            &folder.label_cipher,
        )?;
        let new_aad = ContextAad::folder_label(
            folder.tenant_id,
            folder.vault_id,
            folder.id,
            folder.dek_epoch,
            next_row_ver,
        )?;
        let new_label_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &new_aad,
            pt.expose(),
        )?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "folder.move",
            Some("folder"),
            Some(folder_id),
            now,
        );
        Ok(self
            .store
            .move_folder(
                self.local_tenant_id,
                vault_id,
                folder_id,
                new_parent_id,
                &new_label_cipher,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Soft-delete (trash) a group (folder).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, non-empty folder conflict, or DB failure.
    pub async fn trash_group(
        &self,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        self.delete_folder(vault_id, folder_id, expected_row_version)
            .await
    }

    /// Set or clear a group's icon (`vault_folder.icon_id`), re-sealing `label_cipher` for `row_version + 1`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon ID, conflict, or DB failure.
    pub async fn set_group_icon(
        &self,
        vault_id: Id,
        folder_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        if let Some(id_str) = icon_id {
            validate_icon_id(id_str)?;
        }
        let folder = self
            .store
            .get_folder(self.local_tenant_id, vault_id, folder_id)
            .await?;
        if folder.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let next_row_ver = folder
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let dek = self.unwrap_vault_dek(vault_id, folder.dek_epoch).await?;
        let old_aad = ContextAad::folder_label(
            folder.tenant_id,
            folder.vault_id,
            folder.id,
            folder.dek_epoch,
            folder.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &old_aad,
            &folder.label_cipher,
        )?;
        let new_aad = ContextAad::folder_label(
            folder.tenant_id,
            folder.vault_id,
            folder.id,
            folder.dek_epoch,
            next_row_ver,
        )?;
        let new_label_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &new_aad,
            pt.expose(),
        )?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "folder.icon",
            Some("folder"),
            Some(folder_id),
            now,
        );
        Ok(self
            .store
            .set_folder_icon(
                self.local_tenant_id,
                vault_id,
                folder_id,
                icon_id,
                &new_label_cipher,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Replace all KV/plain tags (`<= 32`) on an item (`vault_secret_tags`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation failure, or DB failure.
    pub async fn set_item_tags(
        &self,
        vault_id: Id,
        item_id: Id,
        tags: &[(&str, Option<&str>)],
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let mut rows = Vec::with_capacity(tags.len());
        for &(k, v) in tags {
            let tag = VaultSecretTag {
                tenant_id: self.local_tenant_id,
                vault_id,
                item_id,
                tag_key: k.to_owned(),
                tag_value: v.map(str::to_owned),
                created_at: now,
            };
            tag.validate()?;
            rows.push(tag);
        }
        Ok(self
            .store
            .set_item_tags(self.local_tenant_id, vault_id, item_id, &rows, now)
            .await?)
    }

    /// List KV/plain tags for an item (`vault_secret_tags`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_item_tags(
        &self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Vec<VaultSecretTag>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_item_tags(self.local_tenant_id, vault_id, item_id)
            .await?)
    }

    /// Find live item IDs matching `(tag_key, optional tag_value)`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid tag syntax, or DB failure.
    pub async fn find_item_ids_by_tag(
        &self,
        vault_id: Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<Id>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .find_item_ids_by_tag(self.local_tenant_id, vault_id, tag_key, tag_value)
            .await?)
    }

    /// Validate, normalize (to stripped RGBA8 PNG `<= 128 KiB`, `<= 256x256`), and store a custom icon
    /// (`vault_icons`), deduplicating by SHA-256 within the vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, image validation failure, or DB failure.
    pub async fn upsert_custom_icon(
        &self,
        vault_id: Id,
        slug: Option<&str>,
        raw_image_bytes: &[u8],
    ) -> Result<VaultIcon, ClientError> {
        let _ = self.require_mk()?;
        let parsed_slug = slug.map(VaultSlug::parse).transpose()?;
        let normalized = validate_and_normalize_icon(raw_image_bytes)
            .map_err(|_| ClientError::InvalidInput("invalid or oversized custom icon image"))?;
        let existing = self
            .store
            .list_icons(self.local_tenant_id, vault_id)
            .await?;
        if let Some(found) = existing
            .into_iter()
            .find(|ic| ic.sha256 == Some(normalized.sha256))
        {
            return Ok(found);
        }
        let now = floor_micros(Timestamp::now_utc())?;
        let icon = VaultIcon::custom_png(
            Id::now_v7(),
            self.local_tenant_id,
            vault_id,
            parsed_slug,
            normalized,
            now,
        );
        self.store.upsert_icon(&icon).await?;
        Ok(icon)
    }

    /// List all icons registered in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_icons(&self, vault_id: Id) -> Result<Vec<VaultIcon>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_icons(self.local_tenant_id, vault_id)
            .await?)
    }

    /// Delete an unused icon from a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, icon-in-use conflict, missing icon, or DB failure.
    pub async fn delete_icon(&self, vault_id: Id, icon_id: &str) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        self.store
            .delete_icon(self.local_tenant_id, vault_id, icon_id)
            .await?;
        Ok(())
    }

    /// Set or clear an item's `icon_id`, re-sealing `metadata_cipher` for `row_version + 1`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon ID, conflict, or DB failure.
    pub async fn set_item_icon(
        &self,
        vault_id: Id,
        item_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        if let Some(id_str) = icon_id {
            validate_icon_id(id_str)?;
        }
        let item = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        if item.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let next_row_ver = item
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let old_aad = ContextAad::item_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.item_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &old_aad,
            &item.metadata_cipher,
        )?;
        let new_aad = ContextAad::item_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.item_kind,
            item.id,
            item.dek_epoch,
            next_row_ver,
        )?;
        let new_metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &new_aad,
            pt.expose(),
        )?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.icon",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .set_item_icon(
                self.local_tenant_id,
                vault_id,
                item_id,
                icon_id,
                &new_metadata_cipher,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Seal and store an encrypted attachment (`<= 16 MiB`) on an item using
    /// [`SealConfig::attachment_default`] and [`ContextAad::attachment`] / [`ContextAad::attachment_meta`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, oversized payload, unsafe filename, or DB failure.
    pub async fn put_attachment(
        &self,
        vault_id: Id,
        item_id: Id,
        filename: &str,
        content_type: &str,
        plaintext: &SecretBytes,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let _ = self.require_mk()?;
        let byte_len = u64::try_from(plaintext.len())
            .map_err(|_| ClientError::InvalidInput("attachment size overflow"))?;
        if byte_len > MAX_ATTACHMENT_BYTES {
            return Err(ClientError::InvalidInput("attachment exceeds 16 MiB limit"));
        }
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let attachment_id = Id::now_v7();
        let now = floor_micros(Timestamp::now_utc())?;
        let sha256: [u8; 32] = Sha256::digest(plaintext.expose()).into();

        let meta_body = AttachmentMetaBody {
            filename: SecretText::new(filename),
            content_type: content_type.to_owned(),
            byte_len,
            sha256,
        };
        let encoded_meta = PayloadCodec::encode(&Payload::AttachmentMeta(meta_body))?;
        let meta_aad = ContextAad::attachment_meta(
            self.local_tenant_id,
            vault_id,
            item_id,
            attachment_id,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let meta_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let data_aad = ContextAad::attachment(
            self.local_tenant_id,
            vault_id,
            item_id,
            attachment_id,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::attachment_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &data_aad,
            plaintext.expose(),
        )?;

        let meta_row = vaelsguard_core::VaultAttachmentMeta {
            id: attachment_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            meta_cipher,
            plaintext_size: byte_len,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "attachment.put",
            Some("attachment"),
            Some(attachment_id),
            now,
        );
        self.store
            .put_attachment(
                &VaultAttachment {
                    meta: meta_row,
                    ciphertext,
                },
                Some(audit),
            )
            .await?;

        Ok(AttachmentMetaSummary {
            id: attachment_id,
            item_id,
            filename: SecretText::new(filename),
            content_type: content_type.to_owned(),
            byte_len,
            sha256,
            created_at: now,
        })
    }

    /// List and decrypt attachment metadata for `item_id` (without loading attachment ciphertexts).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_attachment_meta(
        &self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Vec<AttachmentMetaSummary>, ClientError> {
        let _ = self.require_mk()?;
        let metas = self
            .store
            .list_attachment_meta(self.local_tenant_id, vault_id, item_id)
            .await?;
        let mut out = Vec::with_capacity(metas.len());
        for m in metas {
            let dek = self.unwrap_vault_dek(vault_id, m.dek_epoch).await?;
            out.push(Self::decrypt_attachment_meta(&m, &dek)?);
        }
        Ok(out)
    }

    /// Fetch and decrypt a full attachment (`<= 16 MiB`) using [`OpenLimits::for_attachment`] into [`SecretBytes`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, SHA-256 mismatch, or DB failure.
    pub async fn get_attachment(
        &self,
        vault_id: Id,
        attachment_id: Id,
    ) -> Result<(AttachmentMetaSummary, SecretBytes), ClientError> {
        let _ = self.require_mk()?;
        let att = self
            .store
            .get_attachment(self.local_tenant_id, vault_id, attachment_id)
            .await?;
        let dek = self.unwrap_vault_dek(vault_id, att.meta.dek_epoch).await?;
        let summary = Self::decrypt_attachment_meta(&att.meta, &dek)?;
        let data_aad = ContextAad::attachment(
            att.meta.tenant_id,
            att.meta.vault_id,
            att.meta.item_id,
            att.meta.id,
            att.meta.dek_id,
            att.meta.dek_epoch,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::for_attachment(),
            &data_aad,
            &att.ciphertext,
        )?;
        let actual_sha: [u8; 32] = Sha256::digest(pt.expose()).into();
        if actual_sha != summary.sha256 {
            return Err(ClientError::Store(StoreError::Corrupt));
        }
        Ok((summary, pt))
    }

    /// Permanently delete an encrypted attachment.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing attachment, or DB failure.
    pub async fn delete_attachment(
        &self,
        vault_id: Id,
        attachment_id: Id,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "attachment.delete",
            Some("attachment"),
            Some(attachment_id),
            now,
        );
        Ok(self
            .store
            .delete_attachment(
                self.local_tenant_id,
                vault_id,
                attachment_id,
                now,
                Some(audit),
            )
            .await?)
    }

    fn decrypt_attachment_meta(
        m: &vaelsguard_core::VaultAttachmentMeta,
        dek: &KeyBytes,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let aad = ContextAad::attachment_meta(
            m.tenant_id,
            m.vault_id,
            m.item_id,
            m.id,
            m.dek_id,
            m.dek_epoch,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &m.meta_cipher,
        )?;
        let Payload::AttachmentMeta(body) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        Ok(AttachmentMetaSummary {
            id: m.id,
            item_id: m.item_id,
            filename: body.filename,
            content_type: body.content_type,
            byte_len: body.byte_len,
            sha256: body.sha256,
            created_at: m.created_at,
        })
    }

    /// Create an item directly from a domain [`Payload`] (supporting all 6 item kinds including
    /// [`VaultItemKind::Passkey`] and `CODEC_VERSION = 2` [`Payload::Extended`]).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, codec/validation failure, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_item_payload(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        summary: Option<&str>,
        icon_id: Option<&str>,
        disabled: bool,
        expires_at: Option<Timestamp>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
    ) -> Result<VaultItem, ClientError> {
        let tag_refs: Vec<&str> = tags.iter().map(String::as_str).collect();
        self.create_item_payload_with_revoked_at(
            vault_id,
            folder_id,
            path,
            title,
            &tag_refs,
            summary,
            icon_id,
            disabled,
            expires_at,
            payload,
            key_meta_in,
            cert_meta_in,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn create_item_payload_with_revoked_at(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: &[&str],
        summary: Option<&str>,
        icon_id: Option<&str>,
        disabled: bool,
        expires_at: Option<Timestamp>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
        key_revoked_at: Option<Timestamp>,
    ) -> Result<VaultItem, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let item_kind = item_kind_for_payload(&payload)?;
        let parsed_path = VaultPath::parse(path)?;
        if let Some(ic) = icon_id {
            validate_icon_id(ic)?;
        }
        let now = floor_micros(Timestamp::now_utc())?;
        let item_id = Id::now_v7();
        let version_id = Id::now_v7();

        let encoded_payload = PayloadCodec::encode(&payload)?;
        let (mut key_meta, cert_meta) = build_local_aux_meta(
            self.local_tenant_id,
            vault_id,
            item_id,
            item_kind,
            &payload,
            key_meta_in,
            cert_meta_in,
            now,
            key_revoked_at.is_some(),
        )?;
        if let (Some(rev), Some(km)) = (key_revoked_at, &mut key_meta) {
            km.revoked_at = Some(rev);
        }

        let ver_aad = ContextAad::item_version(
            self.local_tenant_id,
            vault_id,
            item_kind,
            item_id,
            version_id,
            1,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::ItemMetadata(ItemMetadataBody {
            path: parsed_path.clone(),
            folder_id,
            title: SecretText::new(title.unwrap_or("")),
            tags: tags.iter().copied().map(SecretText::new).collect(),
            summary: SecretText::new(summary.unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::item_metadata(
            self.local_tenant_id,
            vault_id,
            folder_id,
            item_kind,
            item_id,
            vault.current_dek_epoch,
            1,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let item = VaultItem {
            id: item_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            folder_id,
            item_kind,
            path: parsed_path,
            title: None,
            icon_id: icon_id.map(str::to_owned),
            metadata_cipher,
            current_version_id: Some(version_id),
            current_version_num: 1,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_epoch: None,
            disabled,
            expires_at,
            deleted_at: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(self.local_tenant_id),
            created_at: now,
            updated_at: now,
            row_version: 1,
        };
        let version = VaultItemVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            item_kind,
            version_num: 1,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            ciphertext,
            field_manifest: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "item.create",
            Some("item"),
            Some(item_id),
            now,
        );
        self.store
            .create_item(CreateItemRequest {
                item: item.clone(),
                version,
                key_meta,
                cert_meta,
                login_index: Vec::new(),
                audit: Some(audit),
            })
            .await?;

        if let Payload::Passkey(ref pk) = payload {
            let pk_idx = build_passkey_index(
                &dek,
                self.local_tenant_id,
                vault_id,
                item_id,
                vault.current_dek_epoch,
                pk,
            )?;
            self.store.upsert_passkey_index(&pk_idx).await?;
        }

        Ok(item)
    }

    /// Update an item directly with a domain [`Payload`] (supporting all 6 item kinds and
    /// `CODEC_VERSION = 2` [`Payload::Extended`]).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, optimistic conflict, codec error, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_item_payload(
        &self,
        vault_id: Id,
        item_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        summary: Option<&str>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
        expected_row_version: u64,
    ) -> Result<VaultItem, ClientError> {
        let tag_refs: Vec<&str> = tags.iter().map(String::as_str).collect();
        self.update_item_payload_with_tags(
            vault_id,
            item_id,
            folder_id,
            path,
            title,
            &tag_refs,
            summary,
            payload,
            key_meta_in,
            cert_meta_in,
            expected_row_version,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn update_item_payload_with_tags(
        &self,
        vault_id: Id,
        item_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: &[&str],
        summary: Option<&str>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
        expected_row_version: u64,
    ) -> Result<VaultItem, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let existing = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        if existing.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        if item_kind_for_payload(&payload)? != existing.item_kind {
            return Err(ClientError::InvalidInput("item_kind mismatch"));
        }
        let new_path = VaultPath::parse(path)?;
        let next_ver_num = existing
            .current_version_num
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let next_row_ver = existing
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let version_id = Id::now_v7();

        let encoded_payload = PayloadCodec::encode(&payload)?;
        let (key_meta, cert_meta) = build_local_aux_meta(
            self.local_tenant_id,
            vault_id,
            item_id,
            existing.item_kind,
            &payload,
            key_meta_in,
            cert_meta_in,
            now,
            false,
        )?;

        let ver_aad = ContextAad::item_version(
            self.local_tenant_id,
            vault_id,
            existing.item_kind,
            item_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::ItemMetadata(ItemMetadataBody {
            path: new_path.clone(),
            folder_id,
            title: SecretText::new(title.unwrap_or("")),
            tags: tags.iter().copied().map(SecretText::new).collect(),
            summary: SecretText::new(summary.unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::item_metadata(
            self.local_tenant_id,
            vault_id,
            folder_id,
            existing.item_kind,
            item_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultItemVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            item_kind: existing.item_kind,
            version_num: next_ver_num,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            ciphertext,
            field_manifest: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "item.update",
            Some("item"),
            Some(item_id),
            now,
        );
        self.store
            .put_item_version(PutItemVersionRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                item_id,
                new_version,
                new_folder_id: folder_id,
                new_path,
                new_title: None,
                new_metadata_cipher: metadata_cipher,
                key_meta,
                cert_meta,
                login_index: Vec::new(),
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                expected_row_version,
                now,
                audit: Some(audit),
            })
            .await?;

        if let Payload::Passkey(ref pk) = payload {
            let pk_idx = build_passkey_index(
                &dek,
                self.local_tenant_id,
                vault_id,
                item_id,
                vault.current_dek_epoch,
                pk,
            )?;
            self.store.upsert_passkey_index(&pk_idx).await?;
        }

        Ok(self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?)
    }

    /// Replace encrypted `custom_fields` on any entry type (`Secret`/`Certificate`/`Key` via
    /// `CODEC_VERSION = 2` [`Payload::Extended`], or `Login`/`Note`/`Passkey` natively).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, codec limit violation, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn set_item_custom_fields(
        &self,
        vault_id: Id,
        item_id: Id,
        custom_fields: Vec<CustomField>,
        expected_row_version: u64,
    ) -> Result<VaultItem, ClientError> {
        let _ = self.require_mk()?;
        let item = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        if item.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let summary = Self::item_to_summary(&item, &dek)?;
        let current = self
            .reveal_item_payload_raw(vault_id, item_id, None, true)
            .await?;

        let updated_payload = match current {
            Payload::Login(mut l) => {
                l.custom_fields = custom_fields;
                Payload::Login(l)
            }
            Payload::Note(mut n) => {
                n.custom_fields = custom_fields;
                Payload::Note(n)
            }
            Payload::Passkey(mut p) => {
                p.custom_fields = custom_fields;
                Payload::Passkey(p)
            }
            Payload::Extended {
                inner,
                custom_fields: _,
                hotp,
            } => match *inner {
                Payload::Login(mut l) => {
                    l.custom_fields = custom_fields;
                    let inner_login = Payload::Login(l);
                    if let Some(h) = hotp {
                        Payload::Extended {
                            inner: Box::new(inner_login),
                            custom_fields: Vec::new(),
                            hotp: Some(h),
                        }
                    } else {
                        inner_login
                    }
                }
                other @ (Payload::Secret(_) | Payload::Certificate(_) | Payload::Key(_)) => {
                    if custom_fields.is_empty() {
                        other
                    } else {
                        Payload::Extended {
                            inner: Box::new(other),
                            custom_fields,
                            hotp: None,
                        }
                    }
                }
                _ => return Err(ClientError::Decode),
            },
            other @ (Payload::Secret(_) | Payload::Certificate(_) | Payload::Key(_)) => {
                if custom_fields.is_empty() {
                    other
                } else {
                    Payload::Extended {
                        inner: Box::new(other),
                        custom_fields,
                        hotp: None,
                    }
                }
            }
            _ => return Err(ClientError::Decode),
        };

        let key_meta_in = if item.item_kind == VaultItemKind::Key {
            let km = self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, item_id)
                .await?;
            Some(KeyMetaInputDto {
                key_usage: km.key_usage,
                visibility: km.visibility,
                algorithm: km.algorithm,
                fingerprint: km.fingerprint,
                public_blob: km.public_blob.map(vaelsguard_core::api::Base64Bytes),
                comment: km.comment,
            })
        } else {
            None
        };
        let cert_meta_in = if item.item_kind == VaultItemKind::Certificate {
            let cm = self
                .store
                .read_cert_meta(self.local_tenant_id, vault_id, item_id)
                .await?;
            Some(CertMetaInputDto {
                encoding: Some(cm.encoding),
                fingerprint: Some(cm.fingerprint),
                subject: cm.subject,
                issuer: cm.issuer,
                serial: cm.serial,
                not_before: format_rfc3339_micros(cm.not_before)?,
                not_after: format_rfc3339_micros(cm.not_after)?,
            })
        } else {
            None
        };

        self.update_item_payload(
            vault_id,
            item_id,
            item.folder_id,
            &summary.path,
            summary.title.as_deref(),
            summary.tags,
            summary.summary.as_deref(),
            updated_payload,
            key_meta_in.as_ref(),
            cert_meta_in.as_ref(),
            expected_row_version,
        )
        .await
    }

    /// Read encrypted `custom_fields` from any entry type (`Secret`, `Login`, `Certificate`,
    /// `Key`, `Note`, or `Passkey`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, key revocation, decryption, or DB failure.
    pub async fn get_item_custom_fields(
        &self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<Vec<CustomField>, ClientError> {
        let payload = self.reveal_item_payload(vault_id, item_id, None).await?;
        Ok(match payload {
            Payload::Login(l) => l.custom_fields,
            Payload::Note(n) => n.custom_fields,
            Payload::Passkey(p) => p.custom_fields,
            Payload::Extended {
                inner,
                custom_fields,
                ..
            } => match *inner {
                Payload::Login(l) => l.custom_fields,
                _ => custom_fields,
            },
            _ => Vec::new(),
        })
    }

    /// Update an item's `disabled` flag and `expires_at` timestamp, re-sealing `metadata_cipher`
    /// for `row_version + 1`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn set_item_status(
        &self,
        vault_id: Id,
        item_id: Id,
        disabled: bool,
        expires_at: Option<Timestamp>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let item = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        if item.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let next_row_ver = item
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let old_aad = ContextAad::item_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.item_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &old_aad,
            &item.metadata_cipher,
        )?;
        let new_aad = ContextAad::item_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.item_kind,
            item.id,
            item.dek_epoch,
            next_row_ver,
        )?;
        let new_metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &new_aad,
            pt.expose(),
        )?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.status",
            Some("item"),
            Some(item_id),
            now,
        );
        Ok(self
            .store
            .set_item_status(
                self.local_tenant_id,
                vault_id,
                item_id,
                disabled,
                expires_at,
                &new_metadata_cipher,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Create a WebAuthn/FIDO2 passkey item (`VaultItemKind::Passkey`) and populate `vault_passkey_index`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, key/RP validation failure, or DB failure.
    pub async fn create_passkey(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        body: PasskeyBody,
    ) -> Result<VaultItem, ClientError> {
        self.create_item_payload(
            vault_id,
            folder_id,
            path,
            title,
            Vec::new(),
            None,
            None,
            false,
            None,
            Payload::Passkey(body),
            None,
            None,
        )
        .await
    }

    /// Lookup active, non-disabled, non-expired passkeys matching `rp_id` via `vault_passkey_index`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid `rp_id`, or DB failure.
    pub async fn list_passkeys_by_rp(
        &self,
        vault_id: Id,
        rp_id: &str,
    ) -> Result<Vec<VaultItem>, ClientError> {
        let _ = self.require_mk()?;
        validate_rp_id(rp_id).map_err(|_| ClientError::InvalidInput("invalid rp_id"))?;
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let rp_id_hmac = compute_passkey_blind_hmac(&dek, rp_id.as_bytes())?;
        let now = floor_micros(Timestamp::now_utc())?;
        Ok(self
            .store
            .list_passkeys_by_rp(self.local_tenant_id, vault_id, &rp_id_hmac, now)
            .await?)
    }

    /// Compute the RFC 6238 TOTP code for a `Login` item at `unix_secs`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing TOTP config, or OTP computation fails.
    pub async fn compute_item_totp(
        &self,
        vault_id: Id,
        item_id: Id,
        unix_secs: u64,
    ) -> Result<TotpCode, ClientError> {
        let payload = self
            .reveal_item_payload_raw(vault_id, item_id, None, true)
            .await?;
        let totp = match payload {
            Payload::Login(l) => l.totp,
            Payload::Extended { inner, .. } => match *inner {
                Payload::Login(l) => l.totp,
                _ => return Err(ClientError::InvalidInput("item is not a login")),
            },
            _ => return Err(ClientError::InvalidInput("item is not a login")),
        }
        .ok_or(ClientError::NotFound)?;
        Ok(compute_totp(
            totp.alg.into(),
            &totp.secret,
            unix_secs,
            totp.period_secs,
            totp.digits,
        )?)
    }

    /// Atomically persist `hotp.counter.checked_add(1)` via `put_item_version` **BEFORE** computing
    /// and returning the RFC 4226 HOTP code (preventing counter reuse on concurrent calls or crash).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] on counter overflow or optimistic concurrency race,
    /// [`ClientError::NotFound`] if the item lacks HOTP config, or [`ClientError`] on DB/seal error.
    #[allow(clippy::too_many_lines)]
    pub async fn compute_and_advance_item_hotp(
        &self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<SecretText, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let item = self
            .store
            .get_item(self.local_tenant_id, vault_id, item_id)
            .await?;
        if item.item_kind != VaultItemKind::Login {
            return Err(ClientError::InvalidInput("item is not a login"));
        }
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let summary = Self::item_to_summary(&item, &dek)?;
        let payload = self
            .reveal_item_payload_raw(vault_id, item_id, None, true)
            .await?;

        let (login_body, custom_fields, mut hotp) = match payload {
            Payload::Extended {
                inner,
                custom_fields,
                hotp: Some(h),
            } => match *inner {
                Payload::Login(l) => (l, custom_fields, h),
                _ => return Err(ClientError::InvalidInput("item is not a login")),
            },
            _ => return Err(ClientError::NotFound),
        };

        let counter_used = hotp.counter;
        hotp.counter = counter_used.checked_add(1).ok_or(ClientError::Conflict)?;

        let updated_payload = Payload::Extended {
            inner: Box::new(Payload::Login(login_body)),
            custom_fields,
            hotp: Some(vaelsguard_core::HotpConfig {
                alg: hotp.alg,
                digits: hotp.digits,
                counter: hotp.counter,
                secret: SecretBytes::from_slice(hotp.secret.expose()),
            }),
        };

        let cur_dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let next_ver_num = item
            .current_version_num
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let next_row_ver = item
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let version_id = Id::now_v7();

        let encoded_payload = PayloadCodec::encode(&updated_payload)?;
        let ver_aad = ContextAad::item_version(
            self.local_tenant_id,
            vault_id,
            VaultItemKind::Login,
            item_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&cur_dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let path = VaultPath::parse(&summary.path)?;
        let meta_body = Payload::ItemMetadata(ItemMetadataBody {
            path: path.clone(),
            folder_id: item.folder_id,
            title: SecretText::new(summary.title.as_deref().unwrap_or("")),
            tags: summary.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(summary.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::item_metadata(
            self.local_tenant_id,
            vault_id,
            item.folder_id,
            VaultItemKind::Login,
            item_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &SealConfig::symmetric_default(),
            KeyMaterial::Symmetric(&cur_dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultItemVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            item_kind: VaultItemKind::Login,
            version_num: next_ver_num,
            dek_id: vault.current_dek_id,
            dek_epoch: vault.current_dek_epoch,
            outer_dek_id: None,
            outer_dek_epoch: None,
            ciphertext,
            field_manifest: None,
            created_by_kind: ActorKind::User,
            created_by_id: Some(self.local_tenant_id),
            created_at: now,
        };
        let audit = self.make_audit(Some(vault_id), "otp.hotp", Some("item"), Some(item_id), now);
        self.store
            .put_item_version(PutItemVersionRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                item_id,
                new_version,
                new_folder_id: item.folder_id,
                new_path: path,
                new_title: None,
                new_metadata_cipher: metadata_cipher,
                key_meta: None,
                cert_meta: None,
                login_index: Vec::new(),
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                expected_row_version: item.row_version,
                now,
                audit: Some(audit),
            })
            .await?;

        Ok(compute_hotp(
            hotp.alg.into(),
            &hotp.secret,
            counter_used,
            hotp.digits,
        )?)
    }

    /// Check a password offline against a sorted `40HEX:COUNT` HIBP hashlist file (`<= 8 KiB` RAM).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid/symlinked hashlist path or malformed records.
    pub fn check_password_offline(
        password: &SecretBytes,
        hashlist_path: &Path,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_offline(password, hashlist_path)
    }

    /// Opt-in online HIBP k-anonymity password check (`Add-Padding: true`, zero redirects, 5s timeout).
    ///
    /// # Errors
    /// Returns [`ClientError`] on network, timeout, HTTP status, or response bound errors.
    pub async fn check_password_online_hibp(
        password: &SecretBytes,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_online_hibp(password).await
    }

    /// Insert or update an active [`VaultAgentPolicy`] (`vault_agent_policy`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, policy validation failure, conflict, or DB failure.
    pub async fn upsert_agent_policy(&self, policy: &VaultAgentPolicy) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        if policy.tenant_id != self.local_tenant_id {
            return Err(ClientError::InvalidInput("policy tenant_id mismatch"));
        }
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(policy.vault_id),
            "agent_policy.upsert",
            Some("agent_policy"),
            Some(policy.id),
            now,
        );
        Ok(self.store.upsert_agent_policy(policy, Some(audit)).await?)
    }

    /// List [`VaultAgentPolicy`] rows in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_agent_policies(
        &self,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentPolicy>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_agent_policies(self.local_tenant_id, vault_id, include_revoked)
            .await?)
    }

    /// Revoke an active [`VaultAgentPolicy`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn revoke_agent_policy(
        &self,
        vault_id: Id,
        policy_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "agent_policy.revoke",
            Some("agent_policy"),
            Some(policy_id),
            now,
        );
        Ok(self
            .store
            .revoke_agent_policy(
                self.local_tenant_id,
                vault_id,
                policy_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Issue a new `vgc_*` agent bearer token bound to `1..=32` policies, returning the raw
    /// token **once** inside [`SecretText`] while storing only its prefix and SHA-256 hash.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid policy/label/bounds, or DB failure.
    pub async fn issue_agent_token(
        &self,
        vault_id: Id,
        label: &str,
        policy_ids: &[Id],
        expires_at: Option<Timestamp>,
        max_uses: Option<u64>,
    ) -> Result<(VaultAgentToken, SecretText), ClientError> {
        let _ = self.require_mk()?;
        let mut prefix_raw = [0u8; 9];
        getrandom::fill(&mut prefix_raw).map_err(|_| ClientError::Io("rng failure"))?;
        let prefix_tail = URL_SAFE_NO_PAD.encode(prefix_raw);

        let mut secret_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *secret_raw).map_err(|_| ClientError::Io("rng failure"))?;
        let secret_tail = Zeroizing::new(URL_SAFE_NO_PAD.encode(*secret_raw));

        let mut full = Zeroizing::new(String::with_capacity(4 + 12 + 1 + 43));
        full.push_str("vgc_");
        full.push_str(&prefix_tail);
        full.push('_');
        full.push_str(&secret_tail);
        let raw_token = SecretText::from_utf8(full.as_bytes())
            .map_err(|_| ClientError::InvalidInput("token utf8 failure"))?;
        let token_prefix = format!("vgc_{prefix_tail}");
        let token_hash = KeyBytes::new(Sha256::digest(raw_token.as_bytes()).into());

        let now = floor_micros(Timestamp::now_utc())?;
        let token_id = Id::now_v7();
        let token = VaultAgentToken {
            id: token_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            label: label.to_owned(),
            token_prefix,
            token_hash,
            policy_ids: policy_ids.to_vec(),
            expires_at,
            max_uses,
            used_count: 0,
            last_used_at: None,
            created_at: now,
            revoked_at: None,
            row_version: 1,
        };
        let audit = self.make_audit(
            Some(vault_id),
            "agent_token.issue",
            Some("agent_token"),
            Some(token_id),
            now,
        );
        self.store.create_agent_token(&token, Some(audit)).await?;
        Ok((token, raw_token))
    }

    /// List [`VaultAgentToken`] metadata rows for a local vault (`token_hash` redacted).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_agent_tokens(
        &self,
        vault_id: Id,
        include_revoked: bool,
    ) -> Result<Vec<VaultAgentToken>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_agent_tokens(self.local_tenant_id, vault_id, include_revoked)
            .await?)
    }

    /// Revoke an active [`VaultAgentToken`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn revoke_agent_token(
        &self,
        vault_id: Id,
        token_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "agent_token.revoke",
            Some("agent_token"),
            Some(token_id),
            now,
        );
        self.store
            .revoke_agent_token(
                self.local_tenant_id,
                vault_id,
                token_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?;
        Ok(())
    }

    /// Pre-check a `vgc_*` agent token hash and active status (`revoked_at`, `expires_at`,
    /// `max_uses`) without touching item paths or consuming a token use.
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if locked, [`ClientError::Forbidden`] if invalid/revoked/
    /// expired/exhausted, or [`ClientError`] on DB failure.
    pub async fn verify_agent_token_precheck(
        &self,
        vault_id: Id,
        raw_token: &SecretText,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let (token_prefix, presented_token_hash) = parse_and_hash_agent_token(raw_token)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let _ = self
            .store
            .verify_agent_token_status(
                self.local_tenant_id,
                vault_id,
                &token_prefix,
                &presented_token_hash,
                now,
            )
            .await
            .map_err(|e| match e {
                StoreError::Denied | StoreError::Revoked => ClientError::Forbidden,
                other => ClientError::Store(other),
            })?;
        Ok(())
    }

    /// Constant-time verify a raw `vgc_*` token, evaluate bound policies, atomically increment
    /// `used_count`, and append a `vault_audit` entry.
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if locked, [`ClientError::Forbidden`] if denied, or
    /// [`ClientError`] on DB failure.
    pub async fn verify_and_consume_agent_token(
        &self,
        vault_id: Id,
        item_id: Id,
        raw_token: &SecretText,
        capability: AgentCapability,
        field_name: Option<&str>,
        command: Option<&str>,
    ) -> Result<AgentTokenConsumeResult, ClientError> {
        let _ = self.require_mk()?;
        let (token_prefix, presented_token_hash) = parse_and_hash_agent_token(raw_token)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let req = AgentTokenConsumeRequest {
            tenant_id: self.local_tenant_id,
            vault_id,
            item_id,
            token_prefix,
            presented_token_hash,
            capability,
            field_name: field_name.map(str::to_owned),
            command: command.map(str::to_owned),
            now,
        };
        self.store
            .verify_and_consume_agent_token(&req)
            .await
            .map_err(|e| match e {
                StoreError::Denied | StoreError::Revoked => ClientError::Forbidden,
                other => ClientError::Store(other),
            })
    }

    /// Atomically verify and consume a `vgc_*` token across multiple item/field requests in a
    /// single transaction, incrementing `used_count` ONCE for the entire invocation.
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if locked, [`ClientError::Forbidden`] if any check is
    /// denied, or [`ClientError`] on DB failure.
    pub async fn verify_and_consume_agent_token_batch(
        &self,
        vault_id: Id,
        raw_token: &SecretText,
        checks: &[(Id, AgentCapability, Option<&str>, Option<&str>)],
    ) -> Result<AgentTokenConsumeResult, ClientError> {
        let _ = self.require_mk()?;
        if checks.is_empty() {
            return Err(ClientError::InvalidInput("empty agent token check batch"));
        }
        let (token_prefix, presented_token_hash) = parse_and_hash_agent_token(raw_token)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let mut reqs = Vec::with_capacity(checks.len());
        for &(item_id, capability, field_name, command) in checks {
            reqs.push(AgentTokenConsumeRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                item_id,
                token_prefix: token_prefix.clone(),
                presented_token_hash: KeyBytes::new(*presented_token_hash.expose()),
                capability,
                field_name: field_name.map(str::to_owned),
                command: command.map(str::to_owned),
                now,
            });
        }
        self.store
            .verify_and_consume_agent_token_batch(&reqs)
            .await
            .map_err(|e| match e {
                StoreError::Denied | StoreError::Revoked => ClientError::Forbidden,
                other => ClientError::Store(other),
            })
    }

    pub(crate) fn folder_to_dto(
        folder: &VaultFolder,
        dek: &KeyBytes,
    ) -> Result<FolderDto, ClientError> {
        let aad = ContextAad::folder_label(
            folder.tenant_id,
            folder.vault_id,
            folder.id,
            folder.dek_epoch,
            folder.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &folder.label_cipher,
        )?;
        let Payload::FolderLabel(label) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        Ok(FolderDto {
            id: folder.id,
            vault_id: folder.vault_id,
            parent_id: folder.parent_id,
            name: Some(label.name.as_str().to_owned()),
            icon: (!label.icon.is_empty()).then(|| label.icon.as_str().to_owned()),
            notes: (!label.notes.is_empty()).then(|| label.notes.as_str().to_owned()),
            label_cipher: None,
            dek_epoch: folder.dek_epoch,
            created_at: format_rfc3339_micros(folder.created_at)?,
            updated_at: format_rfc3339_micros(folder.updated_at)?,
            deleted_at: folder.deleted_at.map(format_rfc3339_micros).transpose()?,
            row_version: folder.row_version,
        })
    }

    pub(crate) fn item_to_summary(
        item: &VaultItem,
        dek: &KeyBytes,
    ) -> Result<ItemSummaryDto, ClientError> {
        let aad = ContextAad::item_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.item_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &item.metadata_cipher,
        )?;
        let Payload::ItemMetadata(meta) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        let title = (!meta.title.is_empty()).then(|| meta.title.as_str().to_owned());
        let tags = meta
            .tags
            .into_iter()
            .map(|t| t.as_str().to_owned())
            .collect();
        let summary = (!meta.summary.is_empty()).then(|| meta.summary.as_str().to_owned());
        Ok(ItemSummaryDto {
            id: item.id,
            vault_id: item.vault_id,
            folder_id: item.folder_id,
            item_kind: item.item_kind,
            path: item.path.as_str().to_owned(),
            title,
            tags,
            summary,
            metadata_cipher: None,
            current_version_id: item.current_version_id,
            current_version_num: item.current_version_num,
            dek_epoch: item.dek_epoch,
            disabled: item.disabled,
            expires_at: item.expires_at.map(format_rfc3339_micros).transpose()?,
            deleted_at: item.deleted_at.map(format_rfc3339_micros).transpose()?,
            created_at: format_rfc3339_micros(item.created_at)?,
            updated_at: format_rfc3339_micros(item.updated_at)?,
            row_version: item.row_version,
        })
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
            tenant_id: Some(self.local_tenant_id),
            vault_id,
            actor_kind: ActorKind::User,
            actor_id: Some(self.local_tenant_id),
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
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parse and hash a raw `vgc_*` agent token, returning `(token_prefix, sha256_hash)`.
///
/// # Errors
/// Returns [`ClientError::Forbidden`] if the `vgc_` prefix or structure is malformed.
#[doc(hidden)]
pub fn parse_and_hash_agent_token(
    raw_token: &SecretText,
) -> Result<(String, KeyBytes), ClientError> {
    let bytes = raw_token.as_bytes();
    if bytes.len() < 18 || !bytes.starts_with(b"vgc_") || bytes[16] != b'_' {
        return Err(ClientError::Forbidden);
    }
    let prefix = std::str::from_utf8(&bytes[..16])
        .map_err(|_| ClientError::Forbidden)?
        .to_owned();
    if vaelsguard_core::validate_token_prefix(&prefix).is_err() {
        return Err(ClientError::Forbidden);
    }
    let hash = KeyBytes::new(Sha256::digest(bytes).into());
    Ok((prefix, hash))
}

fn item_kind_for_payload(payload: &Payload) -> Result<VaultItemKind, ClientError> {
    match payload.profile_tag() {
        0x01 => Ok(VaultItemKind::Secret),
        0x02 => Ok(VaultItemKind::Login),
        0x03 => Ok(VaultItemKind::Certificate),
        0x04 => Ok(VaultItemKind::Key),
        0x05 => Ok(VaultItemKind::Note),
        0x06 => Ok(VaultItemKind::Passkey),
        _ => Err(ClientError::InvalidInput("unsupported item payload kind")),
    }
}

pub(crate) fn compute_passkey_blind_hmac(
    dek: &KeyBytes,
    data: &[u8],
) -> Result<[u8; 32], ClientError> {
    let hk = Hkdf::<Sha256>::new(None, dek.expose());
    let mut index_key = KeyBytes::zeroed();
    hk.expand(b"vaelsguard-passkey-index-v1", index_key.expose_mut())
        .map_err(|_| ClientError::InvalidInput("hkdf expand failed"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(index_key.expose())
        .map_err(|_| ClientError::InvalidInput("hmac init failed"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

pub(crate) fn build_passkey_index(
    dek: &KeyBytes,
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
    dek_epoch: u32,
    pk: &PasskeyBody,
) -> Result<VaultPasskeyIndex, ClientError> {
    let rp_id_hmac = compute_passkey_blind_hmac(dek, pk.rp_id.as_bytes())?;
    let cred_id_hmac = compute_passkey_blind_hmac(dek, pk.credential_id.expose())?;
    Ok(VaultPasskeyIndex {
        item_id,
        tenant_id,
        vault_id,
        dek_epoch,
        rp_id_hmac,
        cred_id_hmac,
    })
}

fn unwrap_extended_inner(payload: &Payload) -> &Payload {
    match payload {
        Payload::Extended { inner, .. } => inner.as_ref(),
        other => other,
    }
}

async fn unlock_slot_blocking(
    db_id: [u8; 16],
    slot: &VaultLocalUnlockSlot,
    factors: &[LocalFactorInput<'_>],
    limits: OpenLimits,
) -> Result<KeyBytes, ClientError> {
    let target_slot_id = slot.id;
    let manifest_bytes = slot.factor_manifest.clone();
    let wrapped_mk = slot.wrapped_local_mk.clone();
    let owned_factors = to_owned_factors(factors);
    tokio::task::spawn_blocking(move || {
        let borrowed: Vec<LocalFactorInput<'_>> = owned_factors
            .iter()
            .map(OwnedLocalFactor::as_input)
            .collect();
        unlock_local_mk(
            &db_id,
            target_slot_id,
            1,
            &manifest_bytes,
            &wrapped_mk,
            &borrowed,
            &limits,
        )
    })
    .await
    .map_err(|_| ClientError::Io("local mk unlock task failed"))?
    .map_err(|_| ClientError::AuthFailed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_local_aux_meta(
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
    item_kind: VaultItemKind,
    payload: &Payload,
    key_meta_in: Option<&KeyMetaInputDto>,
    cert_meta_in: Option<&CertMetaInputDto>,
    now: Timestamp,
    allow_revoked_public_placeholder: bool,
) -> Result<(Option<VaultKeyMeta>, Option<VaultCertMeta>), ClientError> {
    let inner_payload = unwrap_extended_inner(payload);
    let key_meta = if item_kind == VaultItemKind::Key {
        Some(build_local_key_meta(
            tenant_id,
            vault_id,
            item_id,
            inner_payload,
            key_meta_in,
            now,
            allow_revoked_public_placeholder,
        )?)
    } else {
        None
    };

    let cert_meta = if item_kind == VaultItemKind::Certificate {
        Some(build_local_cert_meta(
            tenant_id,
            vault_id,
            item_id,
            inner_payload,
            cert_meta_in,
            now,
        )?)
    } else {
        None
    };

    Ok((key_meta, cert_meta))
}

fn build_local_key_meta(
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
    inner_payload: &Payload,
    key_meta_in: Option<&KeyMetaInputDto>,
    now: Timestamp,
    allow_revoked_public_placeholder: bool,
) -> Result<VaultKeyMeta, ClientError> {
    let Payload::Key(KeyBody {
        key_usage,
        visibility,
        algorithm,
        format,
    }) = inner_payload
    else {
        return Err(ClientError::InvalidInput("payload must be key"));
    };
    if let Some(km) = key_meta_in {
        let has_private_material = *visibility == KeyVisibility::Private
            || matches!(
                format,
                KeyBodyFormat::SshParsed {
                    private: Some(_),
                    ..
                }
            );
        if has_private_material && km.visibility != KeyVisibility::Private {
            return Err(ClientError::InvalidInput(
                "private key payload cannot have public visibility",
            ));
        }
        if !allow_revoked_public_placeholder && km.visibility != *visibility {
            return Err(ClientError::InvalidInput(
                "key_meta visibility disagrees with key payload",
            ));
        }
        if km.fingerprint.len() != 64
            || !km
                .fingerprint
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ClientError::InvalidInput("invalid key_meta fingerprint"));
        }
        return Ok(VaultKeyMeta {
            item_id,
            tenant_id,
            vault_id,
            key_usage: km.key_usage,
            visibility: km.visibility,
            algorithm: km.algorithm.clone(),
            fingerprint: km.fingerprint.clone(),
            public_blob: km.public_blob.as_ref().map(|b| b.0.clone()),
            comment: km.comment.clone(),
            revoked_at: None,
            updated_at: now,
            row_version: 1,
        });
    }
    let (fingerprint, public_blob, comment) = match format {
        KeyBodyFormat::SshParsed {
            pub_blob, comment, ..
        } => (
            sha256_hex_lower(pub_blob),
            Some(pub_blob.clone()),
            (!comment.is_empty()).then(|| comment.clone()),
        ),
        // Never hash raw private/symmetric key bytes into plaintext vault_key_meta.fingerprint.
        KeyBodyFormat::GenericRaw(raw) if *visibility == KeyVisibility::Public => {
            (sha256_hex_lower(raw.expose()), None, None)
        }
        KeyBodyFormat::GenericRaw(_) => ("0".repeat(64), None, None),
    };
    Ok(VaultKeyMeta {
        item_id,
        tenant_id,
        vault_id,
        key_usage: *key_usage,
        visibility: *visibility,
        algorithm: algorithm.clone(),
        fingerprint,
        public_blob,
        comment,
        revoked_at: None,
        updated_at: now,
        row_version: 1,
    })
}

fn build_local_cert_meta(
    tenant_id: Id,
    vault_id: Id,
    item_id: Id,
    inner_payload: &Payload,
    cert_meta_in: Option<&CertMetaInputDto>,
    now: Timestamp,
) -> Result<VaultCertMeta, ClientError> {
    let cm = cert_meta_in.ok_or(ClientError::InvalidInput("missing cert_meta"))?;
    let Payload::Certificate(cb) = inner_payload else {
        return Err(ClientError::InvalidInput("payload must be certificate"));
    };
    let encoding = cm.encoding.unwrap_or(cb.encoding);
    let fingerprint = cm
        .fingerprint
        .clone()
        .unwrap_or_else(|| sha256_hex_lower(&cb.leaf));
    let not_before = parse_rfc3339_micros(&cm.not_before)?;
    let not_after = parse_rfc3339_micros(&cm.not_after)?;
    Ok(VaultCertMeta {
        item_id,
        tenant_id,
        vault_id,
        encoding,
        fingerprint,
        subject: cm.subject.clone(),
        issuer: cm.issuer.clone(),
        serial: cm.serial.clone(),
        not_before,
        not_after,
        updated_at: now,
    })
}

fn is_unsafe_yaml_scalar_char(c: char) -> bool {
    c == '\\' || c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')
}

/// Generate a valid Litestream YAML configuration for continuous WAL replication of `db_path`
/// to `replica_url` (e.g. `s3://bucket/path`, `file:///backups/vaelsguard`).
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if `db_path` is non-UTF-8/empty/contains control bytes,
/// `replica_url` is not a valid URL with an allowed scheme (`s3`, `gcs`, `abs`, `sftp`, `file`,
/// `nats`), or either contains unsafe YAML control/backslash characters.
pub fn generate_litestream_config(
    db_path: &Path,
    replica_url: &str,
) -> Result<String, ClientError> {
    let db_str = db_path
        .to_str()
        .ok_or(ClientError::InvalidInput("db_path must be valid UTF-8"))?;
    if db_str.is_empty() || db_str == ":memory:" || db_str.chars().any(is_unsafe_yaml_scalar_char) {
        return Err(ClientError::InvalidInput("invalid db_path for litestream"));
    }
    if replica_url.is_empty() || replica_url.chars().any(is_unsafe_yaml_scalar_char) {
        return Err(ClientError::InvalidInput(
            "invalid replica_url for litestream",
        ));
    }
    let parsed = Url::parse(replica_url)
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
        .map_err(|_| ClientError::InvalidInput("invalid db_path for litestream"))?;
    let url_yaml = serde_json::to_string(replica_url)
        .map_err(|_| ClientError::InvalidInput("invalid replica_url for litestream"))?;
    Ok(format!(
        "dbs:\n  - path: {path_yaml}\n    replicas:\n      - url: {url_yaml}\n"
    ))
}
