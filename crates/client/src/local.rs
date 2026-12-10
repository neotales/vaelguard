//! Local single-user 1-file SQLite vault client with composite multi-factor unlock,
//! `VACUUM INTO` backups, and Litestream YAML generation.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest, Sha256};
use time::Duration;
use url::Url;
use vaelguard_core::api::{
    CertMetaDto, CertMetaInputDto, CreateSecretRequestDto, FolderDto, KeyMetaDto, KeyMetaInputDto,
    SecretDetailDto, SecretLinkDto, SecretSummaryDto, UpdateSecretRequestDto, VaultPayloadDto,
};
use vaelguard_core::{
    ActorKind, AgentCapability, AgentTokenConsumeRequest, AgentTokenConsumeResult,
    AttachmentMetaBody, AuditOutcome, CascadeItemPathUpdate, CertEncoding, CertificateBody,
    CreateSecretRequest, CustomField, EncryptionMode, FolderLabelBody, Id,
    ImportBundlePassphraseAction, ImportBundleRequest, KeyBody, KeyBodyFormat, KeyBytes,
    KeyKind as CoreKeyKind, KeyStatus, KeyUsage, KeyVisibility, LocalFactorKind, LoginMatchKind,
    MAX_ATTACHMENT_BYTES, MAX_FOLDER_DEPTH, PasskeyAlg, PasskeyBody, Payload, PayloadCodec,
    PrincipalKind, PutSecretVersionRequest, SecretBody, SecretBytes, SecretLinkKind,
    SecretMetadataBody, SecretText, SlotLayer, SshKeyAlg, StoreError, StoreKind, Timestamp,
    UnifiedKeyMaterial, UpdateFolderCascadeRequest, UpdateSecretMetadataRequest, Vault,
    VaultAgentPolicy, VaultAgentToken, VaultAttachment, VaultAudit, VaultAuditInput, VaultCertMeta,
    VaultFolder, VaultIcon, VaultKeyMeta, VaultKeySlot, VaultKind, VaultLocalUnlockSlot,
    VaultLoginIndex, VaultOwnerKind, VaultPasskeyIndex, VaultPath, VaultSecret, VaultSecretKind,
    VaultSecretLink, VaultSecretTag, VaultSecretVersion, VaultSecretVersionMeta, VaultSlug,
    VaultStore, VgUri, WrappedDekBody, derive_canonical_path, floor_micros, format_rfc3339_micros,
    parse_rfc3339_micros, public_blob_has_private_markers, slugify_segment,
    validate_and_normalize_icon, validate_icon_id, validate_rp_id,
};
use vaelguard_seal::{
    BreachResult, CipherId, ContextAad, DEFAULT_FIPS_PBKDF2_ITERATIONS, DEFAULT_VGDB1_CHUNK_SIZE,
    FactorManifest, HeaderExt, KeyKind, KeyMaterial, LocalFactorDescriptor, LocalFactorInput,
    LocalPasswordParams, MAX_CRYPTO_FILE_BYTES, MAX_VGDB1_SLOTS, OpenLimits, ParsedCertMetadata,
    SealConfig, SealError, TotpCode, VGDB1_FLAG_FIPS_MODE, VgEnvelope, Vgdb1CipherSuite,
    Vgdb1KdfPolicy, Vgdb1SealParams, YubiKeyResponse, combine_factors_and_seal_local_mk,
    combine_factors_and_seal_local_mk_fips, compute_hotp_fips, compute_totp_fips,
    convert_unified_public_key_for_usage, create_pfx, decode_cert_pem_to_der,
    decode_plain_private_key_pem, decrypt_openssh_private_key, decrypt_pkcs8_encrypted_pem,
    detect_cert_encoding, encode_cert_pem_bundle, encode_pkcs8_plain_pem, encode_spki_public_pem,
    encrypt_openssh_private_key, encrypt_pkcs8_pem, extract_leaf_spki_der, extract_pem_cert_chain,
    format_openssh_public_key, generate_key, is_openssh_private_key_encrypted, is_pfx_der,
    open_pfx, open_vgdb1_container, parse_age_secret_key, parse_cert_metadata,
    seal_local_mk_with_manifest_fips, spki_matches_private_key_der, unified_key_from_pkcs8_der,
    unlock_local_mk, validate_pkcs8_fips, validate_slot_label, validate_totp_alg_fips,
};
use vaelguard_store::sqlite::{
    BatchPersistGuard, FipsResealBatch, OpenOptions, RamSqlitePool, SqliteVaultStore,
    VaultSqlitePool, Vgdb1Persister, apply_fips_reseal_batch, list_raw_secret_versions_for_reseal,
    open_with_options, open_with_pool, verify_store_integrity_and_audit,
};
use zeroize::Zeroizing;

use crate::error::ClientError;
use crate::hibp;
use crate::uri_extract::extract_vg_field_from_payload;
use crate::vgdb1_io::{
    DetectedContainer, Vgdb1DiskPersister, build_vgdb1_slots_from_rows,
    ensure_no_symlinks_on_vgdb_path, read_vgdb1_bytes_locked, read_vgdb1_header_unverified,
    remove_sqlite_wal_shm_sidecars, sniff_container_format, validate_vgdb_file_path,
    write_sealed_vgdb1_locked,
};

/// Maximum KDF unlock evaluations attempted during an unpinned (`slot_id = None`) unlock.
pub(crate) const MAX_UNPINNED_KDF_TRIALS: usize = 8;

/// Passphrase resolution and persistence policy for [`LocalVaultClient::import_key_or_cert_bundle`].
#[derive(Clone)]
pub enum ImportPassphraseSource {
    /// Input is unencrypted (encrypted inputs fail with [`ClientError::PassphraseRequired`]).
    None,
    /// Decrypt using an existing `Secret` item in the same vault, and link the imported item(s)
    /// to it via `SecretLinkKind::Passphrase`.
    LinkedSecret {
        /// Existing `Secret` item ID holding the passphrase.
        secret_id: Id,
    },
    /// Decrypt using a new passphrase, then atomically auto-create `<entry-title>-secret`
    /// (`-secret-2`, …) in the same vault and folder and link it via `SecretLinkKind::Passphrase`.
    ExplicitNew {
        /// Import passphrase (zeroized on drop).
        passphrase: SecretText,
    },
    /// Decrypt using `override_passphrase` and, ONLY after decryption succeeds, atomically append
    /// a new version to `secret_id` and link via `SecretLinkKind::Passphrase`.
    LinkedSecretWithOverride {
        /// Existing `Secret` item ID to update and link.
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

/// Summary of all items created or updated by [`LocalVaultClient::import_key_or_cert_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportBundleOutcome {
    /// Created `Key` item summary, if the bundle included a key.
    pub key: Option<SecretSummaryDto>,
    /// Created `Certificate` item summary, if the bundle included a certificate.
    pub certificate: Option<SecretSummaryDto>,
    /// Auto-created or version-updated passphrase `Secret` summary, if any.
    pub passphrase_secret: Option<SecretSummaryDto>,
    /// Linked passphrase `Secret` ID (set for `ExplicitNew`, `LinkedSecret`, and `LinkedSecretWithOverride`).
    pub linked_passphrase_secret_id: Option<Id>,
}

/// Target serialization format for [`LocalVaultClient::export_key_or_cert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrCertExportFormat {
    /// Encrypted PKCS#8 `ENCRYPTED PRIVATE KEY` PEM (PBES2 PBKDF2-HMAC-SHA256 + AES-256-CBC).
    Pkcs8EncryptedPem,
    /// Unencrypted PKCS#8 `PRIVATE KEY` PEM.
    Pkcs8PlainPem,
    /// Encrypted `OPENSSH PRIVATE KEY` PEM (`aes256-gcm@openssh.com` + `bcrypt_pbkdf`, non-FIPS).
    OpenSshEncryptedPem,
    /// Unencrypted `OPENSSH PRIVATE KEY` PEM.
    OpenSshPlainPem,
    /// OpenSSH public key line (`<type> <base64>[ <comment>]`).
    OpenSshPublicLine,
    /// X.509 `PUBLIC KEY` (SPKI) PEM.
    SpkiPublicPem,
    /// `age` secret identity (`AGE-SECRET-KEY-1...`, non-FIPS).
    AgeIdentity,
    /// `age` public recipient (`age1...`).
    AgeRecipient,
    /// X.509 `CERTIFICATE` PEM (leaf + chain).
    CertPem,
    /// X.509 certificate DER (leaf).
    CertDer,
    /// OpenSSH certificate line (`*-cert-v01@openssh.com ...`).
    OpenSshCertLine,
    /// RFC 7292 PKCS#12 `.pfx` bundle (requires linked `CertKey` private key + passphrase).
    Pkcs12Pfx,
}

/// Decrypted non-blob summary of an encrypted attachment (`vault_secret_files`).
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentMetaSummary {
    /// Attachment `UUIDv7` identifier.
    pub id: Id,
    /// Owning secret ID.
    pub secret_id: Id,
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
            .field("secret_id", &self.secret_id)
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

/// Container format selected when initializing a new `.vgdb` database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VgdbContainerMode {
    /// Whole-file `VGDB1` encrypted container with RAM-only SQLite (default).
    #[default]
    Vgdb1Default,
    /// Strict `FIPS_MODE` `VGDB1` encrypted container (`FLAG_FIPS_MODE`, `PBKDF2 >= 600_000`, `SHA-256` keyfiles).
    Vgdb1Fips,
    /// Legacy plaintext SQLite database file (required for `--litestream`).
    PlainSqlite,
}

/// Options controlling [`LocalVaultClient::init_with_options`] and [`LocalVaultClient::init_vgdb_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitVgdbOptions {
    /// Container encryption mode (`Vgdb1Default`, `Vgdb1Fips`, or `PlainSqlite`).
    pub container: VgdbContainerMode,
    /// `VGDB1` chunk cipher suite (defaults to `XChaCha20Poly1305` for standard,
    /// `Aes256CtrHmacSha256` for FIPS; ignored for `PlainSqlite`).
    pub cipher_suite: Option<Vgdb1CipherSuite>,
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
            chunk_size: DEFAULT_VGDB1_CHUNK_SIZE,
            litestream_managed: false,
            fips_pbkdf2_iterations: DEFAULT_FIPS_PBKDF2_ITERATIONS,
        }
    }
}

/// Local single-user 1-file SQLite vault client (`StoreKind::LocalSingleUser`).
pub struct LocalVaultClient {
    store: SqliteVaultStore<VaultSqlitePool>,
    db_id: [u8; 16],
    slot_id: Id,
    local_tenant_id: Id,
    local_mk: Option<KeyBytes>,
    fips_mode: bool,
    is_vgdb1: bool,
    persister: Option<Arc<Vgdb1DiskPersister>>,
    db_path: Option<PathBuf>,
}

impl Drop for LocalVaultClient {
    fn drop(&mut self) {
        self.lock();
    }
}

impl fmt::Debug for LocalVaultClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalVaultClient")
            .field("slot_id", &self.slot_id)
            .field("local_tenant_id", &self.local_tenant_id)
            .field("fips_mode", &self.fips_mode)
            .field("is_vgdb1", &self.is_vgdb1)
            .field("is_locked", &self.local_mk.is_none())
            .finish_non_exhaustive()
    }
}

impl LocalVaultClient {
    /// Initialize a brand-new `local_single_user` vault database at `path` with an initial
    /// composite unlock slot (`1..=8` AND-combined factors).
    ///
    /// Defaults to whole-file `VGDB1` encryption for disk paths (or [`VgdbContainerMode::PlainSqlite`]
    /// when `litestream_managed == true` or `path == ":memory:"`).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if the database already exists/has unlock slots,
    /// [`ClientError::Seal`] if factor validation/sealing fails, or [`ClientError`] on DB failure.
    pub async fn init(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        let container = if litestream_managed || path_ref == Path::new(":memory:") {
            VgdbContainerMode::PlainSqlite
        } else {
            VgdbContainerMode::Vgdb1Default
        };
        Self::init_with_options(
            path_ref,
            slot_label,
            factors,
            password_params,
            InitVgdbOptions {
                container,
                litestream_managed,
                ..InitVgdbOptions::default()
            },
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` database at `path` with explicit [`InitVgdbOptions`]
    /// (`VGDB1` standard, `VGDB1` FIPS, or legacy `PlainSqlite`) and an initial composite unlock slot.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid options, `FIPS_MODE` violations, conflict, sealing failure,
    /// or database failure.
    pub async fn init_with_options(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        Self::init_internal(
            path.as_ref(),
            slot_label,
            factors,
            password_params,
            options,
            false,
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` database at `path` with an initial composite unlock slot
    /// AND automatically create the `"default"` personal vault so entries can be stored immediately.
    ///
    /// Defaults to whole-file `VGDB1` encryption for disk paths (or [`VgdbContainerMode::PlainSqlite`]
    /// when `litestream_managed == true` or `path == ":memory:"`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if the database already exists/has unlock slots, sealing fails, or DB fails.
    pub async fn init_vgdb(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        let container = if litestream_managed || path_ref == Path::new(":memory:") {
            VgdbContainerMode::PlainSqlite
        } else {
            VgdbContainerMode::Vgdb1Default
        };
        Self::init_vgdb_with_options(
            path_ref,
            slot_label,
            factors,
            password_params,
            InitVgdbOptions {
                container,
                litestream_managed,
                ..InitVgdbOptions::default()
            },
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` database with explicit [`InitVgdbOptions`] AND automatically
    /// create the `"default"` personal vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid options, `FIPS_MODE` violations, conflict, sealing failure,
    /// or database failure.
    pub async fn init_vgdb_with_options(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        Self::init_internal(
            path.as_ref(),
            slot_label,
            factors,
            password_params,
            options,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn init_internal(
        path_ref: &Path,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
        create_default_vault: bool,
    ) -> Result<Self, ClientError> {
        let slot_label = slot_label.trim();
        if let Err(_e) = validate_slot_label(slot_label) {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }

        let is_fips = options.container == VgdbContainerMode::Vgdb1Fips;
        if options.litestream_managed && options.container != VgdbContainerMode::PlainSqlite {
            if is_fips {
                return Err(ClientError::FipsDisallowed(
                    "litestream is disallowed in FIPS mode",
                ));
            }
            return Err(ClientError::InvalidInput(
                "litestream requires --plain-sqlite container mode",
            ));
        }
        if path_ref == Path::new(":memory:") && options.container != VgdbContainerMode::PlainSqlite
        {
            return Err(ClientError::InvalidInput(
                "VGDB1 encrypted container requires a filesystem path",
            ));
        }

        let cipher_suite = match options.container {
            VgdbContainerMode::Vgdb1Default => options
                .cipher_suite
                .unwrap_or(Vgdb1CipherSuite::XChaCha20Poly1305),
            VgdbContainerMode::Vgdb1Fips => {
                let suite = options
                    .cipher_suite
                    .unwrap_or(Vgdb1CipherSuite::Aes256CtrHmacSha256);
                if !suite.is_fips_approved() {
                    return Err(ClientError::FipsDisallowed(
                        "XChaCha20-Poly1305 is disallowed in FIPS mode",
                    ));
                }
                suite
            }
            VgdbContainerMode::PlainSqlite => Vgdb1CipherSuite::XChaCha20Poly1305,
        };

        let mut mk_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *mk_raw).map_err(|_| ClientError::InvalidInput("rng failure"))?;
        let local_mk = KeyBytes::from_zeroizing(mk_raw);

        let slot_id = Id::now_v7();
        let db_id = *slot_id.as_bytes();
        let now = floor_micros(Timestamp::now_utc())?;

        // Seal local_mk BEFORE creating/opening any SQLite state so invalid factors/params
        // never leave an orphan .vgdb file on disk.
        let owned_factors = to_owned_factors(factors);
        let mk_for_seal = KeyBytes::new(*local_mk.expose());
        let fips_iters = options.fips_pbkdf2_iterations;
        let (factor_manifest, wrapped_local_mk) = tokio::task::spawn_blocking(move || {
            let borrowed: Vec<LocalFactorInput<'_>> = owned_factors
                .iter()
                .map(OwnedLocalFactor::as_input)
                .collect();
            if is_fips {
                combine_factors_and_seal_local_mk_fips(
                    &db_id,
                    slot_id,
                    1,
                    &mk_for_seal,
                    &borrowed,
                    fips_iters,
                )
            } else {
                combine_factors_and_seal_local_mk(
                    &db_id,
                    slot_id,
                    1,
                    &mk_for_seal,
                    &borrowed,
                    password_params,
                    CipherId::XChaCha20Poly1305,
                )
            }
        })
        .await
        .map_err(|_| ClientError::Io("local mk seal task failed"))??;

        if options.container == VgdbContainerMode::PlainSqlite {
            let existed_before =
                path_ref != Path::new(":memory:") && std::fs::symlink_metadata(path_ref).is_ok();

            let file_store = open_with_options(
                path_ref,
                OpenOptions {
                    store_kind: StoreKind::LocalSingleUser,
                    litestream_managed: options.litestream_managed,
                    ..OpenOptions::default()
                },
            )
            .await?;
            let is_disk = path_ref != Path::new(":memory:");
            let pool = VaultSqlitePool::File(file_store.provider().clone());
            let store = SqliteVaultStore::with_options(
                pool,
                StoreKind::LocalSingleUser,
                is_disk,
                options.litestream_managed,
            );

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

            let client = Self {
                store,
                db_id,
                slot_id,
                local_tenant_id: slot_id,
                local_mk: Some(local_mk),
                fips_mode: false,
                is_vgdb1: false,
                persister: None,
                db_path: is_disk.then(|| path_ref.to_path_buf()),
            };
            if create_default_vault
                && let Err(err) = client
                    .create_vault("default", "Default", None, VaultKind::Personal)
                    .await
            {
                drop(client);
                if !existed_before && path_ref != Path::new(":memory:") {
                    let _ = std::fs::remove_file(path_ref);
                }
                return Err(err);
            }
            return Ok(client);
        }

        // VGDB1 whole-file encrypted container + RAM-only SQLite runtime.
        validate_vgdb_file_path(path_ref)?;
        ensure_no_symlinks_on_vgdb_path(path_ref)?;
        if std::fs::symlink_metadata(path_ref).is_ok() {
            return Err(ClientError::Conflict);
        }

        let ram_pool = RamSqlitePool::open_ram_new().await?;
        let store = open_with_pool(
            VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed: false,
                ..OpenOptions::default()
            },
            false,
        )
        .await?;
        ram_pool.roundtrip_for_nocopy().await?;

        let flags = if is_fips { VGDB1_FLAG_FIPS_MODE } else { 0 };
        let kdf_policy = if is_fips {
            Vgdb1KdfPolicy::Fips
        } else {
            Vgdb1KdfPolicy::Standard
        };
        let persister = Arc::new(Vgdb1DiskPersister::new(
            path_ref.to_path_buf(),
            db_id,
            flags,
            cipher_suite,
            kdf_policy,
            options.chunk_size,
            KeyBytes::new(*local_mk.expose()),
            0,
        )?);

        let batch = ram_pool.begin_batch()?;
        let client = Self {
            store,
            db_id,
            slot_id,
            local_tenant_id: slot_id,
            local_mk: Some(local_mk),
            fips_mode: is_fips,
            is_vgdb1: true,
            persister: Some(Arc::clone(&persister)),
            db_path: Some(path_ref.to_path_buf()),
        };

        client
            .store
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

        client
            .store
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

        if create_default_vault {
            client
                .create_vault("default", "Default", None, VaultKind::Personal)
                .await?;
        }

        ram_pool.set_persister(Some(persister));
        batch.finish().await?;
        Ok(client)
    }

    /// Open and unlock an existing `local_single_user` database (`VGDB1` or legacy plaintext SQLite)
    /// using `factors`.
    ///
    /// If `slot_id` is `None`, tries active slots whose manifest factor kinds match `factors`
    /// (capped at `8` KDF trials).
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] if no matching slot unlocks, or [`ClientError`] on DB error.
    pub async fn unlock(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        Self::unlock_with_options(path, slot_id, factors, litestream_managed, false).await
    }

    /// Open and unlock an existing `.vgdb` database with optional strict `require_fips` policy
    /// enforcement (rejecting plaintext SQLite and non-FIPS `VGDB1` containers with
    /// [`ClientError::FipsDisallowed`]).
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`], [`ClientError::AuthFailed`], or [`ClientError`].
    #[allow(clippy::too_many_lines)]
    pub async fn unlock_with_options(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
        require_fips: bool,
    ) -> Result<Self, ClientError> {
        if require_fips
            && factors
                .iter()
                .any(|f| f.kind() == LocalFactorKind::YubiKeyChallenge)
        {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }
        let path_ref = path.as_ref();
        if path_ref == Path::new(":memory:") {
            if require_fips {
                return Err(ClientError::FipsDisallowed(
                    "in-memory plaintext SQLite is disallowed in FIPS mode",
                ));
            }
            return Self::unlock_plain_sqlite(path_ref, slot_id, factors, litestream_managed).await;
        }
        ensure_existing_regular_vgdb(path_ref)?;

        match sniff_container_format(path_ref)? {
            DetectedContainer::PlainSqlite => {
                if require_fips {
                    return Err(ClientError::FipsDisallowed(
                        "plaintext SQLite vault is disallowed in FIPS mode",
                    ));
                }
                Self::unlock_plain_sqlite(path_ref, slot_id, factors, litestream_managed).await
            }
            DetectedContainer::Vgdb1 => {
                if litestream_managed {
                    return Err(ClientError::InvalidInput(
                        "litestream is incompatible with VGDB1 encrypted containers",
                    ));
                }
                let owned_path = path_ref.to_path_buf();
                let (header, container_bytes) =
                    tokio::task::spawn_blocking(move || read_vgdb1_bytes_locked(&owned_path))
                        .await
                        .map_err(|_| ClientError::Io("VGDB1 read task failed"))??;

                if require_fips && !header.fips_mode() {
                    return Err(ClientError::FipsDisallowed(
                        "non-FIPS VGDB1 container refused under --fips",
                    ));
                }
                let limits = if header.fips_mode() || header.kdf_policy == Vgdb1KdfPolicy::Fips {
                    OpenLimits::fips()
                } else {
                    OpenLimits::standard()
                };

                let (matched_slot_id, mk) = if let Some(target_id) = slot_id {
                    let slot = header
                        .unlock_slots
                        .iter()
                        .find(|s| s.slot_id == target_id)
                        .ok_or(ClientError::NotFound)?;
                    let mk =
                        unlock_vgdb1_slot_blocking(header.db_id, slot, factors, limits).await?;
                    (slot.slot_id, mk)
                } else {
                    let mut kdf_trials = 0usize;
                    let mut unlocked: Option<(Id, KeyBytes)> = None;
                    for slot in &header.unlock_slots {
                        let Ok(manifest) = FactorManifest::decode(&slot.factor_manifest, &limits)
                        else {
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
                        kdf_trials += 1;
                        if kdf_trials > MAX_UNPINNED_KDF_TRIALS {
                            break;
                        }
                        if let Ok(mk) =
                            unlock_vgdb1_slot_blocking(header.db_id, slot, factors, limits).await
                        {
                            unlocked = Some((slot.slot_id, mk));
                            break;
                        }
                    }
                    unlocked.ok_or(ClientError::AuthFailed)?
                };

                Self::open_unlocked_vgdb1(
                    path_ref,
                    header,
                    container_bytes,
                    matched_slot_id,
                    mk,
                    require_fips,
                )
                .await
            }
        }
    }

    async fn unlock_plain_sqlite(
        path_ref: &Path,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let file_store = open_with_options(
            path_ref,
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed,
                ..OpenOptions::default()
            },
        )
        .await?;
        let is_disk = path_ref != Path::new(":memory:");
        let store = SqliteVaultStore::with_options(
            VaultSqlitePool::File(file_store.provider().clone()),
            StoreKind::LocalSingleUser,
            is_disk,
            litestream_managed,
        );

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
                fips_mode: false,
                is_vgdb1: false,
                persister: None,
                db_path: is_disk.then(|| path_ref.to_path_buf()),
            });
        }

        let mut kdf_trials = 0usize;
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
            kdf_trials += 1;
            if kdf_trials > MAX_UNPINNED_KDF_TRIALS {
                break;
            }
            if let Ok(mk) = unlock_slot_blocking(db_id, slot, factors, limits).await {
                return Ok(Self {
                    store,
                    db_id,
                    slot_id: slot.id,
                    local_tenant_id,
                    local_mk: Some(mk),
                    fips_mode: false,
                    is_vgdb1: false,
                    persister: None,
                    db_path: is_disk.then(|| path_ref.to_path_buf()),
                });
            }
        }

        Err(ClientError::AuthFailed)
    }

    pub(crate) async fn open_unlocked_vgdb1(
        path_ref: &Path,
        header: vaelguard_seal::Vgdb1Header,
        container_bytes: Zeroizing<Vec<u8>>,
        matched_slot_id: Id,
        local_mk: KeyBytes,
        require_fips: bool,
    ) -> Result<Self, ClientError> {
        let mk_for_open = KeyBytes::new(*local_mk.expose());
        let (_opened_header, sqlite_bytes) = tokio::task::spawn_blocking(move || {
            open_vgdb1_container(&container_bytes, &mk_for_open, require_fips)
        })
        .await
        .map_err(|_| ClientError::Io("VGDB1 decrypt task failed"))??;

        let ram_pool = RamSqlitePool::open_ram_from_bytes(sqlite_bytes).await?;
        let store = open_with_pool(
            VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed: false,
                ..OpenOptions::default()
            },
            false,
        )
        .await?;

        // Verify PRAGMA integrity_check, foreign_key_check, vault_meta, db_id, and exact slot parity.
        verify_store_integrity_and_audit(store.provider(), false, false).await?;

        let db_slots = store.list_local_unlock_slots().await?;
        let mut db_hints = Vec::new();
        for s in &db_slots {
            if s.status == KeyStatus::Active {
                db_hints.extend(store.list_local_factor_hints(s.id).await?);
            }
        }
        let (_, canonical_slots) = build_vgdb1_slots_from_rows(
            &db_slots,
            &db_hints,
            Some(header.db_id),
            header.fips_mode(),
            header.kdf_policy,
        )?;
        if canonical_slots != header.unlock_slots {
            ram_pool.close_and_zeroize();
            return Err(ClientError::Store(StoreError::Corrupt));
        }

        let persister = Arc::new(Vgdb1DiskPersister::new(
            path_ref.to_path_buf(),
            header.db_id,
            header.flags,
            header.cipher_suite,
            header.kdf_policy,
            header.chunk_size,
            KeyBytes::new(*local_mk.expose()),
            header.generation,
        )?);
        let persister_trait: Arc<dyn Vgdb1Persister> = persister.clone();
        ram_pool.set_persister(Some(persister_trait));

        Ok(Self {
            store,
            db_id: header.db_id,
            slot_id: matched_slot_id,
            local_tenant_id: Id::from_bytes(header.db_id),
            local_mk: Some(local_mk),
            fips_mode: header.fips_mode(),
            is_vgdb1: true,
            persister: Some(persister),
            db_path: Some(path_ref.to_path_buf()),
        })
    }

    /// Upgrade a legacy plaintext SQLite `.vgdb` at `path` into a whole-file encrypted `VGDB1`
    /// container atomically (`0600` temp file + `fsync` + `rename` + `-wal`/`-shm` cleanup).
    ///
    /// When `fips_mode == true`, refuses if the vault contains any `Ed25519`/`X25519`/`age` key,
    /// `Ed25519` passkey, `Sha1` TOTP/HOTP entry, or `YubiKey`/non-FIPS unlock slot; otherwise
    /// re-seals all inner `VG01` envelopes to `AES-256-GCM` and wraps the database in `VGDB1`
    /// Suite 2 (`AES-256-CTR + HMAC-SHA256`) with `FLAG_FIPS_MODE`.
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if already `VGDB1`, [`ClientError::FipsDisallowed`] if
    /// disallowed algorithms are present under `fips_mode`, or [`ClientError`] on auth/DB/I/O error.
    pub async fn seal_plaintext_vgdb(
        path: impl AsRef<Path>,
        factors: &[LocalFactorInput<'_>],
        fips_mode: bool,
    ) -> Result<Self, ClientError> {
        Self::seal_plaintext_vgdb_with_options(
            path,
            None,
            factors,
            fips_mode,
            None,
            LocalPasswordParams::default(),
        )
        .await
    }

    /// Upgrade a legacy plaintext SQLite `.vgdb` at `path` into `VGDB1` with explicit `slot_id` and
    /// optional [`Vgdb1CipherSuite`] override.
    ///
    /// # Errors
    /// Returns [`ClientError`] on already-sealed DB, `FIPS_MODE` violations, auth failure, or DB/I/O error.
    #[allow(clippy::too_many_lines)]
    pub async fn seal_plaintext_vgdb_with_options(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        fips_mode: bool,
        cipher_suite: Option<Vgdb1CipherSuite>,
        _password_params: LocalPasswordParams,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        validate_vgdb_file_path(path_ref)?;
        ensure_existing_regular_vgdb(path_ref)?;

        match sniff_container_format(path_ref)? {
            DetectedContainer::Vgdb1 => return Err(ClientError::Conflict),
            DetectedContainer::PlainSqlite => {}
        }

        let target_suite = if fips_mode {
            let s = cipher_suite.unwrap_or(Vgdb1CipherSuite::Aes256CtrHmacSha256);
            if !s.is_fips_approved() {
                return Err(ClientError::FipsDisallowed(
                    "XChaCha20-Poly1305 is disallowed in FIPS mode",
                ));
            }
            if factors
                .iter()
                .any(|f| f.kind() == LocalFactorKind::YubiKeyChallenge)
            {
                return Err(ClientError::FipsDisallowed(
                    "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
                ));
            }
            s
        } else {
            cipher_suite.unwrap_or(Vgdb1CipherSuite::XChaCha20Poly1305)
        };

        let mut plain_client = Self::unlock_plain_sqlite(path_ref, slot_id, factors, false).await?;
        verify_store_integrity_and_audit(plain_client.store().provider(), true, false).await?;
        plain_client.store().checkpoint_truncate().await?;

        let db_id = plain_client.db_id;
        let unlocked_slot_id = plain_client.slot_id;
        let local_mk = KeyBytes::new(*plain_client.require_mk()?.expose());
        plain_client.lock();
        drop(plain_client);

        let owned_path = path_ref.to_path_buf();
        let sqlite_bytes =
            tokio::task::spawn_blocking(move || -> Result<Zeroizing<Vec<u8>>, ClientError> {
                let mut f = crate::config::open_regular_nofollow_readonly(&owned_path)?;
                let meta = f
                    .metadata()
                    .map_err(|_| ClientError::Io("failed stating plaintext .vgdb"))?;
                if meta.len() < 100 || meta.len() > vaelguard_seal::MAX_VGDB1_PLAINTEXT_BYTES {
                    return Err(ClientError::InvalidInput(
                        "plaintext .vgdb size out of bounds",
                    ));
                }
                let len_usize = usize::try_from(meta.len())
                    .map_err(|_| ClientError::InvalidInput("plaintext .vgdb size overflow"))?;
                let mut buf = Zeroizing::new(Vec::with_capacity(len_usize + 1));
                std::io::Read::by_ref(&mut f)
                    .take(vaelguard_seal::MAX_VGDB1_PLAINTEXT_BYTES + 1)
                    .read_to_end(&mut buf)
                    .map_err(|_| ClientError::Io("failed reading plaintext .vgdb"))?;
                if buf.len() as u64 > vaelguard_seal::MAX_VGDB1_PLAINTEXT_BYTES {
                    return Err(ClientError::InvalidInput(
                        "plaintext .vgdb exceeds 256 MiB limit",
                    ));
                }
                // Checkpointed legacy `.vgdb` files may still carry WAL header format markers
                // `[18..20] = [2, 2]`. Normalize them to `[1, 1]` in RAM so `sqlite3_deserialize`
                // loads into the non-WAL in-memory pager cleanly after `checkpoint_truncate()`.
                if buf.len() >= 100 && (buf[18] == 2 || buf[19] == 2) {
                    buf[18] = 1;
                    buf[19] = 1;
                }
                Ok(buf)
            })
            .await
            .map_err(|_| ClientError::Io("plaintext read task failed"))??;

        let ram_pool = RamSqlitePool::open_ram_from_bytes(sqlite_bytes).await?;
        let store = open_with_pool(
            VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
            OpenOptions {
                store_kind: StoreKind::LocalSingleUser,
                litestream_managed: false,
                ..OpenOptions::default()
            },
            false,
        )
        .await?;

        let ram_client = Self {
            store,
            db_id,
            slot_id: unlocked_slot_id,
            local_tenant_id: Id::from_bytes(db_id),
            local_mk: Some(KeyBytes::new(*local_mk.expose())),
            fips_mode: false,
            is_vgdb1: true,
            persister: None,
            db_path: Some(path_ref.to_path_buf()),
        };

        if fips_mode {
            ram_client
                .upgrade_ram_envelopes_to_fips(unlocked_slot_id, factors, &local_mk)
                .await?;
        }

        let now = floor_micros(Timestamp::now_utc())?;
        let audit = ram_client.make_audit(
            None,
            "local.seal",
            Some("local_unlock_slot"),
            Some(unlocked_slot_id),
            now,
        );
        ram_client.store.append_audit(audit).await?;

        let snapshot = ram_pool.snapshot_full().await?;
        let flags = if fips_mode { VGDB1_FLAG_FIPS_MODE } else { 0 };
        let kdf_policy = if fips_mode {
            Vgdb1KdfPolicy::Fips
        } else {
            Vgdb1KdfPolicy::Standard
        };
        let (_, unlock_slots) = build_vgdb1_slots_from_rows(
            &snapshot.slots,
            &snapshot.hints,
            Some(db_id),
            fips_mode,
            kdf_policy,
        )?;

        let seal_params = Vgdb1SealParams {
            flags,
            cipher_suite: target_suite,
            kdf_policy,
            chunk_size: DEFAULT_VGDB1_CHUNK_SIZE,
            db_id,
            generation: 1,
            unlock_slots,
        };
        let owned_dest = path_ref.to_path_buf();
        let mk_for_write = KeyBytes::new(*local_mk.expose());
        tokio::task::spawn_blocking(move || {
            write_sealed_vgdb1_locked(
                &owned_dest,
                &seal_params,
                &mk_for_write,
                &snapshot.sqlite_bytes,
                true,
                true,
            )?;
            remove_sqlite_wal_shm_sidecars(&owned_dest);
            Ok::<(), ClientError>(())
        })
        .await
        .map_err(|_| ClientError::Io("VGDB1 seal write task failed"))??;

        let persister = Arc::new(Vgdb1DiskPersister::new(
            path_ref.to_path_buf(),
            db_id,
            flags,
            target_suite,
            kdf_policy,
            DEFAULT_VGDB1_CHUNK_SIZE,
            KeyBytes::new(*local_mk.expose()),
            1,
        )?);
        let persister_trait: Arc<dyn Vgdb1Persister> = persister.clone();
        ram_pool.set_persister(Some(persister_trait));

        let mut final_client = ram_client;
        final_client.fips_mode = fips_mode;
        final_client.persister = Some(persister);
        Ok(final_client)
    }

    #[allow(clippy::too_many_lines)]
    async fn upgrade_ram_envelopes_to_fips(
        &self,
        unlocked_slot_id: Id,
        factors: &[LocalFactorInput<'_>],
        local_mk: &KeyBytes,
    ) -> Result<(), ClientError> {
        let slots = self.store.list_local_unlock_slots().await?;
        let fips_limits = OpenLimits::fips();
        let std_limits = OpenLimits::standard();
        let mut new_active_slot_seal: Option<(Id, Vec<u8>, Vec<u8>)> = None;

        for slot in &slots {
            if slot.status != KeyStatus::Active {
                continue;
            }
            let manifest = FactorManifest::decode(&slot.factor_manifest, &std_limits)?;
            if manifest
                .descriptors
                .iter()
                .any(|d| d.kind() == LocalFactorKind::YubiKeyChallenge)
            {
                return Err(ClientError::FipsDisallowed(
                    "YubiKey HMAC-SHA1 unlock slot must be revoked before sealing as FIPS",
                ));
            }
            if slot.id == unlocked_slot_id {
                let db_id = self.db_id;
                let mk_copy = KeyBytes::new(*local_mk.expose());
                let owned_factors = to_owned_factors(factors);
                let mut fips_descriptors = Vec::with_capacity(manifest.descriptors.len());
                for desc in &manifest.descriptors {
                    let upgraded = match desc {
                        LocalFactorDescriptor::Password { .. } => {
                            let mut fresh_salt = [0u8; 32];
                            getrandom::fill(&mut fresh_salt)
                                .map_err(|_| ClientError::Io("rng failure"))?;
                            LocalFactorDescriptor::PasswordPbkdf2 {
                                iterations: DEFAULT_FIPS_PBKDF2_ITERATIONS,
                                salt: fresh_salt,
                            }
                        }
                        LocalFactorDescriptor::PasswordPbkdf2 { iterations, salt } => {
                            LocalFactorDescriptor::PasswordPbkdf2 {
                                iterations: (*iterations).max(DEFAULT_FIPS_PBKDF2_ITERATIONS),
                                salt: *salt,
                            }
                        }
                        LocalFactorDescriptor::KeyFile { salt }
                        | LocalFactorDescriptor::KeyFileSha256 { salt } => {
                            LocalFactorDescriptor::KeyFileSha256 { salt: *salt }
                        }
                        LocalFactorDescriptor::Fido2HmacSecret { salt } => {
                            LocalFactorDescriptor::Fido2HmacSecret { salt: *salt }
                        }
                        LocalFactorDescriptor::OsKeyring { salt } => {
                            LocalFactorDescriptor::OsKeyring { salt: *salt }
                        }
                        LocalFactorDescriptor::Recovery { salt } => {
                            LocalFactorDescriptor::Recovery { salt: *salt }
                        }
                        LocalFactorDescriptor::YubiKeyChallenge { .. } => {
                            return Err(ClientError::FipsDisallowed(
                                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
                            ));
                        }
                    };
                    fips_descriptors.push(upgraded);
                }
                let fips_manifest = FactorManifest {
                    descriptors: fips_descriptors,
                };
                let (new_manifest, new_wrapped) = tokio::task::spawn_blocking(move || {
                    let borrowed: Vec<LocalFactorInput<'_>> = owned_factors
                        .iter()
                        .map(OwnedLocalFactor::as_input)
                        .collect();
                    seal_local_mk_with_manifest_fips(
                        &db_id,
                        unlocked_slot_id,
                        1,
                        &mk_copy,
                        &fips_manifest,
                        &borrowed,
                    )
                })
                .await
                .map_err(|_| ClientError::Io("FIPS slot re-seal task failed"))??;
                new_active_slot_seal = Some((slot.id, new_manifest, new_wrapped));
            } else {
                // Other active slots must already satisfy FIPS limits (e.g. Recovery/Fido2/PBKDF2>=600k + Aes256Gcm).
                FactorManifest::decode(&slot.factor_manifest, &fips_limits)?;
                VgEnvelope::parse_header(
                    &slot.wrapped_local_mk,
                    KeyKind::SymmetricKey,
                    &fips_limits,
                )?;
            }
        }

        // Scan and re-seal all vaults, key_slots, folders, items, versions, and attachments.
        let vaults = self.list_vaults().await?;
        let mut key_slot_updates: Vec<(Id, Vec<u8>)> = Vec::new();
        let mut folder_updates: Vec<(Id, Vec<u8>)> = Vec::new();
        let mut secret_meta_updates: Vec<(Id, Vec<u8>)> = Vec::new();
        let mut version_updates: Vec<(Id, Vec<u8>)> = Vec::new();
        let mut attachment_updates: Vec<(Id, Vec<u8>, Vec<u8>)> = Vec::new();

        for vault in &vaults {
            let key_slots = self
                .store
                .list_key_slots(self.local_tenant_id, vault.id)
                .await?;
            let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();
            for ks in &key_slots {
                if ks.slot_layer == SlotLayer::VaultDek
                    && ks.principal_kind == PrincipalKind::LocalMk
                    && ks.status != KeyStatus::Revoked
                {
                    let aad = ContextAad::key_slot(
                        ks.tenant_id,
                        ks.vault_id,
                        ks.slot_layer,
                        ks.id,
                        ks.dek_id,
                        ks.dek_epoch,
                        ks.principal_kind,
                        ks.principal_id,
                        ks.recipient_key_id,
                    )?;
                    let (_hdr, pt) = VgEnvelope::open(
                        KeyMaterial::Symmetric(local_mk),
                        KeyKind::SymmetricKey,
                        &std_limits,
                        &aad,
                        &ks.wrapped_dek,
                    )?;
                    let re_sealed = VgEnvelope::seal(
                        &SealConfig::symmetric_fips(),
                        KeyMaterial::Symmetric(local_mk),
                        &HeaderExt {
                            kek_id: Some("local-mk-v1".to_owned()),
                            dek_id: Some(ks.dek_id),
                            dek_epoch: Some(ks.dek_epoch),
                            slot_id: Some(ks.id),
                            ..HeaderExt::default()
                        },
                        &aad,
                        pt.expose(),
                    )?;
                    key_slot_updates.push((ks.id, re_sealed));
                }
            }

            let folders = self
                .store
                .list_folders(self.local_tenant_id, vault.id, true)
                .await?;
            for f in folders {
                let dek = self.unwrap_vault_dek_cached(&key_slots, &mut dek_cache, f.dek_epoch)?;
                let aad = ContextAad::folder_label(
                    f.tenant_id,
                    f.vault_id,
                    f.id,
                    f.dek_epoch,
                    f.row_version,
                )?;
                let (_hdr, pt) = VgEnvelope::open(
                    KeyMaterial::Symmetric(dek),
                    KeyKind::SymmetricKey,
                    &std_limits,
                    &aad,
                    &f.label_cipher,
                )?;
                let re_sealed = VgEnvelope::seal(
                    &SealConfig::symmetric_fips(),
                    KeyMaterial::Symmetric(dek),
                    &HeaderExt::default(),
                    &aad,
                    pt.expose(),
                )?;
                folder_updates.push((f.id, re_sealed));
            }

            let items = self
                .store
                .list_secrets(self.local_tenant_id, vault.id, true)
                .await?;
            for item in items {
                if item.secret_kind == VaultSecretKind::Key
                    && let Ok(km) = self
                        .store
                        .read_key_meta(self.local_tenant_id, vault.id, item.id)
                        .await
                {
                    let alg_lower = km.algorithm.to_ascii_lowercase();
                    if km.key_usage == KeyUsage::Age
                        || km.key_kind.is_some_and(|k| !k.is_fips_allowed())
                        || alg_lower.contains("ed25519")
                        || alg_lower.contains("x25519")
                        || alg_lower == "age"
                    {
                        return Err(ClientError::FipsDisallowed(
                            "Ed25519/X25519/age key present in vault",
                        ));
                    }
                }

                let meta_dek =
                    self.unwrap_vault_dek_cached(&key_slots, &mut dek_cache, item.dek_epoch)?;
                let meta_aad = ContextAad::secret_metadata(
                    item.tenant_id,
                    item.vault_id,
                    item.folder_id,
                    item.secret_kind,
                    item.id,
                    item.dek_epoch,
                    item.row_version,
                )?;
                let (_hdr, meta_pt) = VgEnvelope::open(
                    KeyMaterial::Symmetric(meta_dek),
                    KeyKind::SymmetricKey,
                    &std_limits,
                    &meta_aad,
                    &item.metadata_cipher,
                )?;
                let re_sealed_meta = VgEnvelope::seal(
                    &SealConfig::symmetric_fips(),
                    KeyMaterial::Symmetric(meta_dek),
                    &HeaderExt::default(),
                    &meta_aad,
                    meta_pt.expose(),
                )?;
                secret_meta_updates.push((item.id, re_sealed_meta));

                let raw_versions = list_raw_secret_versions_for_reseal(
                    self.store.provider(),
                    self.local_tenant_id,
                    vault.id,
                    item.id,
                )
                .await?;
                for ver in raw_versions {
                    let ver_dek =
                        self.unwrap_vault_dek_cached(&key_slots, &mut dek_cache, ver.dek_epoch)?;
                    let ver_aad = ContextAad::secret_version(
                        ver.tenant_id,
                        ver.vault_id,
                        ver.secret_kind,
                        ver.secret_id,
                        ver.id,
                        ver.version_num,
                        ver.dek_id,
                        ver.dek_epoch,
                    )?;
                    let (_hdr, ver_pt) = VgEnvelope::open(
                        KeyMaterial::Symmetric(ver_dek),
                        KeyKind::SymmetricKey,
                        &std_limits,
                        &ver_aad,
                        &ver.ciphertext,
                    )?;
                    let decoded_payload =
                        PayloadCodec::decode_for_secret_kind(ver_pt.expose(), ver.secret_kind)?;
                    validate_payload_fips_flag(&decoded_payload, true)?;

                    let re_sealed_ver = VgEnvelope::seal(
                        &SealConfig::symmetric_fips(),
                        KeyMaterial::Symmetric(ver_dek),
                        &HeaderExt {
                            dek_id: Some(ver.dek_id),
                            dek_epoch: Some(ver.dek_epoch),
                            ..HeaderExt::default()
                        },
                        &ver_aad,
                        ver_pt.expose(),
                    )?;
                    version_updates.push((ver.id, re_sealed_ver));
                }

                let att_metas = self
                    .store
                    .list_secret_attachments(self.local_tenant_id, vault.id, item.id)
                    .await?;
                for am in att_metas {
                    let att = self
                        .store
                        .get_secret_attachment(self.local_tenant_id, vault.id, am.id)
                        .await?;
                    let att_dek = self.unwrap_vault_dek_cached(
                        &key_slots,
                        &mut dek_cache,
                        att.meta.dek_epoch,
                    )?;
                    let m_aad = ContextAad::attachment_meta(
                        att.meta.tenant_id,
                        att.meta.vault_id,
                        att.meta.secret_id,
                        att.meta.id,
                        att.meta.dek_id,
                        att.meta.dek_epoch,
                    )?;
                    let (_hdr, m_pt) = VgEnvelope::open(
                        KeyMaterial::Symmetric(att_dek),
                        KeyKind::SymmetricKey,
                        &std_limits,
                        &m_aad,
                        &att.meta.meta_cipher,
                    )?;
                    let re_sealed_m = VgEnvelope::seal(
                        &SealConfig::symmetric_fips(),
                        KeyMaterial::Symmetric(att_dek),
                        &HeaderExt::default(),
                        &m_aad,
                        m_pt.expose(),
                    )?;

                    let d_aad = ContextAad::attachment(
                        att.meta.tenant_id,
                        att.meta.vault_id,
                        att.meta.secret_id,
                        att.meta.id,
                        att.meta.dek_id,
                        att.meta.dek_epoch,
                    )?;
                    let (_hdr, d_pt) = VgEnvelope::open(
                        KeyMaterial::Symmetric(att_dek),
                        KeyKind::SymmetricKey,
                        &OpenLimits::for_attachment(),
                        &d_aad,
                        &att.ciphertext,
                    )?;
                    let re_sealed_d = VgEnvelope::seal(
                        &SealConfig::attachment_fips(),
                        KeyMaterial::Symmetric(att_dek),
                        &HeaderExt {
                            dek_id: Some(att.meta.dek_id),
                            dek_epoch: Some(att.meta.dek_epoch),
                            ..HeaderExt::default()
                        },
                        &d_aad,
                        d_pt.expose(),
                    )?;
                    attachment_updates.push((att.meta.id, re_sealed_m, re_sealed_d));
                }
            }
        }

        // Apply all re-sealed ciphertexts atomically inside one RAM SQLite transaction.
        apply_fips_reseal_batch(
            self.store.provider(),
            FipsResealBatch {
                active_slot_seal: new_active_slot_seal,
                key_slot_updates,
                folder_updates,
                secret_meta_updates,
                version_updates,
                attachment_updates,
            },
        )
        .await?;
        Ok(())
    }

    /// Zeroize `local_mk` in memory and destroy any RAM-only SQLite connection; subsequent
    /// operations return [`ClientError::Locked`].
    pub fn lock(&mut self) {
        self.local_mk = None;
        if let Some(ref p) = self.persister {
            p.wipe_mk();
        }
        if let Some(ram) = self.store.provider().as_ram() {
            ram.close_and_zeroize();
        }
    }

    /// Returns `true` if `local_mk` has been zeroized via [`Self::lock`].
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.local_mk.is_none()
    }

    /// Returns `true` if this vault enforces strict `FIPS_MODE`.
    #[must_use]
    pub const fn is_fips_mode(&self) -> bool {
        self.fips_mode
    }

    /// Returns `true` if this vault is backed by a whole-file `VGDB1` encrypted container.
    #[must_use]
    pub const fn is_vgdb1_container(&self) -> bool {
        self.is_vgdb1
    }

    /// Borrow the underlying [`SqliteVaultStore`].
    #[must_use]
    pub const fn store(&self) -> &SqliteVaultStore<VaultSqlitePool> {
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

    pub(crate) fn validate_payload_for_fips(&self, payload: &Payload) -> Result<(), ClientError> {
        validate_payload_fips_flag(payload, self.fips_mode)
    }

    /// Begin a scoped batch persistence guard for multi-step mutations on `VGDB1` containers
    /// (returns `Ok(None)` on legacy plaintext SQLite pools).
    ///
    /// # Errors
    /// Returns [`ClientError`] if the RAM pool is tainted or closed.
    pub fn begin_batch(&self) -> Result<Option<BatchPersistGuard>, ClientError> {
        match self.store.provider().as_ram() {
            Some(ram) => Ok(Some(ram.begin_batch()?)),
            None => Ok(None),
        }
    }

    /// Construct a [`LocalVaultClient`] from already-opened plain-SQLite parts (used by provider-based unlock).
    pub(crate) const fn from_parts(
        store: SqliteVaultStore<VaultSqlitePool>,
        db_id: [u8; 16],
        slot_id: Id,
        local_tenant_id: Id,
        local_mk: KeyBytes,
        db_path: Option<PathBuf>,
    ) -> Self {
        Self {
            store,
            db_id,
            slot_id,
            local_tenant_id,
            local_mk: Some(local_mk),
            fips_mode: false,
            is_vgdb1: false,
            persister: None,
            db_path,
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
        if validate_slot_label(label).is_err() {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }
        let existing = self.store.list_local_unlock_slots().await?;
        if self.is_vgdb1
            && existing
                .iter()
                .filter(|s| s.status == KeyStatus::Active)
                .count()
                >= MAX_VGDB1_SLOTS
        {
            return Err(ClientError::InvalidInput(
                "maximum 64 active VGDB1 unlock slots reached",
            ));
        }
        let mut now = floor_micros(Timestamp::now_utc())?;
        if let Some(max_ts) = existing.iter().map(|s| s.created_at).max()
            && now <= max_ts
        {
            now = floor_micros(max_ts + Duration::microseconds(1))?;
        }
        let slot_id = Id::now_v7();
        let db_id = self.db_id;
        let fips_mode = self.fips_mode;
        let owned_factors = to_owned_factors(factors);
        let mk_for_seal = KeyBytes::new(*mk.expose());
        let (factor_manifest, wrapped_local_mk) = tokio::task::spawn_blocking(move || {
            let borrowed: Vec<LocalFactorInput<'_>> = owned_factors
                .iter()
                .map(OwnedLocalFactor::as_input)
                .collect();
            if fips_mode {
                combine_factors_and_seal_local_mk_fips(
                    &db_id,
                    slot_id,
                    1,
                    &mk_for_seal,
                    &borrowed,
                    DEFAULT_FIPS_PBKDF2_ITERATIONS,
                )
            } else {
                combine_factors_and_seal_local_mk(
                    &db_id,
                    slot_id,
                    1,
                    &mk_for_seal,
                    &borrowed,
                    password_params,
                    CipherId::XChaCha20Poly1305,
                )
            }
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
            &self.seal_config_symmetric(),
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
            &self.open_limits(),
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
            &self.seal_config_symmetric(),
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
        Self::folder_to_dto_with_limits(&folder, &dek, &self.open_limits())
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
            out.push(Self::folder_to_dto_with_limits(
                &f,
                dek,
                &self.open_limits(),
            )?);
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
    pub async fn create_secret(
        &self,
        vault_id: Id,
        req: CreateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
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
        let secret_id = req.id.unwrap_or_else(Id::now_v7);
        let version_id = req.version_id.unwrap_or_else(Id::now_v7);

        let payload_dto = req
            .payload
            .ok_or(ClientError::InvalidInput("missing payload"))?;
        if payload_dto.secret_kind() != req.secret_kind {
            return Err(ClientError::InvalidInput("secret_kind mismatch"));
        }
        let payload = payload_dto.into_payload()?;
        self.validate_payload_for_fips(&payload)?;
        let encoded_payload = PayloadCodec::encode(&payload)?;

        let (key_meta, cert_meta) = build_local_aux_meta_for_mode(
            self.local_tenant_id,
            vault_id,
            secret_id,
            req.secret_kind,
            &payload,
            req.key_meta.as_ref(),
            req.cert_meta.as_ref(),
            now,
            false,
            self.fips_mode,
        )?;

        let ver_aad = ContextAad::secret_version(
            self.local_tenant_id,
            vault_id,
            req.secret_kind,
            secret_id,
            version_id,
            1,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::SecretMetadata(SecretMetadataBody {
            path: path.clone(),
            folder_id: req.folder_id,
            title: SecretText::new(req.title.as_deref().unwrap_or("")),
            tags: req.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(req.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::secret_metadata(
            self.local_tenant_id,
            vault_id,
            req.folder_id,
            req.secret_kind,
            secret_id,
            vault.current_dek_epoch,
            1,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let secret = VaultSecret {
            id: secret_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            folder_id: req.folder_id,
            secret_kind: req.secret_kind,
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
        let version = VaultSecretVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            secret_id,
            secret_kind: req.secret_kind,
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
            Some(secret_id),
            now,
        );

        let login_index = build_local_login_index(
            &dek,
            self.local_tenant_id,
            vault_id,
            secret_id,
            vault.current_dek_epoch,
            &payload,
        )?;
        let (key_usage, key_kind) = key_meta
            .as_ref()
            .map_or((None, None), |km| (Some(km.key_usage), km.key_kind));

        self.store
            .create_secret(CreateSecretRequest {
                secret: secret.clone(),
                version,
                key_meta,
                cert_meta,
                login_index,
                audit: Some(audit),
            })
            .await?;

        let mut dto = Self::secret_to_summary_with_limits(&secret, &dek, &self.open_limits())?;
        dto.key_usage = key_usage;
        dto.key_kind = key_kind;
        Ok(dto)
    }

    /// Update a secret in a local vault (appends a new version and re-seals metadata).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, optimistic conflict, validation, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn update_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        req: UpdateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let existing = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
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
        if payload_dto.secret_kind() != existing.secret_kind {
            return Err(ClientError::InvalidInput("secret_kind mismatch"));
        }
        let payload = payload_dto.into_payload()?;
        let encoded_payload = PayloadCodec::encode(&payload)?;
        let (key_meta, cert_meta) = build_local_aux_meta_for_mode(
            self.local_tenant_id,
            vault_id,
            secret_id,
            existing.secret_kind,
            &payload,
            req.key_meta.as_ref(),
            req.cert_meta.as_ref(),
            now,
            false,
            self.fips_mode,
        )?;

        let ver_aad = ContextAad::secret_version(
            self.local_tenant_id,
            vault_id,
            existing.secret_kind,
            secret_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::SecretMetadata(SecretMetadataBody {
            path: new_path.clone(),
            folder_id: req.folder_id,
            title: SecretText::new(req.title.as_deref().unwrap_or("")),
            tags: req.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(req.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::secret_metadata(
            self.local_tenant_id,
            vault_id,
            req.folder_id,
            existing.secret_kind,
            secret_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultSecretVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            secret_id,
            secret_kind: existing.secret_kind,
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
            Some(secret_id),
            now,
        );
        let login_index = build_local_login_index(
            &dek,
            self.local_tenant_id,
            vault_id,
            secret_id,
            vault.current_dek_epoch,
            &payload,
        )?;
        let (key_usage, key_kind) = key_meta
            .as_ref()
            .map_or((None, None), |km| (Some(km.key_usage), km.key_kind));

        self.store
            .put_secret_version(PutSecretVersionRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                secret_id,
                new_version,
                new_folder_id: req.folder_id,
                new_path,
                new_title: None,
                new_metadata_cipher: metadata_cipher,
                key_meta,
                cert_meta,
                login_index,
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                expected_row_version: req.expected_row_version,
                now,
                audit: Some(audit),
            })
            .await?;

        let updated = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let mut dto = Self::secret_to_summary_with_limits(&updated, &dek, &self.open_limits())?;
        if dto.secret_kind == VaultSecretKind::Key {
            if key_usage.is_some() {
                dto.key_usage = key_usage;
                dto.key_kind = key_kind;
            } else if let Ok(km) = self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, secret_id)
                .await
            {
                dto.key_usage = Some(km.key_usage);
                dto.key_kind = km.key_kind;
            }
        }
        Ok(dto)
    }

    /// List secret metadata in a local vault (decrypting `metadata_cipher` only, never secret payload).
    ///
    /// Populates `key_usage` and `key_kind` on `Key` items in a single batch query (no N+1 lookups).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_secrets(
        &self,
        vault_id: Id,
        kind: Option<VaultSecretKind>,
        include_deleted: bool,
        query: Option<&str>,
    ) -> Result<Vec<SecretSummaryDto>, ClientError> {
        let _ = self.require_mk()?;
        let items = self
            .store
            .list_secrets(self.local_tenant_id, vault_id, include_deleted)
            .await?;
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let has_keys = items.iter().any(|item| {
            item.secret_kind == VaultSecretKind::Key
                && kind.is_none_or(|k| k == VaultSecretKind::Key)
        });
        let key_meta_map: HashMap<Id, (KeyUsage, Option<CoreKeyKind>)> = if has_keys {
            self.store
                .list_secret_key_meta(self.local_tenant_id, vault_id)
                .await?
                .into_iter()
                .map(|(id, usage, kkind)| (id, (usage, kkind)))
                .collect()
        } else {
            HashMap::new()
        };
        let mut slots: Option<Vec<VaultKeySlot>> = None;
        let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();
        let q_lower = query.map(str::to_ascii_lowercase);
        let mut out = Vec::new();
        for item in items {
            if let Some(k) = kind
                && item.secret_kind != k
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
            let mut dto = Self::secret_to_summary_with_limits(&item, dek, &self.open_limits())?;
            if let Some(&(usage, kkind)) = key_meta_map.get(&item.id) {
                dto.key_usage = Some(usage);
                dto.key_kind = kkind;
            }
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

    /// Fetch secret metadata + aux metadata + links (never secret payload).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing secret, or DB failure.
    pub async fn get_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<SecretDetailDto, ClientError> {
        let _ = self.require_mk()?;
        let item = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let mut summary = Self::secret_to_summary_with_limits(&item, &dek, &self.open_limits())?;

        let key_meta = if item.secret_kind == VaultSecretKind::Key {
            match self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, secret_id)
                .await
            {
                Ok(km) => {
                    summary.key_usage = Some(km.key_usage);
                    summary.key_kind = km.key_kind;
                    Some(KeyMetaDto {
                        key_usage: km.key_usage,
                        key_kind: km.key_kind,
                        visibility: km.visibility,
                        algorithm: km.algorithm,
                        fingerprint: km.fingerprint,
                        public_blob: km.public_blob.map(vaelguard_core::api::Base64Bytes),
                        comment: km.comment,
                        revoked_at: km.revoked_at.map(format_rfc3339_micros).transpose()?,
                        row_version: km.row_version,
                    })
                }
                Err(StoreError::NotFound) => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };

        let cert_meta = if item.secret_kind == VaultSecretKind::Certificate {
            match self
                .store
                .read_cert_meta(self.local_tenant_id, vault_id, secret_id)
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
            .list_secret_links(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let mut links = Vec::with_capacity(links_raw.len());
        for l in links_raw {
            links.push(SecretLinkDto {
                link_kind: l.link_kind,
                source_id: l.source_id,
                source_kind: l.source_kind,
                target_id: l.target_id,
                target_kind: l.target_kind,
                created_at: format_rfc3339_micros(l.created_at)?,
            });
        }

        Ok(SecretDetailDto {
            secret: summary,
            field_manifest: None,
            key_meta,
            cert_meta,
            links,
        })
    }

    /// Decrypt and return a secret's payload as an API DTO, appending a `vault_audit` `item.reveal` entry.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if the key is revoked, [`ClientError::Locked`] if
    /// locked, or [`ClientError`] on decryption/DB failure.
    pub async fn reveal_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        version_num: Option<u64>,
    ) -> Result<VaultPayloadDto, ClientError> {
        let payload = self
            .reveal_secret_payload(vault_id, secret_id, version_num)
            .await?;
        Ok(VaultPayloadDto::from_payload(payload)?)
    }

    /// Decrypt and return a domain [`Payload`] (supporting all 6 secret kinds including `Passkey` and
    /// `CODEC_VERSION = 2` [`Payload::Extended`]), appending a `vault_audit` `item.reveal` entry.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if the key is revoked, [`ClientError::Locked`] if
    /// locked, or [`ClientError`] on decryption/DB failure.
    pub async fn reveal_secret_payload(
        &self,
        vault_id: Id,
        secret_id: Id,
        version_num: Option<u64>,
    ) -> Result<Payload, ClientError> {
        let payload = self
            .reveal_secret_payload_raw(vault_id, secret_id, version_num, true)
            .await?;
        let now = floor_micros(Timestamp::now_utc())?;
        self.store
            .append_audit(self.make_audit(
                Some(vault_id),
                "item.reveal",
                Some("item"),
                Some(secret_id),
                now,
            ))
            .await?;
        Ok(payload)
    }

    /// Decrypt a secret's [`Payload`] for an already-audited service-account / daemon operation.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if revoked, [`ClientError::Locked`] if locked, or
    /// [`ClientError`] on decryption/DB failure.
    pub async fn reveal_secret_payload_for_agent(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Payload, ClientError> {
        self.reveal_secret_payload_raw(vault_id, secret_id, None, false)
            .await
    }

    pub(crate) async fn reveal_secret_payload_raw(
        &self,
        vault_id: Id,
        secret_id: Id,
        version_num: Option<u64>,
        audit_denied_on_revoked: bool,
    ) -> Result<Payload, ClientError> {
        let _ = self.require_mk()?;
        let version = match self
            .store
            .get_secret_version(self.local_tenant_id, vault_id, secret_id, version_num)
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
                            subject_id: Some(secret_id),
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
        let aad = ContextAad::secret_version(
            version.tenant_id,
            version.vault_id,
            version.secret_kind,
            version.secret_id,
            version.id,
            version.version_num,
            version.dek_id,
            version.dek_epoch,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &self.open_limits(),
            &aad,
            &version.ciphertext,
        )?;
        Ok(PayloadCodec::decode_for_secret_kind(
            pt.expose(),
            version.secret_kind,
        )?)
    }

    /// List version metadata history for a local secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secret_versions(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretVersionMeta>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_secret_versions(self.local_tenant_id, vault_id, secret_id)
            .await?)
    }

    /// Decrypt and return a specific historical version (`version_no >= 1`) of a local item
    /// across `Secret`, `Login`, `Certificate`, `Key`, `Note`, and `Passkey`, appending a
    /// `vault_audit` `item.reveal` entry.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if the key is revoked, [`ClientError::NotFound`] if
    /// `version_no` does not exist, or [`ClientError`] on lock/decryption/DB failure.
    pub async fn reveal_secret_version(
        &self,
        vault_id: Id,
        secret_id: Id,
        version_no: u64,
    ) -> Result<Payload, ClientError> {
        if version_no == 0 {
            return Err(ClientError::InvalidInput("version_no must be >= 1"));
        }
        self.reveal_secret_payload(vault_id, secret_id, Some(version_no))
            .await
    }

    /// Restore an older payload version (`version_no >= 1`) by decrypting it and writing a new
    /// latest version (`current_version_num + 1`), re-deriving and atomically updating
    /// `vault_key_meta`, `vault_cert_meta`, `vault_login_index`, and `vault_passkey_index` to
    /// match the restored version.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if the key is revoked, [`ClientError::Conflict`] on
    /// optimistic `row_version` mismatch or trashed item, or [`ClientError`] on lock/DB error.
    #[allow(clippy::too_many_lines)]
    pub async fn restore_secret_version(
        &self,
        vault_id: Id,
        secret_id: Id,
        version_no: u64,
        expected_row_version: u64,
    ) -> Result<SecretSummaryDto, ClientError> {
        if version_no == 0 {
            return Err(ClientError::InvalidInput("version_no must be >= 1"));
        }
        let _ = self.require_mk()?;
        let vault = self.get_vault(vault_id).await?;
        let existing = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        if existing.deleted_at.is_some() || existing.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }

        let restored_payload = self
            .reveal_secret_payload_raw(vault_id, secret_id, Some(version_no), true)
            .await?;
        self.validate_payload_for_fips(&restored_payload)?;
        let encoded_payload = PayloadCodec::encode(&restored_payload)?;

        let cur_dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let existing_dek = self.unwrap_vault_dek(vault_id, existing.dek_epoch).await?;
        let existing_summary =
            Self::secret_to_summary_with_limits(&existing, &existing_dek, &self.open_limits())?;

        let next_ver_num = existing
            .current_version_num
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let next_row_ver = existing
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let version_id = Id::now_v7();
        let now = floor_micros(Timestamp::now_utc())?;

        let cert_meta_in = if existing.secret_kind == VaultSecretKind::Certificate {
            if let Payload::Certificate(cb) = unwrap_extended_inner(&restored_payload) {
                let parsed = parse_cert_metadata(&cb.leaf, Some(cb.encoding))
                    .map_err(|_| ClientError::InvalidInput("restored certificate is invalid"))?;
                Some(cert_meta_input_from_parsed(&parsed)?)
            } else {
                None
            }
        } else {
            None
        };

        let (key_meta, cert_meta) = build_local_aux_meta_for_mode(
            self.local_tenant_id,
            vault_id,
            secret_id,
            existing.secret_kind,
            &restored_payload,
            None,
            cert_meta_in.as_ref(),
            now,
            false,
            self.fips_mode,
        )?;
        let (key_usage, key_kind) = key_meta
            .as_ref()
            .map_or((None, None), |km| (Some(km.key_usage), km.key_kind));

        let ver_aad = ContextAad::secret_version(
            self.local_tenant_id,
            vault_id,
            existing.secret_kind,
            secret_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&cur_dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::SecretMetadata(SecretMetadataBody {
            path: existing.path.clone(),
            folder_id: existing.folder_id,
            title: SecretText::new(existing_summary.title.as_deref().unwrap_or("")),
            tags: existing_summary
                .tags
                .into_iter()
                .map(SecretText::new)
                .collect(),
            summary: SecretText::new(existing_summary.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::secret_metadata(
            self.local_tenant_id,
            vault_id,
            existing.folder_id,
            existing.secret_kind,
            secret_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&cur_dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultSecretVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            secret_id,
            secret_kind: existing.secret_kind,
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
        let login_index = build_local_login_index(
            &cur_dek,
            self.local_tenant_id,
            vault_id,
            secret_id,
            vault.current_dek_epoch,
            &restored_payload,
        )?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.restore_version",
            Some("item"),
            Some(secret_id),
            now,
        );
        let passkey_idx =
            if let Payload::Passkey(ref pk) = *unwrap_extended_inner(&restored_payload) {
                Some(build_passkey_index(
                    &cur_dek,
                    self.local_tenant_id,
                    vault_id,
                    secret_id,
                    vault.current_dek_epoch,
                    pk,
                )?)
            } else {
                None
            };
        self.store
            .put_secret_version_with_passkey_index(
                PutSecretVersionRequest {
                    tenant_id: self.local_tenant_id,
                    vault_id,
                    secret_id,
                    new_version,
                    new_folder_id: existing.folder_id,
                    new_path: existing.path.clone(),
                    new_title: None,
                    new_metadata_cipher: metadata_cipher,
                    key_meta,
                    cert_meta,
                    login_index,
                    updated_by_kind: ActorKind::User,
                    updated_by_id: Some(self.local_tenant_id),
                    expected_row_version,
                    now,
                    audit: Some(audit),
                },
                passkey_idx.as_ref(),
            )
            .await?;

        let updated = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let mut dto = Self::secret_to_summary_with_limits(&updated, &cur_dek, &self.open_limits())?;
        dto.key_usage = key_usage;
        dto.key_kind = key_kind;
        Ok(dto)
    }

    /// Soft-delete (Trash) a local secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn trash_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.trash",
            Some("item"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .soft_delete_secret(
                self.local_tenant_id,
                vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Restore a trashed local secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn restore_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.restore",
            Some("item"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .restore_secret(
                self.local_tenant_id,
                vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Hard-purge a local secret and its ciphertext versions.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, link conflict, or DB failure.
    pub async fn purge_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.purge",
            Some("item"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .purge_secret(
                self.local_tenant_id,
                vault_id,
                secret_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Revoke a `Key` secret inside a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn revoke_key_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        expected_key_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "key.revoke",
            Some("key"),
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .revoke_key(
                self.local_tenant_id,
                vault_id,
                secret_id,
                expected_key_row_version,
                self.store
                    .get_secret(self.local_tenant_id, vault_id, secret_id)
                    .await?
                    .row_version,
                ActorKind::User,
                Some(self.local_tenant_id),
                now,
                Some(audit),
            )
            .await?)
    }

    /// Create a directional link between two secrets in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, kind mismatch, or DB failure.
    pub async fn create_link(
        &self,
        vault_id: Id,
        link_kind: SecretLinkKind,
        source_id: Id,
        source_kind: VaultSecretKind,
        target_id: Id,
        target_kind: VaultSecretKind,
    ) -> Result<VaultSecretLink, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let link = VaultSecretLink {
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
        self.store.create_secret_link(&link, Some(audit)).await?;
        Ok(link)
    }

    /// Delete a secret link in a local vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing link, or DB failure.
    pub async fn delete_link(
        &self,
        vault_id: Id,
        link_kind: SecretLinkKind,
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
            .delete_secret_link(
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

    /// List links in a local vault (optionally filtered to `secret_id`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_links(
        &self,
        vault_id: Id,
        secret_id: Option<Id>,
    ) -> Result<Vec<VaultSecretLink>, ClientError> {
        let _ = self.require_mk()?;
        match secret_id {
            Some(id) => Ok(self
                .store
                .list_secret_links(self.local_tenant_id, vault_id, id)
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
            .get_secret_by_path(self.local_tenant_id, vault.id, uri.kind, &uri.path)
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
        let payload = self.reveal_secret_payload(vault.id, item.id, None).await?;
        extract_vg_field_from_payload(payload, uri.field.as_deref())
    }

    /// Create a crash-safe backup at `dest_path` preserving container format (`VGDB1` -> atomic
    /// `0600` encrypted `VGDB1` via fresh `file_salt`; plaintext SQLite -> `VACUUM INTO`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, invalid path, `FIPS_MODE` violated, or backup fails.
    pub async fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<(), ClientError> {
        let mk = self.require_mk()?;
        let dest = dest_path.as_ref();
        if self.is_vgdb1 {
            let Some(ram) = self.store.provider().as_ram() else {
                return Err(ClientError::Store(StoreError::Store));
            };
            let Some(ref persister) = self.persister else {
                return Err(ClientError::Store(StoreError::Store));
            };
            verify_store_integrity_and_audit(self.store.provider(), false, false).await?;
            let snapshot = ram.snapshot_full().await?;
            let (_, unlock_slots) = build_vgdb1_slots_from_rows(
                &snapshot.slots,
                &snapshot.hints,
                Some(self.db_id),
                persister.fips_mode(),
                persister.kdf_policy(),
            )?;
            let params = Vgdb1SealParams {
                flags: if persister.fips_mode() {
                    VGDB1_FLAG_FIPS_MODE
                } else {
                    0
                },
                cipher_suite: persister.cipher_suite(),
                kdf_policy: persister.kdf_policy(),
                chunk_size: persister.chunk_size(),
                db_id: self.db_id,
                generation: 1,
                unlock_slots,
            };
            let dest_owned = dest.to_path_buf();
            let mk_copy = KeyBytes::new(*mk.expose());
            tokio::task::spawn_blocking(move || {
                write_sealed_vgdb1_locked(
                    &dest_owned,
                    &params,
                    &mk_copy,
                    &snapshot.sqlite_bytes,
                    false,
                    false,
                )
            })
            .await
            .map_err(|_| ClientError::Io("VGDB1 backup task failed"))??;
            return Ok(());
        }
        if self.fips_mode {
            return Err(ClientError::FipsDisallowed(
                "plaintext SQLite backup is disallowed in FIPS mode",
            ));
        }
        self.store.backup_to(dest).await?;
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
            &self.open_limits(),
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
            &self.seal_config_symmetric(),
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

    /// Derive a unique canonical [`VaultPath`] from `folder_id`'s ancestor group names and
    /// `title` using [`derive_canonical_path`], appending `-2`, `-3`, …, `-1000` (or fallback
    /// `-<uuid8>`) on collision against live items of `kind` in `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, missing/deleted folder, depth > 8, invalid title, or DB error.
    pub async fn derive_unique_path(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        kind: VaultSecretKind,
        title: &str,
    ) -> Result<VaultPath, ClientError> {
        let (_, path) = self
            .derive_unique_title_and_path_excluding(vault_id, folder_id, kind, title, None)
            .await?;
        Ok(path)
    }

    async fn derive_unique_title_and_path_excluding(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        kind: VaultSecretKind,
        title: &str,
        exclude_secret_id: Option<Id>,
    ) -> Result<(String, VaultPath), ClientError> {
        let _ = self.require_mk()?;
        let folders = self
            .store
            .list_folders(self.local_tenant_id, vault_id, false)
            .await?;
        let folder_map: HashMap<Id, VaultFolder> = folders.into_iter().map(|f| (f.id, f)).collect();
        let mut slots: Option<Vec<VaultKeySlot>> = None;
        let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();

        let mut ancestor_names = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = folder_id;
        while let Some(fid) = cur {
            if ancestor_names.len() >= MAX_FOLDER_DEPTH || !seen.insert(fid) {
                return Err(ClientError::Conflict);
            }
            let f = folder_map.get(&fid).ok_or(ClientError::NotFound)?;
            let slots_ref = if let Some(s) = slots.as_deref() {
                s
            } else {
                let loaded = self
                    .store
                    .list_key_slots(self.local_tenant_id, vault_id)
                    .await?;
                slots.insert(loaded).as_slice()
            };
            let dek = self.unwrap_vault_dek_cached(slots_ref, &mut dek_cache, f.dek_epoch)?;
            let dto = Self::folder_to_dto_with_limits(f, dek, &self.open_limits())?;
            let name = dto
                .name
                .filter(|n| !n.trim().is_empty())
                .ok_or(ClientError::InvalidInput("folder has empty name"))?;
            ancestor_names.push(name);
            cur = f.parent_id;
        }
        ancestor_names.reverse();
        let ancestor_refs: Vec<&str> = ancestor_names.iter().map(String::as_str).collect();

        let live_items = self
            .store
            .list_secrets(self.local_tenant_id, vault_id, false)
            .await?;
        let taken: HashSet<String> = live_items
            .into_iter()
            .filter(|item| item.secret_kind == kind && Some(item.id) != exclude_secret_id)
            .map(|item| item.path.as_str().to_owned())
            .collect();

        resolve_unique_title_and_path(&ancestor_refs, title, &taken)
    }

    /// Rename and/or move a group (folder), decrypting subtree folder labels and descendant
    /// items' `SecretMetadataBody`s, recomputing canonical paths, re-sealing envelopes for
    /// `row_version + 1`, and committing everything atomically via `update_folder_and_cascade_paths`.
    ///
    /// Does NOT create new `vault_secret_versions` rows and handles revoked keys and trashed items.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, cycle/depth violation, invalid icon/name, conflict, or DB failure.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    pub async fn rename_or_move_folder(
        &self,
        vault_id: Id,
        folder_id: Id,
        new_parent_id: Option<Id>,
        new_name: &str,
        new_icon_id: Option<&str>,
        new_notes: Option<&str>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let _ = slugify_segment(new_name)?;
        if let Some(icon_str) = new_icon_id {
            validate_icon_id(icon_str)?;
        }

        let folders = self
            .store
            .list_folders(self.local_tenant_id, vault_id, true)
            .await?;
        let folder_map: HashMap<Id, VaultFolder> = folders.into_iter().map(|f| (f.id, f)).collect();
        let target_folder = folder_map.get(&folder_id).ok_or(ClientError::NotFound)?;
        if target_folder.deleted_at.is_some() || target_folder.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }

        let slots = self
            .store
            .list_key_slots(self.local_tenant_id, vault_id)
            .await?;
        let mut dek_cache: HashMap<u32, KeyBytes> = HashMap::new();

        // Collect and validate ancestor folder chain above `new_parent_id`.
        let mut parent_names = Vec::new();
        let mut visited_ancestors = HashSet::from([folder_id]);
        let mut cur_parent = new_parent_id;
        while let Some(pid) = cur_parent {
            if parent_names.len() >= MAX_FOLDER_DEPTH || !visited_ancestors.insert(pid) {
                return Err(ClientError::Conflict);
            }
            let pf = folder_map.get(&pid).ok_or(ClientError::Conflict)?;
            if pf.deleted_at.is_some() {
                return Err(ClientError::Conflict);
            }
            let dek = self.unwrap_vault_dek_cached(&slots, &mut dek_cache, pf.dek_epoch)?;
            let dto = Self::folder_to_dto_with_limits(pf, dek, &self.open_limits())?;
            let pname = dto
                .name
                .filter(|n| !n.trim().is_empty())
                .ok_or(ClientError::InvalidInput("ancestor folder has empty name"))?;
            parent_names.push(pname);
            cur_parent = pf.parent_id;
        }
        parent_names.reverse();

        // Collect subtree folders rooted at `folder_id` and compute ancestor name list per folder.
        let mut children_map: HashMap<Option<Id>, Vec<Id>> = HashMap::new();
        for f in folder_map.values() {
            children_map.entry(f.parent_id).or_default().push(f.id);
        }

        let mut folder_ancestors: HashMap<Id, Vec<String>> = HashMap::new();
        let mut root_names = parent_names;
        root_names.push(new_name.to_owned());
        if root_names.len() > MAX_FOLDER_DEPTH {
            return Err(ClientError::Conflict);
        }
        folder_ancestors.insert(folder_id, root_names.clone());

        let mut stack = vec![(folder_id, root_names)];
        while let Some((fid, anc)) = stack.pop() {
            if let Some(children) = children_map.get(&Some(fid)) {
                for &cid in children {
                    if anc.len() >= MAX_FOLDER_DEPTH || folder_ancestors.contains_key(&cid) {
                        return Err(ClientError::Conflict);
                    }
                    let cf = folder_map.get(&cid).ok_or(ClientError::Conflict)?;
                    let dek = self.unwrap_vault_dek_cached(&slots, &mut dek_cache, cf.dek_epoch)?;
                    let dto = Self::folder_to_dto_with_limits(cf, dek, &self.open_limits())?;
                    let cname = dto
                        .name
                        .filter(|n| !n.trim().is_empty())
                        .ok_or(ClientError::InvalidInput("subfolder has empty name"))?;
                    let mut child_anc = anc.clone();
                    child_anc.push(cname);
                    folder_ancestors.insert(cid, child_anc.clone());
                    stack.push((cid, child_anc));
                }
            }
        }

        // Re-seal target folder's label_cipher for `row_version + 1`.
        let next_folder_row_ver = target_folder
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let folder_dek =
            self.unwrap_vault_dek_cached(&slots, &mut dek_cache, target_folder.dek_epoch)?;
        let encoded_label = PayloadCodec::encode(&Payload::FolderLabel(FolderLabelBody {
            name: SecretText::new(new_name),
            icon: SecretText::new(new_icon_id.unwrap_or("")),
            notes: SecretText::new(new_notes.unwrap_or("")),
        }))?;
        let label_aad = ContextAad::folder_label(
            target_folder.tenant_id,
            target_folder.vault_id,
            target_folder.id,
            target_folder.dek_epoch,
            next_folder_row_ver,
        )?;
        let new_label_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(folder_dek),
            &HeaderExt::default(),
            &label_aad,
            encoded_label.expose(),
        )?;

        // Load all items so we track outside live paths AND update every subtree item (live + trashed).
        let all_items = self
            .store
            .list_secrets(self.local_tenant_id, vault_id, true)
            .await?;
        let mut taken_by_kind: HashMap<VaultSecretKind, HashSet<String>> = HashMap::new();
        let mut subtree_items = Vec::new();
        for item in all_items {
            let in_subtree = item
                .folder_id
                .is_some_and(|fid| folder_ancestors.contains_key(&fid));
            if in_subtree {
                subtree_items.push(item);
            } else if item.deleted_at.is_none() {
                taken_by_kind
                    .entry(item.secret_kind)
                    .or_default()
                    .insert(item.path.as_str().to_owned());
            }
        }

        // Process live subtree items first in deterministic creation order so suffix allocation is stable.
        subtree_items.sort_by_key(|item| (item.deleted_at.is_some(), item.created_at, item.id));

        let mut descendant_updates = Vec::with_capacity(subtree_items.len());
        for item in subtree_items {
            let fid = item.folder_id.ok_or(ClientError::Conflict)?;
            let anc = folder_ancestors.get(&fid).ok_or(ClientError::Conflict)?;
            let anc_refs: Vec<&str> = anc.iter().map(String::as_str).collect();

            let item_dek = self.unwrap_vault_dek_cached(&slots, &mut dek_cache, item.dek_epoch)?;
            let old_aad = ContextAad::secret_metadata(
                item.tenant_id,
                item.vault_id,
                item.folder_id,
                item.secret_kind,
                item.id,
                item.dek_epoch,
                item.row_version,
            )?;
            let (_hdr, pt) = VgEnvelope::open(
                KeyMaterial::Symmetric(item_dek),
                KeyKind::SymmetricKey,
                &self.open_limits(),
                &old_aad,
                &item.metadata_cipher,
            )?;
            let Payload::SecretMetadata(meta) = PayloadCodec::decode(pt.expose())? else {
                return Err(ClientError::Store(StoreError::Corrupt));
            };
            let fallback_slug = item
                .path
                .as_str()
                .rsplit('/')
                .next()
                .unwrap_or("item")
                .to_owned();
            let item_title = if meta.title.is_empty() {
                fallback_slug
            } else {
                meta.title.as_str().to_owned()
            };

            let taken = taken_by_kind.entry(item.secret_kind).or_default();
            let (_resolved_title, new_path) =
                resolve_unique_title_and_path(&anc_refs, &item_title, taken)?;
            if item.deleted_at.is_none() {
                taken.insert(new_path.as_str().to_owned());
            }

            let next_item_row_ver = item
                .row_version
                .checked_add(1)
                .ok_or(ClientError::Conflict)?;
            let new_meta = Payload::SecretMetadata(SecretMetadataBody {
                path: new_path.clone(),
                folder_id: item.folder_id,
                title: meta.title,
                tags: meta.tags,
                summary: meta.summary,
            });
            let encoded_meta = PayloadCodec::encode(&new_meta)?;
            let new_aad = ContextAad::secret_metadata(
                item.tenant_id,
                item.vault_id,
                item.folder_id,
                item.secret_kind,
                item.id,
                item.dek_epoch,
                next_item_row_ver,
            )?;
            let new_metadata_cipher = VgEnvelope::seal(
                &self.seal_config_symmetric(),
                KeyMaterial::Symmetric(item_dek),
                &HeaderExt::default(),
                &new_aad,
                encoded_meta.expose(),
            )?;

            descendant_updates.push(CascadeItemPathUpdate {
                secret_id: item.id,
                new_path,
                new_metadata_cipher,
                expected_row_version: item.row_version,
            });
        }

        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "folder.cascade_update",
            Some("folder"),
            Some(folder_id),
            now,
        );
        Ok(self
            .store
            .update_folder_and_cascade_paths(UpdateFolderCascadeRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                folder_id,
                new_parent_id,
                new_icon_id: new_icon_id.map(str::to_owned),
                new_label_cipher,
                expected_folder_row_version: expected_row_version,
                descendant_items: descendant_updates,
                now,
                audit: Some(audit),
            })
            .await?)
    }

    /// Move a secret to `new_folder_id` and/or rename its `title`, deriving a unique canonical
    /// `VaultPath` and re-sealing `metadata_cipher` WITHOUT creating a new `vault_secret_versions` row.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid title, missing folder, conflict, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn move_or_rename_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        new_folder_id: Option<Id>,
        new_title: &str,
        expected_row_version: u64,
    ) -> Result<SecretSummaryDto, ClientError> {
        let _ = self.require_mk()?;
        let _ = slugify_segment(new_title)?;
        let existing = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        if existing.deleted_at.is_some() || existing.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let next_row_ver = existing
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let dek = self.unwrap_vault_dek(vault_id, existing.dek_epoch).await?;

        let old_aad = ContextAad::secret_metadata(
            existing.tenant_id,
            existing.vault_id,
            existing.folder_id,
            existing.secret_kind,
            existing.id,
            existing.dek_epoch,
            existing.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &self.open_limits(),
            &old_aad,
            &existing.metadata_cipher,
        )?;
        let Payload::SecretMetadata(old_meta) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };

        let (_, new_path) = self
            .derive_unique_title_and_path_excluding(
                vault_id,
                new_folder_id,
                existing.secret_kind,
                new_title,
                Some(secret_id),
            )
            .await?;

        let new_meta = Payload::SecretMetadata(SecretMetadataBody {
            path: new_path.clone(),
            folder_id: new_folder_id,
            title: SecretText::new(new_title),
            tags: old_meta.tags,
            summary: old_meta.summary,
        });
        let encoded_meta = PayloadCodec::encode(&new_meta)?;
        let new_aad = ContextAad::secret_metadata(
            existing.tenant_id,
            existing.vault_id,
            new_folder_id,
            existing.secret_kind,
            existing.id,
            existing.dek_epoch,
            next_row_ver,
        )?;
        let new_metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &new_aad,
            encoded_meta.expose(),
        )?;

        let now = floor_micros(Timestamp::now_utc())?;
        let audit = self.make_audit(
            Some(vault_id),
            "item.move_rename",
            Some("item"),
            Some(secret_id),
            now,
        );
        self.store
            .update_secret_metadata(UpdateSecretMetadataRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                secret_id,
                new_folder_id,
                new_path,
                new_title: None,
                new_metadata_cipher,
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                expected_row_version,
                now,
                audit: Some(audit),
            })
            .await?;

        let updated = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let mut dto = Self::secret_to_summary_with_limits(&updated, &dek, &self.open_limits())?;
        if dto.secret_kind == VaultSecretKind::Key
            && let Ok(km) = self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, secret_id)
                .await
        {
            dto.key_usage = Some(km.key_usage);
            dto.key_kind = km.key_kind;
        }
        Ok(dto)
    }

    /// Generate a new key or keypair in `KeyBodyFormat::Unified` format respecting `self.is_fips_mode()`,
    /// store it under a derived canonical path, and optionally auto-create a paired `<title>-secret`
    /// passphrase item linked via `SecretLinkKind::Passphrase` in a single atomic transaction.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] on non-FIPS algorithm/usage in FIPS mode, or
    /// [`ClientError`] on lock, validation, CSPRNG, or DB error.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    pub async fn generate_and_store_key(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        title: &str,
        key_kind: CoreKeyKind,
        key_usage: KeyUsage,
        comment: &str,
        passphrase: Option<&SecretText>,
        tags: Vec<String>,
        summary: Option<&str>,
    ) -> Result<(SecretSummaryDto, Option<SecretSummaryDto>), ClientError> {
        let _ = self.require_mk()?;
        let _ = slugify_segment(title)?;
        if let Some(pp) = passphrase
            && pp.is_empty()
        {
            return Err(ClientError::InvalidInput("passphrase cannot be empty"));
        }

        let comment_owned = comment.to_owned();
        let fips = self.fips_mode;
        let key_body = tokio::task::spawn_blocking(move || {
            generate_key(key_kind, key_usage, &comment_owned, fips)
        })
        .await
        .map_err(|_| ClientError::Io("key generation task failed"))??;
        let key_payload = Payload::Key(key_body);

        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let now = floor_micros(Timestamp::now_utc())?;

        let (key_title, key_path) = self
            .derive_unique_title_and_path_excluding(
                vault_id,
                folder_id,
                VaultSecretKind::Key,
                title,
                None,
            )
            .await?;

        let key_req = self.build_create_secret_request(
            &vault,
            &dek,
            folder_id,
            key_path,
            Some(&key_title),
            &tags,
            summary,
            &key_payload,
            None,
            now,
        )?;
        let key_secret_id = key_req.secret.id;
        let key_secret_row = key_req.secret.clone();
        let (key_usage_val, key_kind_val) = key_req
            .key_meta
            .as_ref()
            .map_or((None, None), |km| (Some(km.key_usage), km.key_kind));

        let mut links = Vec::new();
        let mut passphrase_action = None;
        let mut passphrase_secret_row = None;

        if let Some(pp) = passphrase {
            let candidate_title = format!("{title}-secret");
            let (pp_title, pp_path) = self
                .derive_unique_title_and_path_excluding(
                    vault_id,
                    folder_id,
                    VaultSecretKind::Secret,
                    &candidate_title,
                    None,
                )
                .await?;
            let pp_payload =
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(pp.as_bytes())));
            let pp_req = self.build_create_secret_request(
                &vault,
                &dek,
                folder_id,
                pp_path,
                Some(&pp_title),
                &[],
                Some("Generated key passphrase"),
                &pp_payload,
                None,
                now,
            )?;
            let pp_id = pp_req.secret.id;
            passphrase_secret_row = Some(pp_req.secret.clone());
            passphrase_action = Some(ImportBundlePassphraseAction::CreateSecret(pp_req));
            links.push(VaultSecretLink {
                tenant_id: self.local_tenant_id,
                vault_id,
                link_kind: SecretLinkKind::Passphrase,
                source_id: key_secret_id,
                source_kind: VaultSecretKind::Key,
                target_id: pp_id,
                target_kind: VaultSecretKind::Secret,
                created_at: now,
            });
        }

        let audit = self.make_audit(
            Some(vault_id),
            "key.generate",
            Some("item"),
            Some(key_secret_id),
            now,
        );
        self.store
            .commit_import_bundle(ImportBundleRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                passphrase_action,
                key: Some(key_req),
                certificate: None,
                links,
                audit: Some(audit),
            })
            .await?;

        let mut key_summary =
            Self::secret_to_summary_with_limits(&key_secret_row, &dek, &self.open_limits())?;
        key_summary.key_usage = key_usage_val;
        key_summary.key_kind = key_kind_val;
        let pp_summary = passphrase_secret_row
            .as_ref()
            .map(|s| Self::secret_to_summary_with_limits(s, &dek, &self.open_limits()))
            .transpose()?;
        Ok((key_summary, pp_summary))
    }

    /// Import a key, certificate, or PKCS#12/PFX bundle into `vault_id` under `folder_id` using
    /// strict **decrypt-before-mutate** semantics and a single atomic `commit_import_bundle`
    /// transaction.
    ///
    /// Zero DB writes occur if passphrase resolution, MAC verification, decryption, SPKI pairing,
    /// X.509 parsing, or `FIPS_MODE` checks fail.
    ///
    /// # Errors
    /// Returns [`ClientError::PassphraseRequired`] if encrypted input is given with
    /// [`ImportPassphraseSource::None`], [`ClientError::FipsDisallowed`] on FIPS violation, or
    /// [`ClientError`] on auth/corrupt/SPKI-mismatch/conflict/DB error.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    pub async fn import_key_or_cert_bundle(
        &self,
        vault_id: Id,
        folder_id: Option<Id>,
        entry_title: &str,
        raw_bytes: &[u8],
        key_usage_hint: Option<KeyUsage>,
        passphrase_source: ImportPassphraseSource,
        tags: Vec<String>,
        summary: Option<&str>,
    ) -> Result<ImportBundleOutcome, ClientError> {
        let _ = self.require_mk()?;
        if raw_bytes.is_empty() {
            return Err(ClientError::InvalidInput("empty import input"));
        }
        if raw_bytes.len() > MAX_CRYPTO_FILE_BYTES {
            return Err(ClientError::Seal(SealError::Oversized));
        }
        let _ = slugify_segment(entry_title)?;

        let parsed = self
            .decrypt_and_parse_import_bytes(vault_id, raw_bytes, key_usage_hint, &passphrase_source)
            .await?;

        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let now = floor_micros(Timestamp::now_utc())?;

        // Prepare passphrase action ONLY if input was encrypted.
        let (passphrase_action, linked_pp_id, pp_secret_preview_info) = if let Some(pp) =
            parsed.used_passphrase.as_ref()
        {
            match passphrase_source {
                ImportPassphraseSource::ExplicitNew { .. } => {
                    let candidate_title = format!("{entry_title}-secret");
                    let (pp_title, pp_path) = self
                        .derive_unique_title_and_path_excluding(
                            vault_id,
                            folder_id,
                            VaultSecretKind::Secret,
                            &candidate_title,
                            None,
                        )
                        .await?;
                    let pp_payload =
                        Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(pp.as_bytes())));
                    let pp_req = self.build_create_secret_request(
                        &vault,
                        &dek,
                        folder_id,
                        pp_path,
                        Some(&pp_title),
                        &[],
                        Some("Imported passphrase"),
                        &pp_payload,
                        None,
                        now,
                    )?;
                    let pp_id = pp_req.secret.id;
                    let pp_row = pp_req.secret.clone();
                    (
                        Some(ImportBundlePassphraseAction::CreateSecret(pp_req)),
                        Some(pp_id),
                        Some((pp_row, false)),
                    )
                }
                ImportPassphraseSource::LinkedSecret { secret_id } => (None, Some(secret_id), None),
                ImportPassphraseSource::LinkedSecretWithOverride { secret_id, .. } => {
                    let existing_pp = self
                        .store
                        .get_secret(self.local_tenant_id, vault_id, secret_id)
                        .await?;
                    ensure_passphrase_secret_eligible(&existing_pp, now)?;
                    let pp_dek = self
                        .unwrap_vault_dek(vault_id, existing_pp.dek_epoch)
                        .await?;
                    let existing_summary = Self::secret_to_summary_with_limits(
                        &existing_pp,
                        &pp_dek,
                        &self.open_limits(),
                    )?;
                    let next_ver_num = existing_pp
                        .current_version_num
                        .checked_add(1)
                        .ok_or(ClientError::Conflict)?;
                    let next_row_ver = existing_pp
                        .row_version
                        .checked_add(1)
                        .ok_or(ClientError::Conflict)?;
                    let version_id = Id::now_v7();
                    let pp_payload =
                        Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(pp.as_bytes())));
                    let encoded_pp = PayloadCodec::encode(&pp_payload)?;
                    let ver_aad = ContextAad::secret_version(
                        self.local_tenant_id,
                        vault_id,
                        VaultSecretKind::Secret,
                        secret_id,
                        version_id,
                        next_ver_num,
                        vault.current_dek_id,
                        vault.current_dek_epoch,
                    )?;
                    let ciphertext = VgEnvelope::seal(
                        &self.seal_config_symmetric(),
                        KeyMaterial::Symmetric(&dek),
                        &HeaderExt {
                            dek_id: Some(vault.current_dek_id),
                            dek_epoch: Some(vault.current_dek_epoch),
                            ..HeaderExt::default()
                        },
                        &ver_aad,
                        encoded_pp.expose(),
                    )?;
                    let meta_body = Payload::SecretMetadata(SecretMetadataBody {
                        path: existing_pp.path.clone(),
                        folder_id: existing_pp.folder_id,
                        title: SecretText::new(existing_summary.title.as_deref().unwrap_or("")),
                        tags: existing_summary
                            .tags
                            .into_iter()
                            .map(SecretText::new)
                            .collect(),
                        summary: SecretText::new(existing_summary.summary.as_deref().unwrap_or("")),
                    });
                    let encoded_meta = PayloadCodec::encode(&meta_body)?;
                    let meta_aad = ContextAad::secret_metadata(
                        self.local_tenant_id,
                        vault_id,
                        existing_pp.folder_id,
                        VaultSecretKind::Secret,
                        secret_id,
                        vault.current_dek_epoch,
                        next_row_ver,
                    )?;
                    let metadata_cipher = VgEnvelope::seal(
                        &self.seal_config_symmetric(),
                        KeyMaterial::Symmetric(&dek),
                        &HeaderExt::default(),
                        &meta_aad,
                        encoded_meta.expose(),
                    )?;
                    let put_req = PutSecretVersionRequest {
                        tenant_id: self.local_tenant_id,
                        vault_id,
                        secret_id,
                        new_version: VaultSecretVersion {
                            id: version_id,
                            tenant_id: self.local_tenant_id,
                            vault_id,
                            secret_id,
                            secret_kind: VaultSecretKind::Secret,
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
                        },
                        new_folder_id: existing_pp.folder_id,
                        new_path: existing_pp.path.clone(),
                        new_title: None,
                        new_metadata_cipher: metadata_cipher,
                        key_meta: None,
                        cert_meta: None,
                        login_index: Vec::new(),
                        updated_by_kind: ActorKind::User,
                        updated_by_id: Some(self.local_tenant_id),
                        expected_row_version: existing_pp.row_version,
                        now,
                        audit: None,
                    };
                    (
                        Some(ImportBundlePassphraseAction::UpdateSecretVersion(put_req)),
                        Some(secret_id),
                        Some((existing_pp, true)),
                    )
                }
                ImportPassphraseSource::None => return Err(ClientError::PassphraseRequired),
            }
        } else {
            (None, None, None)
        };

        let has_both = parsed.key.is_some() && parsed.cert.is_some();

        let (key_req, key_row, key_meta_summary) = if let Some((key_usage, unified)) = parsed.key {
            let key_title_candidate = if has_both {
                format!("{entry_title}-key")
            } else {
                entry_title.to_owned()
            };
            let (k_title, k_path) = self
                .derive_unique_title_and_path_excluding(
                    vault_id,
                    folder_id,
                    VaultSecretKind::Key,
                    &key_title_candidate,
                    None,
                )
                .await?;
            let kb = KeyBody {
                key_usage,
                visibility: KeyVisibility::Private,
                algorithm: unified.key_kind.as_str().to_owned(),
                format: KeyBodyFormat::Unified(unified),
            };
            let req = self.build_create_secret_request(
                &vault,
                &dek,
                folder_id,
                k_path,
                Some(&k_title),
                &tags,
                summary,
                &Payload::Key(kb),
                None,
                now,
            )?;
            let row = req.secret.clone();
            let km_sum = req.key_meta.as_ref().map(|km| (km.key_usage, km.key_kind));
            (Some(req), Some(row), km_sum)
        } else {
            (None, None, None)
        };

        let (cert_req, cert_row) = if let Some((cert_body, cert_meta_parsed)) = parsed.cert {
            let (c_title, c_path) = self
                .derive_unique_title_and_path_excluding(
                    vault_id,
                    folder_id,
                    VaultSecretKind::Certificate,
                    entry_title,
                    None,
                )
                .await?;
            let cm_in = cert_meta_input_from_parsed(&cert_meta_parsed)?;
            let req = self.build_create_secret_request(
                &vault,
                &dek,
                folder_id,
                c_path,
                Some(&c_title),
                &tags,
                summary,
                &Payload::Certificate(cert_body),
                Some(&cm_in),
                now,
            )?;
            let row = req.secret.clone();
            (Some(req), Some(row))
        } else {
            (None, None)
        };

        let key_id = key_row.as_ref().map(|s| s.id);
        let cert_id = cert_row.as_ref().map(|s| s.id);

        let mut links = Vec::new();
        if let (Some(cid), Some(kid)) = (cert_id, key_id) {
            links.push(VaultSecretLink {
                tenant_id: self.local_tenant_id,
                vault_id,
                link_kind: SecretLinkKind::CertKey,
                source_id: cid,
                source_kind: VaultSecretKind::Certificate,
                target_id: kid,
                target_kind: VaultSecretKind::Key,
                created_at: now,
            });
        }
        if let Some(pp_sid) = linked_pp_id {
            if let Some(cid) = cert_id {
                links.push(VaultSecretLink {
                    tenant_id: self.local_tenant_id,
                    vault_id,
                    link_kind: SecretLinkKind::Passphrase,
                    source_id: cid,
                    source_kind: VaultSecretKind::Certificate,
                    target_id: pp_sid,
                    target_kind: VaultSecretKind::Secret,
                    created_at: now,
                });
            }
            if let Some(kid) = key_id {
                links.push(VaultSecretLink {
                    tenant_id: self.local_tenant_id,
                    vault_id,
                    link_kind: SecretLinkKind::Passphrase,
                    source_id: kid,
                    source_kind: VaultSecretKind::Key,
                    target_id: pp_sid,
                    target_kind: VaultSecretKind::Secret,
                    created_at: now,
                });
            }
        }

        let audit = self.make_audit(
            Some(vault_id),
            "item.import",
            Some("item"),
            cert_id.or(key_id),
            now,
        );
        self.store
            .commit_import_bundle(ImportBundleRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                passphrase_action,
                key: key_req,
                certificate: cert_req,
                links,
                audit: Some(audit),
            })
            .await?;

        let key_summary = if let Some(row) = key_row {
            let mut dto = Self::secret_to_summary_with_limits(&row, &dek, &self.open_limits())?;
            if let Some((u, k)) = key_meta_summary {
                dto.key_usage = Some(u);
                dto.key_kind = k;
            }
            Some(dto)
        } else {
            None
        };
        let cert_summary = cert_row
            .as_ref()
            .map(|row| Self::secret_to_summary_with_limits(row, &dek, &self.open_limits()))
            .transpose()?;
        let passphrase_secret = match pp_secret_preview_info {
            Some((row, false)) => Some(Self::secret_to_summary_with_limits(
                &row,
                &dek,
                &self.open_limits(),
            )?),
            Some((row, true)) => {
                let updated = self
                    .store
                    .get_secret(self.local_tenant_id, vault_id, row.id)
                    .await?;
                let updated_dek = self.unwrap_vault_dek(vault_id, updated.dek_epoch).await?;
                Some(Self::secret_to_summary_with_limits(
                    &updated,
                    &updated_dek,
                    &self.open_limits(),
                )?)
            }
            None => None,
        };

        Ok(ImportBundleOutcome {
            key: key_summary,
            certificate: cert_summary,
            passphrase_secret,
            linked_passphrase_secret_id: linked_pp_id,
        })
    }

    /// Export a `Key` or `Certificate` (or a `CertKey`-linked Certificate+Key pair as PKCS#12
    /// `.pfx`) to `dest_path` using an atomic `0600` file write.
    ///
    /// Resolves export encryption passphrases from `passphrase_override` or a
    /// `SecretLinkKind::Passphrase` link, refuses private/PFX export of revoked keys
    /// (`StoreError::Revoked`), and enforces `self.is_fips_mode()`.
    ///
    /// # Errors
    /// Returns [`ClientError::Store`] (with `StoreError::Revoked`) on revoked keys,
    /// [`ClientError::PassphraseRequired`] if encrypted export lacks a passphrase or link,
    /// [`ClientError::FipsDisallowed`] on non-FIPS export in FIPS mode, or [`ClientError`] on
    /// lock/mismatch/I/O error.
    #[allow(clippy::too_many_lines)]
    pub async fn export_key_or_cert(
        &self,
        vault_id: Id,
        secret_id: Id,
        format: KeyOrCertExportFormat,
        passphrase_override: Option<&SecretText>,
        dest_path: &Path,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        validate_export_dest_path(dest_path)?;

        let item = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        if item.deleted_at.is_some() {
            return Err(ClientError::Conflict);
        }

        let is_private_export = matches!(
            format,
            KeyOrCertExportFormat::Pkcs8EncryptedPem
                | KeyOrCertExportFormat::Pkcs8PlainPem
                | KeyOrCertExportFormat::OpenSshEncryptedPem
                | KeyOrCertExportFormat::OpenSshPlainPem
                | KeyOrCertExportFormat::AgeIdentity
                | KeyOrCertExportFormat::Pkcs12Pfx
        );

        // Enforce FIPS checks prior to reading/KDF work.
        if self.fips_mode && format == KeyOrCertExportFormat::OpenSshEncryptedPem {
            return Err(ClientError::FipsDisallowed(
                "bcrypt-pbkdf encrypted OpenSSH export is disallowed in FIPS mode",
            ));
        }
        if self.fips_mode
            && matches!(
                format,
                KeyOrCertExportFormat::AgeIdentity | KeyOrCertExportFormat::AgeRecipient
            )
        {
            return Err(ClientError::FipsDisallowed(
                "age keys are disallowed in FIPS mode",
            ));
        }

        // Enforce revoked-key guard before touching payload ciphertext.
        let mut key_meta_opt: Option<VaultKeyMeta> = None;
        if item.secret_kind == VaultSecretKind::Key {
            let km = self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, secret_id)
                .await?;
            if is_private_export && km.revoked_at.is_some() {
                return Err(ClientError::Store(StoreError::Revoked));
            }
            key_meta_opt = Some(km);
        }

        let output_bytes: Zeroizing<Vec<u8>> = match format {
            KeyOrCertExportFormat::Pkcs12Pfx => {
                if item.secret_kind != VaultSecretKind::Certificate {
                    return Err(ClientError::InvalidInput(
                        "PKCS#12 PFX export requires a certificate item",
                    ));
                }
                let links = self
                    .store
                    .list_secret_links(self.local_tenant_id, vault_id, secret_id)
                    .await?;
                let linked_key_id = links
                    .iter()
                    .find(|l| {
                        l.link_kind == SecretLinkKind::CertKey
                            && l.source_id == secret_id
                            && l.target_kind == VaultSecretKind::Key
                    })
                    .map(|l| l.target_id)
                    .ok_or(ClientError::InvalidInput(
                        "certificate has no linked CertKey private key for PFX export",
                    ))?;
                let linked_km = self
                    .store
                    .read_key_meta(self.local_tenant_id, vault_id, linked_key_id)
                    .await?;
                if linked_km.revoked_at.is_some() {
                    return Err(ClientError::Store(StoreError::Revoked));
                }
                let pp = self
                    .resolve_export_passphrase(
                        vault_id,
                        secret_id,
                        Some(linked_key_id),
                        passphrase_override,
                    )
                    .await?;

                let cert_payload = self
                    .reveal_secret_payload_raw(vault_id, secret_id, None, true)
                    .await?;
                let Payload::Certificate(cb) = unwrap_extended_inner(&cert_payload) else {
                    return Err(ClientError::InvalidInput("expected certificate payload"));
                };
                let (leaf_der, chain_der) = cert_body_to_der(cb)?;

                let key_payload = match self
                    .reveal_secret_payload_raw(vault_id, linked_key_id, None, true)
                    .await
                {
                    Ok(p) => p,
                    Err(ClientError::KeyRevoked) => {
                        return Err(ClientError::Store(StoreError::Revoked));
                    }
                    Err(e) => return Err(e),
                };
                let kb = into_key_body(key_payload)?;
                let key_usage = kb.key_usage;
                let unified = extract_unified_for_export(kb)?;
                let priv_der = unified
                    .private_key
                    .as_ref()
                    .ok_or(ClientError::InvalidInput("linked key has no private key"))?;
                if unified.key_kind.is_symmetric() || key_usage == KeyUsage::Age {
                    return Err(ClientError::InvalidInput(
                        "key algorithm is not compatible with PKCS#12 PFX export",
                    ));
                }
                enforce_export_key_fips(
                    self.is_fips_mode(),
                    unified.key_kind,
                    key_usage,
                    Some(priv_der.expose()),
                )?;
                let fips = self.fips_mode;
                let priv_der_copy = Zeroizing::new(priv_der.expose().to_vec());
                let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                tokio::task::spawn_blocking(move || {
                    create_pfx(&priv_der_copy, &leaf_der, &chain_der, &pp_bytes, fips)
                })
                .await
                .map_err(|_| ClientError::Io("PFX export task failed"))??
            }
            KeyOrCertExportFormat::CertPem
            | KeyOrCertExportFormat::CertDer
            | KeyOrCertExportFormat::OpenSshCertLine => {
                if item.secret_kind != VaultSecretKind::Certificate {
                    return Err(ClientError::InvalidInput(
                        "certificate export format requires a certificate item",
                    ));
                }
                let payload = self
                    .reveal_secret_payload_raw(vault_id, secret_id, None, true)
                    .await?;
                let Payload::Certificate(cb) = unwrap_extended_inner(&payload) else {
                    return Err(ClientError::InvalidInput("expected certificate payload"));
                };
                match format {
                    KeyOrCertExportFormat::CertPem => match cb.encoding {
                        CertEncoding::Pem => {
                            let mut out = cb.leaf.clone();
                            for c in &cb.chain {
                                if !out.ends_with(b"\n") {
                                    out.push(b'\n');
                                }
                                out.extend_from_slice(c);
                            }
                            Zeroizing::new(out)
                        }
                        CertEncoding::Der => Zeroizing::new(
                            encode_cert_pem_bundle(&cb.leaf, &cb.chain)?.into_bytes(),
                        ),
                        CertEncoding::OpensshCert => {
                            return Err(ClientError::InvalidInput(
                                "OpenSSH certificate cannot be exported as X.509 PEM",
                            ));
                        }
                    },
                    KeyOrCertExportFormat::CertDer => match cb.encoding {
                        CertEncoding::Der => Zeroizing::new(cb.leaf.clone()),
                        CertEncoding::Pem => Zeroizing::new(decode_cert_pem_to_der(&cb.leaf)?),
                        CertEncoding::OpensshCert => {
                            return Err(ClientError::InvalidInput(
                                "OpenSSH certificate cannot be exported as X.509 DER",
                            ));
                        }
                    },
                    KeyOrCertExportFormat::OpenSshCertLine => {
                        if cb.encoding != CertEncoding::OpensshCert {
                            return Err(ClientError::InvalidInput(
                                "X.509 certificate cannot be exported as OpenSSH cert line",
                            ));
                        }
                        Zeroizing::new(cb.leaf.clone())
                    }
                    _ => unreachable!(),
                }
            }
            KeyOrCertExportFormat::OpenSshPublicLine
            | KeyOrCertExportFormat::SpkiPublicPem
            | KeyOrCertExportFormat::AgeRecipient => {
                if item.secret_kind != VaultSecretKind::Key {
                    return Err(ClientError::InvalidInput(
                        "key export format requires a key item",
                    ));
                }
                let km = key_meta_opt.ok_or(ClientError::NotFound)?;
                let unified = if km.revoked_at.is_some() {
                    let kkind = km.key_kind.ok_or(ClientError::InvalidInput(
                        "revoked legacy key lacks key_kind metadata",
                    ))?;
                    UnifiedKeyMaterial {
                        key_kind: kkind,
                        public_key: km.public_blob,
                        private_key: None,
                        comment: km.comment.unwrap_or_default(),
                    }
                } else {
                    let payload = self
                        .reveal_secret_payload_raw(vault_id, secret_id, None, true)
                        .await?;
                    let kb = into_key_body(payload)?;
                    extract_unified_for_export(kb)?
                };
                enforce_export_key_fips(
                    self.is_fips_mode(),
                    unified.key_kind,
                    km.key_usage,
                    unified.private_key.as_ref().map(SecretBytes::expose),
                )?;
                match format {
                    KeyOrCertExportFormat::OpenSshPublicLine => {
                        let line = format_openssh_public_key(&unified)?;
                        Zeroizing::new(format!("{line}\n").into_bytes())
                    }
                    KeyOrCertExportFormat::SpkiPublicPem => {
                        Zeroizing::new(encode_spki_public_pem(&unified)?.into_bytes())
                    }
                    KeyOrCertExportFormat::AgeRecipient => {
                        if km.key_usage != KeyUsage::Age && unified.key_kind != CoreKeyKind::X25519
                        {
                            return Err(ClientError::InvalidInput(
                                "AgeRecipient export requires an X25519/age key",
                            ));
                        }
                        let pub_bytes = unified
                            .public_key
                            .as_deref()
                            .ok_or(ClientError::InvalidInput("key has no public recipient"))?;
                        let text = std::str::from_utf8(pub_bytes)
                            .map_err(|_| ClientError::InvalidInput("non-UTF8 age recipient"))?;
                        if !text.starts_with("age1") {
                            return Err(ClientError::InvalidInput(
                                "key public blob is not an age1 recipient",
                            ));
                        }
                        Zeroizing::new(format!("{text}\n").into_bytes())
                    }
                    _ => unreachable!(),
                }
            }
            KeyOrCertExportFormat::Pkcs8EncryptedPem
            | KeyOrCertExportFormat::Pkcs8PlainPem
            | KeyOrCertExportFormat::OpenSshEncryptedPem
            | KeyOrCertExportFormat::OpenSshPlainPem
            | KeyOrCertExportFormat::AgeIdentity => {
                if item.secret_kind != VaultSecretKind::Key {
                    return Err(ClientError::InvalidInput(
                        "key export format requires a key item",
                    ));
                }
                let payload = match self
                    .reveal_secret_payload_raw(vault_id, secret_id, None, true)
                    .await
                {
                    Ok(p) => p,
                    Err(ClientError::KeyRevoked) => {
                        return Err(ClientError::Store(StoreError::Revoked));
                    }
                    Err(e) => return Err(e),
                };
                let kb = into_key_body(payload)?;
                let key_usage = kb.key_usage;
                let unified = extract_unified_for_export(kb)?;
                let priv_bytes = unified
                    .private_key
                    .as_ref()
                    .ok_or(ClientError::InvalidInput(
                        "public-only key has no private key",
                    ))?;
                enforce_export_key_fips(
                    self.is_fips_mode(),
                    unified.key_kind,
                    key_usage,
                    Some(priv_bytes.expose()),
                )?;
                match format {
                    KeyOrCertExportFormat::AgeIdentity => {
                        if key_usage != KeyUsage::Age {
                            return Err(ClientError::InvalidInput(
                                "AgeIdentity export requires KeyUsage::Age",
                            ));
                        }
                        let mut out = Zeroizing::new(priv_bytes.expose().to_vec());
                        out.push(b'\n');
                        out
                    }
                    KeyOrCertExportFormat::Pkcs8PlainPem => {
                        if key_usage == KeyUsage::Age || unified.key_kind.is_symmetric() {
                            return Err(ClientError::InvalidInput(
                                "key cannot be exported as PKCS#8 PEM",
                            ));
                        }
                        let pem = encode_pkcs8_plain_pem(priv_bytes.expose(), self.is_fips_mode())?;
                        Zeroizing::new(pem.as_bytes().to_vec())
                    }
                    KeyOrCertExportFormat::Pkcs8EncryptedPem => {
                        if key_usage == KeyUsage::Age || unified.key_kind.is_symmetric() {
                            return Err(ClientError::InvalidInput(
                                "key cannot be exported as encrypted PKCS#8 PEM",
                            ));
                        }
                        let pp = self
                            .resolve_export_passphrase(
                                vault_id,
                                secret_id,
                                None,
                                passphrase_override,
                            )
                            .await?;
                        let fips = self.fips_mode;
                        let priv_copy = Zeroizing::new(priv_bytes.expose().to_vec());
                        let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                        let pem = tokio::task::spawn_blocking(move || {
                            encrypt_pkcs8_pem(&priv_copy, &pp_bytes, fips)
                        })
                        .await
                        .map_err(|_| ClientError::Io("PKCS#8 export task failed"))??;
                        Zeroizing::new(pem.as_bytes().to_vec())
                    }
                    KeyOrCertExportFormat::OpenSshPlainPem => {
                        let pem = encrypt_openssh_private_key(&unified, None, self.fips_mode)?;
                        Zeroizing::new(pem.as_bytes().to_vec())
                    }
                    KeyOrCertExportFormat::OpenSshEncryptedPem => {
                        let pp = self
                            .resolve_export_passphrase(
                                vault_id,
                                secret_id,
                                None,
                                passphrase_override,
                            )
                            .await?;
                        let fips = self.fips_mode;
                        let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                        let pem = tokio::task::spawn_blocking(move || {
                            encrypt_openssh_private_key(&unified, Some(&pp_bytes), fips)
                        })
                        .await
                        .map_err(|_| ClientError::Io("OpenSSH export task failed"))??;
                        Zeroizing::new(pem.as_bytes().to_vec())
                    }
                    _ => unreachable!(),
                }
            }
        };

        let dest_owned = dest_path.to_path_buf();
        tokio::task::spawn_blocking(move || atomic_write_file_0600(&dest_owned, &output_bytes))
            .await
            .map_err(|_| ClientError::Io("export file write task failed"))??;

        let now = floor_micros(Timestamp::now_utc())?;
        self.store
            .append_audit(self.make_audit(
                Some(vault_id),
                "item.export",
                Some("item"),
                Some(secret_id),
                now,
            ))
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn build_create_secret_request(
        &self,
        vault: &Vault,
        dek: &KeyBytes,
        folder_id: Option<Id>,
        path: VaultPath,
        title: Option<&str>,
        tags: &[String],
        summary: Option<&str>,
        payload: &Payload,
        cert_meta_in: Option<&CertMetaInputDto>,
        now: Timestamp,
    ) -> Result<CreateSecretRequest, ClientError> {
        let secret_kind = secret_kind_for_payload(payload)?;
        self.validate_payload_for_fips(payload)?;
        let encoded_payload = PayloadCodec::encode(payload)?;

        let secret_id = Id::now_v7();
        let version_id = Id::now_v7();
        let (key_meta, cert_meta) = build_local_aux_meta_for_mode(
            self.local_tenant_id,
            vault.id,
            secret_id,
            secret_kind,
            payload,
            None,
            cert_meta_in,
            now,
            false,
            self.fips_mode,
        )?;
        let login_index = build_local_login_index(
            dek,
            self.local_tenant_id,
            vault.id,
            secret_id,
            vault.current_dek_epoch,
            payload,
        )?;

        let ver_aad = ContextAad::secret_version(
            self.local_tenant_id,
            vault.id,
            secret_kind,
            secret_id,
            version_id,
            1,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::SecretMetadata(SecretMetadataBody {
            path: path.clone(),
            folder_id,
            title: SecretText::new(title.unwrap_or("")),
            tags: tags.iter().map(SecretText::new).collect(),
            summary: SecretText::new(summary.unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::secret_metadata(
            self.local_tenant_id,
            vault.id,
            folder_id,
            secret_kind,
            secret_id,
            vault.current_dek_epoch,
            1,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        Ok(CreateSecretRequest {
            secret: VaultSecret {
                id: secret_id,
                tenant_id: self.local_tenant_id,
                vault_id: vault.id,
                folder_id,
                secret_kind,
                path,
                title: None,
                icon_id: None,
                metadata_cipher,
                current_version_id: Some(version_id),
                current_version_num: 1,
                dek_epoch: vault.current_dek_epoch,
                outer_dek_epoch: None,
                disabled: false,
                expires_at: None,
                deleted_at: None,
                created_by_kind: ActorKind::User,
                created_by_id: Some(self.local_tenant_id),
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                created_at: now,
                updated_at: now,
                row_version: 1,
            },
            version: VaultSecretVersion {
                id: version_id,
                tenant_id: self.local_tenant_id,
                vault_id: vault.id,
                secret_id,
                secret_kind,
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
            },
            key_meta,
            cert_meta,
            login_index,
            audit: None,
        })
    }

    async fn resolve_import_passphrase(
        &self,
        vault_id: Id,
        source: &ImportPassphraseSource,
    ) -> Result<SecretText, ClientError> {
        match source {
            ImportPassphraseSource::None => Err(ClientError::PassphraseRequired),
            ImportPassphraseSource::ExplicitNew { passphrase } => {
                if passphrase.is_empty() {
                    return Err(ClientError::InvalidInput("passphrase cannot be empty"));
                }
                Ok(passphrase.clone())
            }
            ImportPassphraseSource::LinkedSecretWithOverride {
                secret_id,
                override_passphrase,
            } => {
                if override_passphrase.is_empty() {
                    return Err(ClientError::InvalidInput(
                        "override passphrase cannot be empty",
                    ));
                }
                let secret = self
                    .store
                    .get_secret(self.local_tenant_id, vault_id, *secret_id)
                    .await?;
                let now = floor_micros(Timestamp::now_utc())?;
                ensure_passphrase_secret_eligible(&secret, now)?;
                Ok(override_passphrase.clone())
            }
            ImportPassphraseSource::LinkedSecret { secret_id } => {
                self.load_passphrase_from_linked_secret(vault_id, *secret_id)
                    .await
            }
        }
    }

    async fn load_passphrase_from_linked_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<SecretText, ClientError> {
        let secret = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let now = floor_micros(Timestamp::now_utc())?;
        ensure_passphrase_secret_eligible(&secret, now)?;
        let payload = self
            .reveal_secret_payload_raw(vault_id, secret_id, None, true)
            .await?;
        extract_passphrase_from_secret_payload(&payload)
    }

    async fn resolve_export_passphrase(
        &self,
        vault_id: Id,
        primary_id: Id,
        secondary_id: Option<Id>,
        passphrase_override: Option<&SecretText>,
    ) -> Result<SecretText, ClientError> {
        if let Some(pp) = passphrase_override {
            if pp.is_empty() {
                return Err(ClientError::InvalidInput("passphrase cannot be empty"));
            }
            return Ok(pp.clone());
        }
        let links = self
            .store
            .list_secret_links(self.local_tenant_id, vault_id, primary_id)
            .await?;
        if let Some(target_id) = links
            .iter()
            .find(|l| {
                l.link_kind == SecretLinkKind::Passphrase
                    && l.source_id == primary_id
                    && l.target_kind == VaultSecretKind::Secret
            })
            .map(|l| l.target_id)
        {
            return self
                .load_passphrase_from_linked_secret(vault_id, target_id)
                .await;
        }
        if let Some(sec_id) = secondary_id {
            let sec_links = self
                .store
                .list_secret_links(self.local_tenant_id, vault_id, sec_id)
                .await?;
            if let Some(target_id) = sec_links
                .iter()
                .find(|l| {
                    l.link_kind == SecretLinkKind::Passphrase
                        && l.source_id == sec_id
                        && l.target_kind == VaultSecretKind::Secret
                })
                .map(|l| l.target_id)
            {
                return self
                    .load_passphrase_from_linked_secret(vault_id, target_id)
                    .await;
            }
        }
        Err(ClientError::PassphraseRequired)
    }

    #[allow(clippy::too_many_lines)]
    async fn decrypt_and_parse_import_bytes(
        &self,
        vault_id: Id,
        raw_bytes: &[u8],
        key_usage_hint: Option<KeyUsage>,
        passphrase_source: &ImportPassphraseSource,
    ) -> Result<ParsedImportBundle, ClientError> {
        let trimmed = raw_bytes.trim_ascii();
        let fips = self.fips_mode;

        if trimmed.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            let pp = self
                .resolve_import_passphrase(vault_id, passphrase_source)
                .await?;
            let raw_copy = raw_bytes.to_vec();
            let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
            let mut unified = tokio::task::spawn_blocking(
                move || -> Result<(KeyUsage, UnifiedKeyMaterial), SealError> {
                    let pkcs8_der = decrypt_pkcs8_encrypted_pem(&raw_copy, &pp_bytes, fips)?;
                    let initial_usage = key_usage_hint.unwrap_or(KeyUsage::Pgp);
                    let mut u = unified_key_from_pkcs8_der(&pkcs8_der, initial_usage, "", fips)?;
                    let usage = key_usage_hint.unwrap_or(if u.key_kind == CoreKeyKind::X25519 {
                        KeyUsage::Pgp
                    } else {
                        KeyUsage::Tls
                    });
                    if key_usage_hint.is_none() {
                        convert_unified_public_key_for_usage(&mut u, usage, fips)?;
                    }
                    Ok((usage, u))
                },
            )
            .await
            .map_err(|_| ClientError::Io("PKCS#8 decrypt task failed"))??;
            let _ = &mut unified;
            return Ok(ParsedImportBundle {
                key: Some(unified),
                cert: None,
                used_passphrase: Some(pp),
            });
        }

        if trimmed.starts_with(b"-----BEGIN PRIVATE KEY-----")
            || trimmed.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
            || trimmed.starts_with(b"-----BEGIN EC PRIVATE KEY-----")
        {
            if !matches!(passphrase_source, ImportPassphraseSource::None) {
                return Err(ClientError::InvalidInput(
                    "file is not passphrase-protected",
                ));
            }
            let pkcs8_der = decode_plain_private_key_pem(raw_bytes, fips)?;
            let initial_usage = key_usage_hint.unwrap_or(KeyUsage::Pgp);
            let mut u = unified_key_from_pkcs8_der(&pkcs8_der, initial_usage, "", fips)?;
            let usage = key_usage_hint.unwrap_or(if u.key_kind == CoreKeyKind::X25519 {
                KeyUsage::Pgp
            } else {
                KeyUsage::Tls
            });
            if key_usage_hint.is_none() {
                convert_unified_public_key_for_usage(&mut u, usage, fips)?;
            }
            return Ok(ParsedImportBundle {
                key: Some((usage, u)),
                cert: None,
                used_passphrase: None,
            });
        }

        if trimmed.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
            let encrypted = is_openssh_private_key_encrypted(raw_bytes)?;
            let (pp_opt, mut u) = if encrypted {
                let pp = self
                    .resolve_import_passphrase(vault_id, passphrase_source)
                    .await?;
                let raw_copy = raw_bytes.to_vec();
                let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                let u = tokio::task::spawn_blocking(move || {
                    decrypt_openssh_private_key(&raw_copy, Some(&pp_bytes), fips)
                })
                .await
                .map_err(|_| ClientError::Io("OpenSSH decrypt task failed"))??;
                (Some(pp), u)
            } else {
                if !matches!(passphrase_source, ImportPassphraseSource::None) {
                    return Err(ClientError::InvalidInput(
                        "file is not passphrase-protected",
                    ));
                }
                let u = decrypt_openssh_private_key(raw_bytes, None, fips)?;
                (None, u)
            };
            let usage = key_usage_hint.unwrap_or(KeyUsage::Ssh);
            convert_unified_public_key_for_usage(&mut u, usage, fips)?;
            return Ok(ParsedImportBundle {
                key: Some((usage, u)),
                cert: None,
                used_passphrase: pp_opt,
            });
        }

        if trimmed.starts_with(b"AGE-SECRET-KEY-1")
            || trimmed.starts_with(b"age-secret-key-1")
            || (trimmed.starts_with(b"#")
                && trimmed
                    .windows(16)
                    .any(|w| w.eq_ignore_ascii_case(b"AGE-SECRET-KEY-1")))
        {
            if !matches!(passphrase_source, ImportPassphraseSource::None) {
                return Err(ClientError::InvalidInput(
                    "file is not passphrase-protected",
                ));
            }
            let u = parse_age_secret_key(raw_bytes, fips)?;
            let usage = key_usage_hint.unwrap_or(KeyUsage::Age);
            u.key_kind
                .validate_for_usage(usage, fips)
                .map_err(|_| ClientError::InvalidInput("incompatible key usage for age key"))?;
            return Ok(ParsedImportBundle {
                key: Some((usage, u)),
                cert: None,
                used_passphrase: None,
            });
        }

        if is_pfx_der(raw_bytes) {
            let pp = self
                .resolve_import_passphrase(vault_id, passphrase_source)
                .await?;
            let raw_copy = raw_bytes.to_vec();
            let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
            let pfx_contents =
                tokio::task::spawn_blocking(move || open_pfx(&raw_copy, &pp_bytes, fips))
                    .await
                    .map_err(|_| ClientError::Io("PFX decrypt task failed"))??;

            if pfx_contents.leaf_cert_der.is_none() && pfx_contents.private_key_der.is_none() {
                return Err(ClientError::Seal(SealError::Corrupt));
            }
            if pfx_contents.chain_certs_der.len() > 16 {
                return Err(ClientError::InvalidInput(
                    "certificate chain exceeds 16 certs",
                ));
            }

            if let (Some(leaf_der), Some(priv_der)) = (
                pfx_contents.leaf_cert_der.as_deref(),
                pfx_contents.private_key_der.as_ref(),
            ) {
                let leaf_spki = extract_leaf_spki_der(leaf_der, Some(CertEncoding::Der))?;
                if !spki_matches_private_key_der(&leaf_spki, priv_der)? {
                    return Err(ClientError::InvalidInput(
                        "certificate and private key SPKI mismatch",
                    ));
                }
            }

            let key_part = if let Some(priv_der) = pfx_contents.private_key_der {
                let usage = key_usage_hint.unwrap_or(KeyUsage::Tls);
                let u = unified_key_from_pkcs8_der(&priv_der, usage, "", fips)?;
                Some((usage, u))
            } else {
                None
            };

            let cert_part = if let Some(leaf_der) = pfx_contents.leaf_cert_der {
                let parsed_meta = parse_cert_metadata(&leaf_der, Some(CertEncoding::Der))?;
                let body = CertificateBody {
                    encoding: CertEncoding::Der,
                    leaf: leaf_der,
                    chain: pfx_contents.chain_certs_der,
                };
                Some((body, parsed_meta))
            } else {
                None
            };

            return Ok(ParsedImportBundle {
                key: key_part,
                cert: cert_part,
                used_passphrase: Some(pp),
            });
        }

        if !matches!(passphrase_source, ImportPassphraseSource::None) {
            return Err(ClientError::InvalidInput(
                "file is not passphrase-protected",
            ));
        }

        let encoding = detect_cert_encoding(raw_bytes);
        let parsed_meta = parse_cert_metadata(raw_bytes, Some(encoding))?;
        let cert_body = match encoding {
            CertEncoding::Pem => {
                let (leaf, chain) = extract_pem_cert_chain(raw_bytes)?;
                let leaf_pem = encode_cert_pem_bundle(&leaf, &[])?.into_bytes();
                let mut chain_pems = Vec::with_capacity(chain.len());
                for c in chain {
                    chain_pems.push(encode_cert_pem_bundle(&c, &[])?.into_bytes());
                }
                CertificateBody {
                    encoding: CertEncoding::Pem,
                    leaf: leaf_pem,
                    chain: chain_pems,
                }
            }
            CertEncoding::Der => CertificateBody {
                encoding: CertEncoding::Der,
                leaf: raw_bytes.to_vec(),
                chain: Vec::new(),
            },
            CertEncoding::OpensshCert => CertificateBody {
                encoding: CertEncoding::OpensshCert,
                leaf: trimmed.to_vec(),
                chain: Vec::new(),
            },
        };

        Ok(ParsedImportBundle {
            key: None,
            cert: Some((cert_body, parsed_meta)),
            used_passphrase: None,
        })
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
            &self.open_limits(),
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
            &self.seal_config_symmetric(),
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

    /// Replace all KV/plain tags (`<= 32`) on a secret (`vault_secret_tags`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation failure, or DB failure.
    pub async fn set_secret_tags(
        &self,
        vault_id: Id,
        secret_id: Id,
        tags: &[(&str, Option<&str>)],
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = floor_micros(Timestamp::now_utc())?;
        let mut rows = Vec::with_capacity(tags.len());
        for &(k, v) in tags {
            let tag = VaultSecretTag {
                tenant_id: self.local_tenant_id,
                vault_id,
                secret_id,
                tag_key: k.to_owned(),
                tag_value: v.map(str::to_owned),
                created_at: now,
            };
            tag.validate()?;
            rows.push(tag);
        }
        Ok(self
            .store
            .set_secret_tags(self.local_tenant_id, vault_id, secret_id, &rows, now)
            .await?)
    }

    /// List KV/plain tags for a secret (`vault_secret_tags`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_secret_tags(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<VaultSecretTag>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_secret_tags(self.local_tenant_id, vault_id, secret_id)
            .await?)
    }

    /// Find live secret IDs matching `(tag_key, optional tag_value)`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid tag syntax, or DB failure.
    pub async fn find_secret_ids_by_tag(
        &self,
        vault_id: Id,
        tag_key: &str,
        tag_value: Option<&str>,
    ) -> Result<Vec<Id>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .find_secret_ids_by_tag(self.local_tenant_id, vault_id, tag_key, tag_value)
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

    /// Set or clear a secret's `icon_id`, re-sealing `metadata_cipher` for `row_version + 1`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon ID, conflict, or DB failure.
    pub async fn set_secret_icon(
        &self,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        if let Some(id_str) = icon_id {
            validate_icon_id(id_str)?;
        }
        let item = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        if item.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let next_row_ver = item
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let old_aad = ContextAad::secret_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.secret_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &self.open_limits(),
            &old_aad,
            &item.metadata_cipher,
        )?;
        let new_aad = ContextAad::secret_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.secret_kind,
            item.id,
            item.dek_epoch,
            next_row_ver,
        )?;
        let new_metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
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
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .set_secret_icon(
                self.local_tenant_id,
                vault_id,
                secret_id,
                icon_id,
                &new_metadata_cipher,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Seal and store an encrypted attachment (`<= 16 MiB`) on a secret using
    /// [`SealConfig::attachment_default`] and [`ContextAad::attachment`] / [`ContextAad::attachment_meta`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, oversized payload, unsafe filename, or DB failure.
    pub async fn put_secret_attachment(
        &self,
        vault_id: Id,
        secret_id: Id,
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
            secret_id,
            attachment_id,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let meta_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let data_aad = ContextAad::attachment(
            self.local_tenant_id,
            vault_id,
            secret_id,
            attachment_id,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_attachment(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &data_aad,
            plaintext.expose(),
        )?;

        let meta_row = vaelguard_core::VaultAttachmentMeta {
            id: attachment_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            secret_id,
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
            .put_secret_attachment(
                &VaultAttachment {
                    meta: meta_row,
                    ciphertext,
                },
                Some(audit),
            )
            .await?;

        Ok(AttachmentMetaSummary {
            id: attachment_id,
            secret_id,
            filename: SecretText::new(filename),
            content_type: content_type.to_owned(),
            byte_len,
            sha256,
            created_at: now,
        })
    }

    /// List and decrypt attachment metadata for `secret_id` (without loading attachment ciphertexts).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, or DB failure.
    pub async fn list_secret_attachments(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<AttachmentMetaSummary>, ClientError> {
        let _ = self.require_mk()?;
        let metas = self
            .store
            .list_secret_attachments(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let mut out = Vec::with_capacity(metas.len());
        for m in metas {
            let dek = self.unwrap_vault_dek(vault_id, m.dek_epoch).await?;
            out.push(Self::decrypt_attachment_meta(
                &m,
                &dek,
                &self.open_limits(),
            )?);
        }
        Ok(out)
    }

    /// Fetch and decrypt a full attachment (`<= 16 MiB`) using [`OpenLimits::for_attachment`] into [`SecretBytes`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, decryption, SHA-256 mismatch, or DB failure.
    pub async fn get_secret_attachment(
        &self,
        vault_id: Id,
        attachment_id: Id,
    ) -> Result<(AttachmentMetaSummary, SecretBytes), ClientError> {
        let _ = self.require_mk()?;
        let att = self
            .store
            .get_secret_attachment(self.local_tenant_id, vault_id, attachment_id)
            .await?;
        let dek = self.unwrap_vault_dek(vault_id, att.meta.dek_epoch).await?;
        let summary = Self::decrypt_attachment_meta(&att.meta, &dek, &self.open_limits())?;
        let data_aad = ContextAad::attachment(
            att.meta.tenant_id,
            att.meta.vault_id,
            att.meta.secret_id,
            att.meta.id,
            att.meta.dek_id,
            att.meta.dek_epoch,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &self.open_limits_attachment(),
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
    pub async fn delete_secret_attachment(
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
            .delete_secret_attachment(
                self.local_tenant_id,
                vault_id,
                attachment_id,
                now,
                Some(audit),
            )
            .await?)
    }

    fn decrypt_attachment_meta(
        m: &vaelguard_core::VaultAttachmentMeta,
        dek: &KeyBytes,
        limits: &OpenLimits,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let aad = ContextAad::attachment_meta(
            m.tenant_id,
            m.vault_id,
            m.secret_id,
            m.id,
            m.dek_id,
            m.dek_epoch,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            limits,
            &aad,
            &m.meta_cipher,
        )?;
        let Payload::AttachmentMeta(body) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        Ok(AttachmentMetaSummary {
            id: m.id,
            secret_id: m.secret_id,
            filename: body.filename,
            content_type: body.content_type,
            byte_len: body.byte_len,
            sha256: body.sha256,
            created_at: m.created_at,
        })
    }

    /// Create a secret directly from a domain [`Payload`] (supporting all 6 secret kinds including
    /// [`VaultSecretKind::Passkey`] and `CODEC_VERSION = 2` [`Payload::Extended`]).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, codec/validation failure, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_secret_payload(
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
    ) -> Result<VaultSecret, ClientError> {
        let tag_refs: Vec<&str> = tags.iter().map(String::as_str).collect();
        self.create_secret_payload_with_revoked_at(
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
    pub(crate) async fn create_secret_payload_with_revoked_at(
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
    ) -> Result<VaultSecret, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        let secret_kind = secret_kind_for_payload(&payload)?;
        let parsed_path = VaultPath::parse(path)?;
        if let Some(ic) = icon_id {
            validate_icon_id(ic)?;
        }
        let now = floor_micros(Timestamp::now_utc())?;
        let secret_id = Id::now_v7();
        let version_id = Id::now_v7();

        self.validate_payload_for_fips(&payload)?;
        let encoded_payload = PayloadCodec::encode(&payload)?;
        let (mut key_meta, cert_meta) = build_local_aux_meta_for_mode(
            self.local_tenant_id,
            vault_id,
            secret_id,
            secret_kind,
            &payload,
            key_meta_in,
            cert_meta_in,
            now,
            key_revoked_at.is_some(),
            self.fips_mode,
        )?;
        if let (Some(rev), Some(km)) = (key_revoked_at, &mut key_meta) {
            km.revoked_at = Some(rev);
        }

        let ver_aad = ContextAad::secret_version(
            self.local_tenant_id,
            vault_id,
            secret_kind,
            secret_id,
            version_id,
            1,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::SecretMetadata(SecretMetadataBody {
            path: parsed_path.clone(),
            folder_id,
            title: SecretText::new(title.unwrap_or("")),
            tags: tags.iter().copied().map(SecretText::new).collect(),
            summary: SecretText::new(summary.unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::secret_metadata(
            self.local_tenant_id,
            vault_id,
            folder_id,
            secret_kind,
            secret_id,
            vault.current_dek_epoch,
            1,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let secret = VaultSecret {
            id: secret_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            folder_id,
            secret_kind,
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
        let version = VaultSecretVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            secret_id,
            secret_kind,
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
            Some(secret_id),
            now,
        );
        let login_index = build_local_login_index(
            &dek,
            self.local_tenant_id,
            vault_id,
            secret_id,
            vault.current_dek_epoch,
            &payload,
        )?;
        let passkey_idx = if let Payload::Passkey(ref pk) = payload {
            Some(build_passkey_index(
                &dek,
                self.local_tenant_id,
                vault_id,
                secret_id,
                vault.current_dek_epoch,
                pk,
            )?)
        } else {
            None
        };
        self.store
            .create_secret_with_passkey_index(
                CreateSecretRequest {
                    secret: secret.clone(),
                    version,
                    key_meta,
                    cert_meta,
                    login_index,
                    audit: Some(audit),
                },
                passkey_idx.as_ref(),
            )
            .await?;

        Ok(secret)
    }

    /// Update a secret directly with a domain [`Payload`] (supporting all 6 secret kinds and
    /// `CODEC_VERSION = 2` [`Payload::Extended`]).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, optimistic conflict, codec error, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_secret_payload(
        &self,
        vault_id: Id,
        secret_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        summary: Option<&str>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
        expected_row_version: u64,
    ) -> Result<VaultSecret, ClientError> {
        let tag_refs: Vec<&str> = tags.iter().map(String::as_str).collect();
        self.update_secret_payload_with_tags(
            vault_id,
            secret_id,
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
    pub(crate) async fn update_secret_payload_with_tags(
        &self,
        vault_id: Id,
        secret_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: &[&str],
        summary: Option<&str>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
        expected_row_version: u64,
    ) -> Result<VaultSecret, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let existing = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        let dek = self
            .unwrap_vault_dek(vault_id, vault.current_dek_epoch)
            .await?;
        if existing.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        if secret_kind_for_payload(&payload)? != existing.secret_kind {
            return Err(ClientError::InvalidInput("secret_kind mismatch"));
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

        self.validate_payload_for_fips(&payload)?;
        let encoded_payload = PayloadCodec::encode(&payload)?;
        let (key_meta, cert_meta) = build_local_aux_meta_for_mode(
            self.local_tenant_id,
            vault_id,
            secret_id,
            existing.secret_kind,
            &payload,
            key_meta_in,
            cert_meta_in,
            now,
            false,
            self.fips_mode,
        )?;

        let ver_aad = ContextAad::secret_version(
            self.local_tenant_id,
            vault_id,
            existing.secret_kind,
            secret_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt {
                dek_id: Some(vault.current_dek_id),
                dek_epoch: Some(vault.current_dek_epoch),
                ..HeaderExt::default()
            },
            &ver_aad,
            encoded_payload.expose(),
        )?;

        let meta_body = Payload::SecretMetadata(SecretMetadataBody {
            path: new_path.clone(),
            folder_id,
            title: SecretText::new(title.unwrap_or("")),
            tags: tags.iter().copied().map(SecretText::new).collect(),
            summary: SecretText::new(summary.unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::secret_metadata(
            self.local_tenant_id,
            vault_id,
            folder_id,
            existing.secret_kind,
            secret_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultSecretVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            secret_id,
            secret_kind: existing.secret_kind,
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
            Some(secret_id),
            now,
        );
        let login_index = build_local_login_index(
            &dek,
            self.local_tenant_id,
            vault_id,
            secret_id,
            vault.current_dek_epoch,
            &payload,
        )?;
        let passkey_idx = if let Payload::Passkey(ref pk) = payload {
            Some(build_passkey_index(
                &dek,
                self.local_tenant_id,
                vault_id,
                secret_id,
                vault.current_dek_epoch,
                pk,
            )?)
        } else {
            None
        };
        self.store
            .put_secret_version_with_passkey_index(
                PutSecretVersionRequest {
                    tenant_id: self.local_tenant_id,
                    vault_id,
                    secret_id,
                    new_version,
                    new_folder_id: folder_id,
                    new_path,
                    new_title: None,
                    new_metadata_cipher: metadata_cipher,
                    key_meta,
                    cert_meta,
                    login_index,
                    updated_by_kind: ActorKind::User,
                    updated_by_id: Some(self.local_tenant_id),
                    expected_row_version,
                    now,
                    audit: Some(audit),
                },
                passkey_idx.as_ref(),
            )
            .await?;

        Ok(self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?)
    }

    /// Replace encrypted `custom_fields` on any entry type (`Secret`/`Certificate`/`Key` via
    /// `CODEC_VERSION = 2` [`Payload::Extended`], or `Login`/`Note`/`Passkey` natively).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, codec limit violation, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn set_secret_custom_fields(
        &self,
        vault_id: Id,
        secret_id: Id,
        custom_fields: Vec<CustomField>,
        expected_row_version: u64,
    ) -> Result<VaultSecret, ClientError> {
        let _ = self.require_mk()?;
        let item = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        if item.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let summary = Self::secret_to_summary_with_limits(&item, &dek, &self.open_limits())?;
        let current = self
            .reveal_secret_payload_raw(vault_id, secret_id, None, true)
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
                urls,
                notes,
            } => match *inner {
                Payload::Login(mut l) => {
                    l.custom_fields = custom_fields;
                    let inner_login = Payload::Login(l);
                    if let Some(h) = hotp {
                        Payload::Extended {
                            inner: Box::new(inner_login),
                            custom_fields: Vec::new(),
                            hotp: Some(h),
                            urls: Vec::new(),
                            notes: vaelguard_core::SecretBytes::new(Vec::new()),
                        }
                    } else {
                        inner_login
                    }
                }
                other @ (Payload::Secret(_) | Payload::Certificate(_) | Payload::Key(_)) => {
                    if custom_fields.is_empty() && urls.is_empty() && notes.is_empty() {
                        other
                    } else {
                        Payload::Extended {
                            inner: Box::new(other),
                            custom_fields,
                            hotp: None,
                            urls,
                            notes,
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
                        urls: Vec::new(),
                        notes: vaelguard_core::SecretBytes::new(Vec::new()),
                    }
                }
            }
            _ => return Err(ClientError::Decode),
        };

        let key_meta_in = if item.secret_kind == VaultSecretKind::Key {
            let km = self
                .store
                .read_key_meta(self.local_tenant_id, vault_id, secret_id)
                .await?;
            Some(KeyMetaInputDto {
                key_usage: km.key_usage,
                key_kind: km.key_kind,
                visibility: km.visibility,
                algorithm: km.algorithm,
                fingerprint: km.fingerprint,
                public_blob: km.public_blob.map(vaelguard_core::api::Base64Bytes),
                comment: km.comment,
            })
        } else {
            None
        };
        let cert_meta_in = if item.secret_kind == VaultSecretKind::Certificate {
            let cm = self
                .store
                .read_cert_meta(self.local_tenant_id, vault_id, secret_id)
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

        self.update_secret_payload(
            vault_id,
            secret_id,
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
    pub async fn get_secret_custom_fields(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<CustomField>, ClientError> {
        let payload = self
            .reveal_secret_payload(vault_id, secret_id, None)
            .await?;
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

    /// Update a secret's `disabled` flag and `expires_at` timestamp, re-sealing `metadata_cipher`
    /// for `row_version + 1`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn set_secret_status(
        &self,
        vault_id: Id,
        secret_id: Id,
        disabled: bool,
        expires_at: Option<Timestamp>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let item = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        if item.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let next_row_ver = item
            .row_version
            .checked_add(1)
            .ok_or(ClientError::Conflict)?;
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let old_aad = ContextAad::secret_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.secret_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &self.open_limits(),
            &old_aad,
            &item.metadata_cipher,
        )?;
        let new_aad = ContextAad::secret_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.secret_kind,
            item.id,
            item.dek_epoch,
            next_row_ver,
        )?;
        let new_metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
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
            Some(secret_id),
            now,
        );
        Ok(self
            .store
            .set_secret_status(
                self.local_tenant_id,
                vault_id,
                secret_id,
                disabled,
                expires_at,
                &new_metadata_cipher,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Create a WebAuthn/FIDO2 passkey secret (`VaultSecretKind::Passkey`) and populate `vault_passkey_index`.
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
    ) -> Result<VaultSecret, ClientError> {
        self.create_secret_payload(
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
    ) -> Result<Vec<VaultSecret>, ClientError> {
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

    /// Compute the RFC 6238 TOTP code for a `Login` secret at `unix_secs`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing TOTP config, or OTP computation fails.
    pub async fn compute_secret_totp(
        &self,
        vault_id: Id,
        secret_id: Id,
        unix_secs: u64,
    ) -> Result<TotpCode, ClientError> {
        let payload = self
            .reveal_secret_payload_raw(vault_id, secret_id, None, true)
            .await?;
        let totp = match payload {
            Payload::Login(l) => l.totp,
            Payload::Extended { inner, .. } => match *inner {
                Payload::Login(l) => l.totp,
                _ => return Err(ClientError::InvalidInput("secret is not a login")),
            },
            _ => return Err(ClientError::InvalidInput("secret is not a login")),
        }
        .ok_or(ClientError::NotFound)?;
        Ok(compute_totp_fips(
            totp.alg.into(),
            &totp.secret,
            unix_secs,
            totp.period_secs,
            totp.digits,
            self.fips_mode,
        )?)
    }

    /// Atomically persist `hotp.counter.checked_add(1)` via `put_secret_version` **BEFORE** computing
    /// and returning the RFC 4226 HOTP code (preventing counter reuse on concurrent calls or crash).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] on counter overflow or optimistic concurrency race,
    /// [`ClientError::NotFound`] if the secret lacks HOTP config, or [`ClientError`] on DB/seal error.
    #[allow(clippy::too_many_lines)]
    pub async fn compute_and_advance_secret_hotp(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<SecretText, ClientError> {
        let vault = self.get_vault(vault_id).await?;
        let item = self
            .store
            .get_secret(self.local_tenant_id, vault_id, secret_id)
            .await?;
        if item.secret_kind != VaultSecretKind::Login {
            return Err(ClientError::InvalidInput("secret is not a login"));
        }
        let dek = self.unwrap_vault_dek(vault_id, item.dek_epoch).await?;
        let summary = Self::secret_to_summary_with_limits(&item, &dek, &self.open_limits())?;
        let payload = self
            .reveal_secret_payload_raw(vault_id, secret_id, None, true)
            .await?;

        let (login_body, custom_fields, mut hotp, urls, notes) = match payload {
            Payload::Extended {
                inner,
                custom_fields,
                hotp: Some(h),
                urls,
                notes,
            } => match *inner {
                Payload::Login(l) => (l, custom_fields, h, urls, notes),
                _ => return Err(ClientError::InvalidInput("secret is not a login")),
            },
            _ => return Err(ClientError::NotFound),
        };

        let counter_used = hotp.counter;
        validate_totp_alg_fips(hotp.alg, self.fips_mode)?;
        hotp.counter = counter_used.checked_add(1).ok_or(ClientError::Conflict)?;

        let updated_payload = Payload::Extended {
            inner: Box::new(Payload::Login(login_body)),
            custom_fields,
            hotp: Some(vaelguard_core::HotpConfig {
                alg: hotp.alg,
                digits: hotp.digits,
                counter: hotp.counter,
                secret: SecretBytes::from_slice(hotp.secret.expose()),
            }),
            urls,
            notes,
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
        let ver_aad = ContextAad::secret_version(
            self.local_tenant_id,
            vault_id,
            VaultSecretKind::Login,
            secret_id,
            version_id,
            next_ver_num,
            vault.current_dek_id,
            vault.current_dek_epoch,
        )?;
        let ciphertext = VgEnvelope::seal(
            &self.seal_config_symmetric(),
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
        let meta_body = Payload::SecretMetadata(SecretMetadataBody {
            path: path.clone(),
            folder_id: item.folder_id,
            title: SecretText::new(summary.title.as_deref().unwrap_or("")),
            tags: summary.tags.into_iter().map(SecretText::new).collect(),
            summary: SecretText::new(summary.summary.as_deref().unwrap_or("")),
        });
        let encoded_meta = PayloadCodec::encode(&meta_body)?;
        let meta_aad = ContextAad::secret_metadata(
            self.local_tenant_id,
            vault_id,
            item.folder_id,
            VaultSecretKind::Login,
            secret_id,
            vault.current_dek_epoch,
            next_row_ver,
        )?;
        let metadata_cipher = VgEnvelope::seal(
            &self.seal_config_symmetric(),
            KeyMaterial::Symmetric(&cur_dek),
            &HeaderExt::default(),
            &meta_aad,
            encoded_meta.expose(),
        )?;

        let new_version = VaultSecretVersion {
            id: version_id,
            tenant_id: self.local_tenant_id,
            vault_id,
            secret_id,
            secret_kind: VaultSecretKind::Login,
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
            "otp.hotp",
            Some("item"),
            Some(secret_id),
            now,
        );
        let login_index = build_local_login_index(
            &cur_dek,
            self.local_tenant_id,
            vault_id,
            secret_id,
            vault.current_dek_epoch,
            &updated_payload,
        )?;
        self.store
            .put_secret_version(PutSecretVersionRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                secret_id,
                new_version,
                new_folder_id: item.folder_id,
                new_path: path,
                new_title: None,
                new_metadata_cipher: metadata_cipher,
                key_meta: None,
                cert_meta: None,
                login_index,
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(self.local_tenant_id),
                expected_row_version: item.row_version,
                now,
                audit: Some(audit),
            })
            .await?;

        Ok(compute_hotp_fips(
            hotp.alg.into(),
            &hotp.secret,
            counter_used,
            hotp.digits,
            self.fips_mode,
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

    /// FIPS-aware offline HIBP breach check bound to this client's `fips_mode` policy.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `self.is_fips_mode()`, or [`ClientError`].
    pub fn check_password_offline_in_mode(
        &self,
        password: &SecretBytes,
        hashlist_path: &Path,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_offline_for_mode(password, hashlist_path, self.fips_mode)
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

    /// FIPS-aware online HIBP breach check bound to this client's `fips_mode` policy.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `self.is_fips_mode()`, or [`ClientError`].
    pub async fn check_password_online_hibp_in_mode(
        &self,
        password: &SecretBytes,
    ) -> Result<BreachResult, ClientError> {
        hibp::check_password_online_hibp_for_mode(password, self.fips_mode).await
    }

    /// Generate a Litestream replication YAML configuration for this database (refuses `VGDB1` and
    /// `FIPS_MODE` databases).
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] in `FIPS_MODE`, [`ClientError::InvalidInput`] on
    /// `VGDB1` or invalid URLs/paths, or [`ClientError::NotFound`] if the DB path is missing.
    pub fn generate_litestream_config(&self, replica_url: &str) -> Result<String, ClientError> {
        if self.fips_mode {
            return Err(ClientError::FipsDisallowed(
                "litestream replication is disallowed in FIPS mode",
            ));
        }
        if self.is_vgdb1 {
            return Err(ClientError::InvalidInput(
                "litestream is incompatible with VGDB1 encrypted containers; use --plain-sqlite",
            ));
        }
        let path = self
            .db_path
            .as_deref()
            .ok_or(ClientError::InvalidInput("litestream requires a disk path"))?;
        generate_litestream_config(path, replica_url)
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
        secret_id: Id,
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
            secret_id,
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

    /// Atomically verify and consume a `vgc_*` token across multiple secret/field requests in a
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
        for &(secret_id, capability, field_name, command) in checks {
            reqs.push(AgentTokenConsumeRequest {
                tenant_id: self.local_tenant_id,
                vault_id,
                secret_id,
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

    pub(crate) fn folder_to_dto_with_limits(
        folder: &VaultFolder,
        dek: &KeyBytes,
        limits: &OpenLimits,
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
            limits,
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

    pub(crate) fn secret_to_summary_with_limits(
        item: &VaultSecret,
        dek: &KeyBytes,
        limits: &OpenLimits,
    ) -> Result<SecretSummaryDto, ClientError> {
        let aad = ContextAad::secret_metadata(
            item.tenant_id,
            item.vault_id,
            item.folder_id,
            item.secret_kind,
            item.id,
            item.dek_epoch,
            item.row_version,
        )?;
        let (_hdr, pt) = VgEnvelope::open(
            KeyMaterial::Symmetric(dek),
            KeyKind::SymmetricKey,
            limits,
            &aad,
            &item.metadata_cipher,
        )?;
        let Payload::SecretMetadata(meta) = PayloadCodec::decode(pt.expose())? else {
            return Err(ClientError::Store(StoreError::Corrupt));
        };
        let title = (!meta.title.is_empty()).then(|| meta.title.as_str().to_owned());
        let tags = meta
            .tags
            .into_iter()
            .map(|t| t.as_str().to_owned())
            .collect();
        let summary = (!meta.summary.is_empty()).then(|| meta.summary.as_str().to_owned());
        Ok(SecretSummaryDto {
            id: item.id,
            vault_id: item.vault_id,
            folder_id: item.folder_id,
            secret_kind: item.secret_kind,
            key_usage: None,
            key_kind: None,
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
    if vaelguard_core::validate_token_prefix(&prefix).is_err() {
        return Err(ClientError::Forbidden);
    }
    let hash = KeyBytes::new(Sha256::digest(bytes).into());
    Ok((prefix, hash))
}

fn secret_kind_for_payload(payload: &Payload) -> Result<VaultSecretKind, ClientError> {
    match payload.profile_tag() {
        0x01 => Ok(VaultSecretKind::Secret),
        0x02 => Ok(VaultSecretKind::Login),
        0x03 => Ok(VaultSecretKind::Certificate),
        0x04 => Ok(VaultSecretKind::Key),
        0x05 => Ok(VaultSecretKind::Note),
        0x06 => Ok(VaultSecretKind::Passkey),
        _ => Err(ClientError::InvalidInput("unsupported secret payload kind")),
    }
}

pub(crate) fn compute_passkey_blind_hmac(
    dek: &KeyBytes,
    data: &[u8],
) -> Result<[u8; 32], ClientError> {
    let hk = Hkdf::<Sha256>::new(None, dek.expose());
    let mut index_key = KeyBytes::zeroed();
    hk.expand(b"vaelguard-passkey-index-v1", index_key.expose_mut())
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
    secret_id: Id,
    dek_epoch: u32,
    pk: &PasskeyBody,
) -> Result<VaultPasskeyIndex, ClientError> {
    let rp_id_hmac = compute_passkey_blind_hmac(dek, pk.rp_id.as_bytes())?;
    let cred_id_hmac = compute_passkey_blind_hmac(dek, pk.credential_id.expose())?;
    Ok(VaultPasskeyIndex {
        secret_id,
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

async fn unlock_vgdb1_slot_blocking(
    db_id: [u8; 16],
    slot: &vaelguard_seal::Vgdb1UnlockSlot,
    factors: &[LocalFactorInput<'_>],
    limits: OpenLimits,
) -> Result<KeyBytes, ClientError> {
    let target_slot_id = slot.slot_id;
    let mk_epoch = slot.mk_epoch;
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
            mk_epoch,
            &manifest_bytes,
            &wrapped_mk,
            &borrowed,
            &limits,
        )
    })
    .await
    .map_err(|_| ClientError::Io("local mk unlock task failed"))?
    .map_err(|e| match e {
        vaelguard_seal::SealError::FipsDisallowed(msg) => ClientError::FipsDisallowed(msg),
        _ => ClientError::AuthFailed,
    })
}

pub(crate) fn validate_payload_fips_flag(
    payload: &Payload,
    fips_mode: bool,
) -> Result<(), ClientError> {
    if !fips_mode {
        return Ok(());
    }
    match payload {
        Payload::Login(l) => {
            if let Some(ref t) = l.totp {
                validate_totp_alg_fips(t.alg, true)?;
            }
        }
        Payload::Passkey(pk) => {
            if pk.alg == PasskeyAlg::Ed25519 {
                return Err(ClientError::FipsDisallowed(
                    "Ed25519 passkeys are disallowed in FIPS mode",
                ));
            }
        }
        Payload::Key(kb) => {
            validate_key_body_fips(kb)?;
        }
        Payload::Extended { inner, hotp, .. } => {
            if let Some(h) = hotp {
                validate_totp_alg_fips(h.alg, true)?;
            }
            validate_payload_fips_flag(inner, true)?;
        }
        Payload::Secret(_)
        | Payload::Note(_)
        | Payload::Certificate(_)
        | Payload::FolderLabel(_)
        | Payload::SecretMetadata(_)
        | Payload::AttachmentMeta(_)
        | Payload::WrappedDek(_)
        | Payload::PrincipalKeyBackup(_)
        | Payload::WrappedLocalMk(_) => {}
    }
    Ok(())
}

fn validate_key_body_fips(kb: &KeyBody) -> Result<(), ClientError> {
    if kb.key_usage == KeyUsage::Age {
        return Err(ClientError::FipsDisallowed(
            "age keys are disallowed in FIPS mode",
        ));
    }
    if matches!(
        kb.format,
        KeyBodyFormat::SshParsed {
            alg: SshKeyAlg::Ed25519,
            ..
        }
    ) {
        return Err(ClientError::FipsDisallowed(
            "Ed25519 SSH keys are disallowed in FIPS mode",
        ));
    }
    if let KeyBodyFormat::Unified(ref u) = kb.format {
        if !u.key_kind.is_fips_allowed()
            || u.key_kind.validate_for_usage(kb.key_usage, true).is_err()
        {
            return Err(ClientError::FipsDisallowed(
                "Ed25519/X25519 keys are disallowed in FIPS mode",
            ));
        }
        if matches!(
            kb.key_usage,
            KeyUsage::Tls | KeyUsage::Signing | KeyUsage::Ssh
        ) && let Some(ref priv_bytes) = u.private_key
        {
            validate_pkcs8_fips(priv_bytes.expose())?;
        }
    }
    let alg_lower = kb.algorithm.to_ascii_lowercase();
    if alg_lower.contains("ed25519") || alg_lower.contains("x25519") || alg_lower == "age" {
        return Err(ClientError::FipsDisallowed(
            "Ed25519/X25519/age keys are disallowed in FIPS mode",
        ));
    }
    Ok(())
}

fn ensure_passphrase_secret_eligible(
    secret: &VaultSecret,
    now: Timestamp,
) -> Result<(), ClientError> {
    if secret.secret_kind != VaultSecretKind::Secret
        || secret.deleted_at.is_some()
        || secret.disabled
        || secret.expires_at.is_some_and(|exp| exp <= now)
    {
        return Err(ClientError::Conflict);
    }
    Ok(())
}

fn enforce_export_key_fips(
    fips_mode: bool,
    key_kind: CoreKeyKind,
    key_usage: KeyUsage,
    priv_pkcs8_opt: Option<&[u8]>,
) -> Result<(), ClientError> {
    if fips_mode
        && (!key_kind.is_fips_allowed()
            || key_usage == KeyUsage::Age
            || key_kind.validate_for_usage(key_usage, true).is_err())
    {
        return Err(ClientError::FipsDisallowed(
            "key algorithm or usage is disallowed in FIPS mode",
        ));
    }
    key_kind.validate_for_usage(key_usage, fips_mode)?;
    if fips_mode
        && !key_kind.is_symmetric()
        && matches!(key_usage, KeyUsage::Tls | KeyUsage::Signing | KeyUsage::Ssh)
        && let Some(priv_bytes) = priv_pkcs8_opt
    {
        validate_pkcs8_fips(priv_bytes)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_local_aux_meta_for_mode(
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    secret_kind: VaultSecretKind,
    payload: &Payload,
    key_meta_in: Option<&KeyMetaInputDto>,
    cert_meta_in: Option<&CertMetaInputDto>,
    now: Timestamp,
    allow_revoked_public_placeholder: bool,
    fips_mode: bool,
) -> Result<(Option<VaultKeyMeta>, Option<VaultCertMeta>), ClientError> {
    validate_payload_fips_flag(payload, fips_mode)?;
    if fips_mode && let Some(km) = key_meta_in {
        let alg_lower = km.algorithm.to_ascii_lowercase();
        if km.key_usage == KeyUsage::Age
            || alg_lower.contains("ed25519")
            || alg_lower.contains("x25519")
            || alg_lower == "age"
        {
            return Err(ClientError::FipsDisallowed(
                "Ed25519/X25519/age keys are disallowed in FIPS mode",
            ));
        }
    }
    let inner_payload = unwrap_extended_inner(payload);
    let key_meta = if secret_kind == VaultSecretKind::Key {
        Some(build_local_key_meta(
            tenant_id,
            vault_id,
            secret_id,
            inner_payload,
            key_meta_in,
            now,
            allow_revoked_public_placeholder,
        )?)
    } else {
        None
    };

    let cert_meta = if secret_kind == VaultSecretKind::Certificate {
        Some(build_local_cert_meta(
            tenant_id,
            vault_id,
            secret_id,
            inner_payload,
            cert_meta_in,
            now,
        )?)
    } else {
        None
    };

    Ok((key_meta, cert_meta))
}

#[allow(clippy::too_many_lines)]
fn build_local_key_meta(
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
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
    let derived_key_kind = match format {
        KeyBodyFormat::Unified(u) => Some(u.key_kind),
        _ => None,
    };
    if let Some(km) = key_meta_in {
        let has_private_material = *visibility == KeyVisibility::Private
            || matches!(
                format,
                KeyBodyFormat::SshParsed {
                    private: Some(_),
                    ..
                }
            )
            || matches!(
                format,
                KeyBodyFormat::Unified(u) if u.private_key.is_some()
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
        if let (Some(in_kind), Some(der_kind)) = (km.key_kind, derived_key_kind)
            && in_kind != der_kind
        {
            return Err(ClientError::InvalidInput(
                "key_meta key_kind disagrees with key payload",
            ));
        }
        if let Some(kind) = km.key_kind
            && kind.is_symmetric() != (km.key_usage == KeyUsage::Symmetric)
        {
            return Err(ClientError::InvalidInput(
                "key_meta key_kind disagrees with key_usage",
            ));
        }
        let is_sym = *key_usage == KeyUsage::Symmetric
            || km.key_usage == KeyUsage::Symmetric
            || km.key_kind.is_some_and(CoreKeyKind::is_symmetric);
        let (fingerprint, public_blob) = match format {
            KeyBodyFormat::Unified(u) => {
                if u.key_kind.is_symmetric() || is_sym {
                    ("0".repeat(64), None)
                } else {
                    let fp = u
                        .public_key
                        .as_deref()
                        .map_or_else(|| "0".repeat(64), sha256_hex_lower);
                    (fp, u.public_key.clone())
                }
            }
            _ => {
                if is_sym {
                    ("0".repeat(64), None)
                } else if let Some(ref blob) = km.public_blob {
                    if public_blob_has_private_markers(*key_usage, &blob.0) {
                        return Err(ClientError::InvalidInput(
                            "public_blob cannot contain private key material",
                        ));
                    }
                    (km.fingerprint.clone(), Some(blob.0.clone()))
                } else {
                    (km.fingerprint.clone(), None)
                }
            }
        };
        return Ok(VaultKeyMeta {
            secret_id,
            tenant_id,
            vault_id,
            key_usage: km.key_usage,
            key_kind: derived_key_kind.or(km.key_kind),
            visibility: km.visibility,
            algorithm: km.algorithm.clone(),
            fingerprint,
            public_blob,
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
        KeyBodyFormat::GenericRaw(raw)
            if *visibility == KeyVisibility::Public && *key_usage != KeyUsage::Symmetric =>
        {
            (sha256_hex_lower(raw.expose()), None, None)
        }
        KeyBodyFormat::GenericRaw(_) => ("0".repeat(64), None, None),
        KeyBodyFormat::Unified(u) => {
            let comment = (!u.comment.is_empty()).then(|| u.comment.clone());
            if u.key_kind.is_symmetric() {
                ("0".repeat(64), None, comment)
            } else {
                let fp = u
                    .public_key
                    .as_deref()
                    .map_or_else(|| "0".repeat(64), sha256_hex_lower);
                (fp, u.public_key.clone(), comment)
            }
        }
    };
    Ok(VaultKeyMeta {
        secret_id,
        tenant_id,
        vault_id,
        key_usage: *key_usage,
        key_kind: derived_key_kind,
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
    secret_id: Id,
    inner_payload: &Payload,
    cert_meta_in: Option<&CertMetaInputDto>,
    now: Timestamp,
) -> Result<VaultCertMeta, ClientError> {
    let Payload::Certificate(cb) = inner_payload else {
        return Err(ClientError::InvalidInput("payload must be certificate"));
    };
    let cm_owned;
    let cm = if let Some(cm) = cert_meta_in {
        cm
    } else {
        let parsed = parse_cert_metadata(&cb.leaf, Some(cb.encoding))
            .map_err(|_| ClientError::InvalidInput("missing cert_meta"))?;
        cm_owned = cert_meta_input_from_parsed(&parsed)?;
        &cm_owned
    };
    let encoding = cm.encoding.unwrap_or(cb.encoding);
    let fingerprint = cm
        .fingerprint
        .clone()
        .unwrap_or_else(|| sha256_hex_lower(&cb.leaf));
    let not_before = parse_rfc3339_micros(&cm.not_before)?;
    let not_after = parse_rfc3339_micros(&cm.not_after)?;
    Ok(VaultCertMeta {
        secret_id,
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

struct ParsedImportBundle {
    key: Option<(KeyUsage, UnifiedKeyMaterial)>,
    cert: Option<(CertificateBody, ParsedCertMetadata)>,
    used_passphrase: Option<SecretText>,
}

fn resolve_unique_title_and_path(
    ancestors: &[&str],
    title: &str,
    taken: &HashSet<String>,
) -> Result<(String, VaultPath), ClientError> {
    let base_path = derive_canonical_path(ancestors, title)?;
    if !taken.contains(base_path.as_str()) {
        return Ok((title.to_owned(), base_path));
    }

    let base_slug = slugify_segment(title)?;
    let prefix = if ancestors.is_empty() {
        String::new()
    } else {
        let mut p = Vec::with_capacity(ancestors.len());
        for a in ancestors {
            p.push(slugify_segment(a)?);
        }
        format!("{}/", p.join("/"))
    };

    for n in 2..=1000u32 {
        let suffix = format!("-{n}");
        if let Some((cand_title, cand_path)) =
            build_suffixed_candidate(title, &base_slug, &prefix, &suffix)?
            && !taken.contains(cand_path.as_str())
        {
            return Ok((cand_title, cand_path));
        }
    }

    for _ in 0..8 {
        let u_str = Id::now_v7().simple().to_string();
        let suffix = format!("-{}", &u_str[..8]);
        if let Some((cand_title, cand_path)) =
            build_suffixed_candidate(title, &base_slug, &prefix, &suffix)?
            && !taken.contains(cand_path.as_str())
        {
            return Ok((cand_title, cand_path));
        }
    }
    Err(ClientError::Conflict)
}

fn build_suffixed_candidate(
    raw_title: &str,
    base_slug: &str,
    prefix: &str,
    suffix: &str,
) -> Result<Option<(String, VaultPath)>, ClientError> {
    let max_slug_bytes = 128usize
        .min(vaelguard_core::MAX_VAULT_PATH_BYTES.saturating_sub(prefix.len()))
        .saturating_sub(suffix.len());
    if max_slug_bytes == 0 {
        return Ok(None);
    }
    let mut cut = base_slug.len().min(max_slug_bytes);
    while cut > 0 && !base_slug.is_char_boundary(cut) {
        cut -= 1;
    }
    let trimmed_slug = base_slug[..cut].trim_end_matches(['-', '.']);
    if trimmed_slug.is_empty() {
        return Ok(None);
    }
    let full = format!("{prefix}{trimmed_slug}{suffix}");
    let path = VaultPath::parse(&full)?;
    let title = format!("{raw_title}{suffix}");
    Ok(Some((title, path)))
}

fn cert_meta_input_from_parsed(
    parsed: &ParsedCertMetadata,
) -> Result<CertMetaInputDto, ClientError> {
    Ok(CertMetaInputDto {
        encoding: Some(parsed.encoding),
        fingerprint: Some(parsed.fingerprint.clone()),
        subject: parsed.subject.clone(),
        issuer: parsed.issuer.clone(),
        serial: parsed.serial.clone(),
        not_before: format_rfc3339_micros(parsed.not_before)?,
        not_after: format_rfc3339_micros(parsed.not_after)?,
    })
}

fn cert_body_to_der(cb: &CertificateBody) -> Result<(Vec<u8>, Vec<Vec<u8>>), ClientError> {
    match cb.encoding {
        CertEncoding::Der => Ok((cb.leaf.clone(), cb.chain.clone())),
        CertEncoding::Pem => {
            let leaf_der = decode_cert_pem_to_der(&cb.leaf)?;
            let mut chain_der = Vec::with_capacity(cb.chain.len());
            for c in &cb.chain {
                chain_der.push(decode_cert_pem_to_der(c)?);
            }
            Ok((leaf_der, chain_der))
        }
        CertEncoding::OpensshCert => Err(ClientError::InvalidInput(
            "OpenSSH certificate cannot be converted to X.509 DER",
        )),
    }
}

fn into_key_body(mut payload: Payload) -> Result<KeyBody, ClientError> {
    loop {
        match payload {
            Payload::Key(kb) => return Ok(kb),
            Payload::Extended { inner, .. } => payload = *inner,
            _ => return Err(ClientError::InvalidInput("expected key payload")),
        }
    }
}

fn extract_unified_for_export(kb: KeyBody) -> Result<UnifiedKeyMaterial, ClientError> {
    match kb.format {
        KeyBodyFormat::Unified(u) => Ok(u),
        KeyBodyFormat::SshParsed {
            alg,
            pub_blob,
            comment,
            private: _,
        } => {
            let key_kind = match alg {
                SshKeyAlg::Ed25519 => CoreKeyKind::Ed25519,
                SshKeyAlg::EcdsaNistP256 => CoreKeyKind::EcP256,
                SshKeyAlg::Rsa => CoreKeyKind::Rsa2048,
            };
            Ok(UnifiedKeyMaterial {
                key_kind,
                public_key: Some(pub_blob),
                private_key: None,
                comment,
            })
        }
        KeyBodyFormat::GenericRaw(_) => Err(ClientError::InvalidInput(
            "legacy raw key must be stored as UnifiedKeyMaterial for structured export",
        )),
    }
}

fn extract_passphrase_from_secret_payload(payload: &Payload) -> Result<SecretText, ClientError> {
    let Payload::Secret(sb) = unwrap_extended_inner(payload) else {
        return Err(ClientError::InvalidInput(
            "linked passphrase item must be a Secret",
        ));
    };
    let bytes = match sb {
        SecretBody::Opaque(b) => b.expose(),
        SecretBody::KvFields(fields) => {
            let target = fields
                .iter()
                .find(|f| f.name == "passphrase")
                .or_else(|| fields.iter().find(|f| f.name == "password"))
                .or_else(|| (fields.len() == 1).then(|| &fields[0]))
                .ok_or(ClientError::InvalidInput(
                    "linked KV secret must contain a 'passphrase' or 'password' field",
                ))?;
            target.value.expose()
        }
    };
    if bytes.is_empty() {
        return Err(ClientError::InvalidInput(
            "linked passphrase secret is empty",
        ));
    }
    SecretText::from_utf8(bytes)
        .map_err(|_| ClientError::InvalidInput("linked passphrase must be valid UTF-8 without NUL"))
}

fn build_local_login_index(
    dek: &KeyBytes,
    tenant_id: Id,
    vault_id: Id,
    secret_id: Id,
    dek_epoch: u32,
    payload: &Payload,
) -> Result<Vec<VaultLoginIndex>, ClientError> {
    let Payload::Login(login) = unwrap_extended_inner(payload) else {
        return Ok(Vec::new());
    };
    if login.urls.is_empty() {
        return Ok(Vec::new());
    }
    let hk = Hkdf::<Sha256>::new(None, dek.expose());
    let mut index_key = KeyBytes::zeroed();
    hk.expand(b"vaelguard-login-index-v1", index_key.expose_mut())
        .map_err(|_| ClientError::InvalidInput("hkdf expand failed"))?;

    let mut origins = BTreeSet::new();
    for raw_url in &login.urls {
        if let Ok(parsed) = Url::parse(raw_url.as_str())
            && let Some(host) = parsed.host_str()
        {
            let origin = match parsed.port() {
                Some(port) => format!("{}://{}:{}", parsed.scheme(), host, port),
                None => format!("{}://{}", parsed.scheme(), host),
            };
            origins.insert(origin);
        }
    }

    let mut out = Vec::with_capacity(origins.len());
    for origin in origins {
        let mut mac = Hmac::<Sha256>::new_from_slice(index_key.expose())
            .map_err(|_| ClientError::InvalidInput("hmac init failed"))?;
        mac.update(origin.as_bytes());
        let origin_hmac: [u8; 32] = mac.finalize().into_bytes().into();
        out.push(VaultLoginIndex {
            tenant_id,
            vault_id,
            secret_id,
            dek_epoch,
            match_kind: LoginMatchKind::Origin,
            origin_hmac,
        });
    }
    Ok(out)
}

fn validate_export_dest_path(path: &Path) -> Result<(), ClientError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(ClientError::InvalidInput("invalid export destination path"));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ClientError::InvalidInput(
            "refusing symlink or non-file export destination",
        ));
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "refusing symlinked export parent directory",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(ClientError::Io("failed checking export parent directory")),
        }
        cur = dir.parent();
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_export_parent_dir(parent: &Path) -> Result<(), ClientError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let uid = crate::config::current_uid()?;
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ClientError::InvalidInput(
                    "refusing symlink or non-directory export parent",
                ));
            }
            if meta.uid() != uid {
                return Err(ClientError::InvalidInput(
                    "export parent directory owner mismatch",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut missing = Vec::new();
            let mut cur = Some(parent);
            while let Some(dir) = cur {
                if dir.as_os_str().is_empty() {
                    break;
                }
                match std::fs::symlink_metadata(dir) {
                    Ok(_) => break,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        missing.push(dir.to_path_buf());
                        cur = dir.parent();
                    }
                    Err(_) => {
                        return Err(ClientError::Io(
                            "failed inspecting missing export parent directory",
                        ));
                    }
                }
            }
            for d in missing.into_iter().rev() {
                match std::fs::DirBuilder::new().mode(0o700).create(&d) {
                    Ok(()) => {
                        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                            .map_err(|_| {
                                ClientError::Io("failed setting 0700 on export directory")
                            })?;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => {
                        return Err(ClientError::Io("failed creating export directory"));
                    }
                }
                let d_meta = std::fs::symlink_metadata(&d)
                    .map_err(|_| ClientError::Io("failed stating created export directory"))?;
                if d_meta.file_type().is_symlink()
                    || !d_meta.file_type().is_dir()
                    || d_meta.uid() != uid
                    || (d_meta.mode() & 0o777) != 0o700
                {
                    return Err(ClientError::InvalidInput(
                        "created export directory failed ownership or 0700 check",
                    ));
                }
            }
            Ok(())
        }
        Err(_) => Err(ClientError::Io("failed inspecting export parent directory")),
    }
}

fn atomic_write_file_0600(dest_path: &Path, bytes: &[u8]) -> Result<(), ClientError> {
    validate_export_dest_path(dest_path)?;
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        ensure_export_parent_dir(parent)?;
        let tmp_path = parent.join(format!(".vaelguard-export-{}.tmp", Id::now_v7()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|_| ClientError::Io("failed creating temporary export file"))?;
        let write_res = (|| -> std::io::Result<()> {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.write_all(bytes)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io("failed writing export file"));
        }
        if std::fs::rename(&tmp_path, dest_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io("failed renaming export file"));
        }
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(parent).is_err() {
            std::fs::create_dir_all(parent)
                .map_err(|_| ClientError::Io("failed creating export directory"))?;
        }
        let tmp_path = parent.join(format!(".vaelguard-export-{}.tmp", Id::now_v7()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|_| ClientError::Io("failed creating temporary export file"))?;
        let write_res = (|| -> std::io::Result<()> {
            file.write_all(bytes)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io("failed writing export file"));
        }
        if std::fs::rename(&tmp_path, dest_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Io("failed renaming export file"));
        }
    }

    Ok(())
}

fn is_unsafe_yaml_scalar_char(c: char) -> bool {
    c == '\\' || c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')
}

/// Generate a valid Litestream YAML configuration for continuous WAL replication of `db_path`
/// to `replica_url` (e.g. `s3://bucket/path`, `file:///backups/vaelguard`).
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if `db_path` is non-UTF-8/empty/contains control bytes,
/// `replica_url` is not a valid URL with an allowed scheme (`s3`, `gcs`, `abs`, `sftp`, `file`,
/// `nats`), either contains unsafe YAML control characters, or the URL contains a backslash.
pub fn generate_litestream_config(
    db_path: &Path,
    replica_url: &str,
) -> Result<String, ClientError> {
    if (db_path.exists() || std::fs::symlink_metadata(db_path).is_ok())
        && sniff_container_format(db_path)? == DetectedContainer::Vgdb1
    {
        let hdr = read_vgdb1_header_unverified(db_path)?;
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

    // Litestream expands environment variables before parsing YAML. Encode dollar
    // signs as YAML escapes so that expansion cannot alter the quoted scalars.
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

#[cfg(test)]
mod tests {
    use super::*;
    use vaelguard_core::api::KeyMetaInputDto;

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn med01_and_med02_fips_export_and_public_blob_marker_regressions() {
        #[cfg(target_os = "macos")]
        let dir = tempfile::tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temp root"),
        )
        .expect("tempdir");
        #[cfg(not(target_os = "macos"))]
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("med01-med02.vgdb");
        let pass = SecretBytes::from_slice(b"correct horse battery staple");
        let params = LocalPasswordParams {
            mem_kib: 19_456,
            time: 1,
            parallelism: 1,
        };

        let mut client = LocalVaultClient::init_vgdb(
            &db_path,
            "primary",
            &[LocalFactorInput::Password(&pass)],
            params,
            false,
        )
        .await
        .expect("init_vgdb");
        let vault = client
            .get_vault_by_slug("default")
            .await
            .expect("default vault");

        // Store non-FIPS keys while non-FIPS (Ed25519 SSH, X25519 Age, revoked Ed25519 SSH).
        let (ed_dto, _) = client
            .generate_and_store_key(
                vault.id,
                None,
                "Legacy Ed25519",
                CoreKeyKind::Ed25519,
                KeyUsage::Ssh,
                "legacy@host",
                None,
                vec![],
                None,
            )
            .await
            .expect("store ed25519");
        let (rev_ed_dto, _) = client
            .generate_and_store_key(
                vault.id,
                None,
                "Revoked Ed25519",
                CoreKeyKind::Ed25519,
                KeyUsage::Ssh,
                "rev@host",
                None,
                vec![],
                None,
            )
            .await
            .expect("store revoked ed25519");
        client
            .revoke_key_secret(vault.id, rev_ed_dto.id, 1)
            .await
            .expect("revoke ed25519");
        let (age_dto, _) = client
            .generate_and_store_key(
                vault.id,
                None,
                "Legacy Age",
                CoreKeyKind::X25519,
                KeyUsage::Age,
                "",
                None,
                vec![],
                None,
            )
            .await
            .expect("store age");

        // MED-02: build_local_key_meta must reject private markers in caller-supplied GenericRaw public_blob.
        let now = floor_micros(Timestamp::now_utc()).expect("now");
        let raw_payload = Payload::Key(KeyBody {
            key_usage: KeyUsage::Pgp,
            visibility: KeyVisibility::Public,
            algorithm: "pgp".to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"pgp-pub")),
        });
        let bad_km_in = KeyMetaInputDto {
            key_usage: KeyUsage::Pgp,
            key_kind: None,
            visibility: KeyVisibility::Public,
            algorithm: "pgp".to_owned(),
            fingerprint: "a".repeat(64),
            public_blob: Some(vaelguard_core::api::Base64Bytes(
                b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret".to_vec(),
            )),
            comment: None,
        };
        assert!(matches!(
            build_local_key_meta(
                client.local_tenant_id,
                vault.id,
                Id::now_v7(),
                &raw_payload,
                Some(&bad_km_in),
                now,
                false,
            ),
            Err(ClientError::InvalidInput(_))
        ));

        // Simulate FIPS mode enforcement on legacy keys in export_key_or_cert (MED-01).
        client.fips_mode = true;
        for (secret_id, fmt) in [
            (ed_dto.id, KeyOrCertExportFormat::Pkcs8PlainPem),
            (ed_dto.id, KeyOrCertExportFormat::OpenSshPublicLine),
            (ed_dto.id, KeyOrCertExportFormat::SpkiPublicPem),
            (ed_dto.id, KeyOrCertExportFormat::Pkcs8EncryptedPem),
            (ed_dto.id, KeyOrCertExportFormat::OpenSshPlainPem),
            (rev_ed_dto.id, KeyOrCertExportFormat::OpenSshPublicLine),
            (rev_ed_dto.id, KeyOrCertExportFormat::SpkiPublicPem),
            (age_dto.id, KeyOrCertExportFormat::AgeIdentity),
            (age_dto.id, KeyOrCertExportFormat::AgeRecipient),
            (age_dto.id, KeyOrCertExportFormat::SpkiPublicPem),
        ] {
            let out_path = dir.path().join("should-not-write.out");
            let err = client
                .export_key_or_cert(
                    vault.id,
                    secret_id,
                    fmt,
                    Some(&SecretText::new("export-pass")),
                    &out_path,
                )
                .await
                .expect_err("FIPS mode must refuse non-FIPS export");
            assert!(
                matches!(err, ClientError::FipsDisallowed(_)),
                "expected FipsDisallowed for {fmt:?}, got {err:?}"
            );
            assert!(!out_path.exists());
        }
    }
}
