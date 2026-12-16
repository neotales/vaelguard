//! Lifecycle: `init*` bootstrap, `unlock*`, `seal_plaintext_vgdb*`, lock-slot management.
//!
//! Bootstrap materializes exactly one `vault_scope` (`InstanceFlavor::User`),
//! one `vault` (`EncryptionMode::ServerSealed`, slug `default`), one initial
//! inner `VaultKeyEpoch`, one `LocalMk` `VaultKeySlot` wrapping a fresh DEK,
//! and one `vault_local_unlock_slot` wrapping `local_mk` — inside one store
//! transaction (plus the sealed `VGDB1\0` container write for encrypted mode).

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vaelguard_core::{
    ActorKind, AuditOutcome, EncryptionMode, Id, InstanceFlavor, KeyBytes, KeyEpochLayer,
    KeyStatus, LocalFactorKind, PrincipalKind, ScopeStatus, SlotLayer, StoreError, StoreFormat,
    Vault, VaultAuditInput, VaultKeyEpoch, VaultKeySlot, VaultKind, VaultLocalUnlockSlot,
    VaultScope, VaultSlug, VaultStore, WrappedDekBody,
};
use vaelguard_seal::{
    CipherId, ContextAad, FactorManifest, HeaderExt, KeyMaterial, LocalFactorInput,
    LocalPasswordParams, OpenLimits, VGDB1_FLAG_FIPS_MODE, VgEnvelope, Vgdb1CipherSuite,
    Vgdb1KdfPolicy, Vgdb1SealParams, combine_factors_and_seal_local_mk,
    combine_factors_and_seal_local_mk_fips, open_vgdb1_container, unlock_local_mk,
    validate_slot_label,
};
use vaelguard_store::sqlite::{
    BatchPersistGuard, LocalSqliteBootstrap, OpenOptions, RamSqlitePool, SqliteVaultStore,
    VaultSqlitePool, Vgdb1Persister, bootstrap_local_singleton, open_with_options, open_with_pool,
    verify_store_integrity_and_audit,
};
use zeroize::Zeroizing;

use super::{
    InitVgdbOptions, LocalVaultClient, VgdbContainerMode, ensure_existing_regular_vgdb, now_micros,
    to_owned_factors,
};
use crate::error::ClientError;
use crate::vgdb1_io::{
    DetectedContainer, Vgdb1DiskPersister, build_vgdb1_slots_from_rows,
    ensure_no_symlinks_on_vgdb_path, read_vgdb1_bytes_locked, remove_sqlite_wal_shm_sidecars,
    sniff_container_format, validate_vgdb_file_path, write_sealed_vgdb1_locked,
};

const DEFAULT_VAULT_SLUG: &str = "default";

fn local_open_options(litestream_managed: bool) -> OpenOptions {
    OpenOptions {
        store_format: StoreFormat::LocalSqlite,
        litestream_managed,
        ..OpenOptions::default()
    }
}

async fn seal_local_mk_blocking(
    db_id: [u8; 16],
    slot_id: Id,
    local_mk: KeyBytes,
    factors: Vec<super::OwnedLocalFactor>,
    password_params: LocalPasswordParams,
    fips: bool,
    fips_iterations: u32,
) -> Result<(Vec<u8>, Vec<u8>), ClientError> {
    tokio::task::spawn_blocking(move || {
        let borrowed: Vec<LocalFactorInput<'_>> = factors
            .iter()
            .map(super::OwnedLocalFactor::as_input)
            .collect();
        if fips {
            combine_factors_and_seal_local_mk_fips(
                &db_id,
                slot_id,
                1,
                &local_mk,
                &borrowed,
                fips_iterations,
            )
        } else {
            combine_factors_and_seal_local_mk(
                &db_id,
                slot_id,
                1,
                &local_mk,
                &borrowed,
                password_params,
                CipherId::XChaCha20Poly1305,
            )
        }
    })
    .await
    .map_err(|_| ClientError::Io("local mk seal task failed"))?
    .map_err(ClientError::from)
}

async fn unlock_slot_blocking(
    db_id: [u8; 16],
    slot_id: Id,
    manifest: Vec<u8>,
    wrapped: Vec<u8>,
    factors: Vec<super::OwnedLocalFactor>,
    limits: OpenLimits,
) -> Result<KeyBytes, ClientError> {
    tokio::task::spawn_blocking(move || {
        let borrowed: Vec<LocalFactorInput<'_>> = factors
            .iter()
            .map(super::OwnedLocalFactor::as_input)
            .collect();
        unlock_local_mk(&db_id, slot_id, 1, &manifest, &wrapped, &borrowed, &limits)
    })
    .await
    .map_err(|_| ClientError::Io("local mk unlock task failed"))?
    .map_err(|e| match e {
        vaelguard_seal::SealError::FipsDisallowed(msg) => ClientError::FipsDisallowed(msg),
        _ => ClientError::AuthFailed,
    })
}

fn wrap_dek_blocking(
    scope_id: Id,
    vault_id: Id,
    key_slot_id: Id,
    dek_id: Id,
    local_mk: &KeyBytes,
    dek: &KeyBytes,
    fips: bool,
) -> Result<Vec<u8>, ClientError> {
    let aad = ContextAad::key_slot(
        scope_id,
        vault_id,
        SlotLayer::VaultDek,
        key_slot_id,
        dek_id,
        1,
        PrincipalKind::LocalMk,
        scope_id,
        None,
    )?;
    let body = WrappedDekBody {
        dek: KeyBytes::new(*dek.expose()),
    }
    .encode();
    let config = if fips {
        vaelguard_seal::SealConfig::symmetric_fips()
    } else {
        vaelguard_seal::SealConfig::symmetric_default()
    };
    let ext = HeaderExt {
        dek_id: Some(dek_id),
        dek_epoch: Some(1),
        slot_id: Some(key_slot_id),
        ..HeaderExt::default()
    };
    Ok(VgEnvelope::seal(
        &config,
        KeyMaterial::Symmetric(local_mk),
        &ext,
        &aad,
        body.expose(),
    )?)
}

#[allow(clippy::too_many_arguments)]
async fn bootstrap_singleton(
    store: &SqliteVaultStore<VaultSqlitePool>,
    is_disk: bool,
    litestream_managed: bool,
    scope_id: Id,
    vault_id: Id,
    dek_id: Id,
    key_slot_id: Id,
    wrapped_dek: Vec<u8>,
    now: vaelguard_core::Timestamp,
) -> Result<(), ClientError> {
    let bootstrap = LocalSqliteBootstrap {
        scope: VaultScope {
            id: scope_id,
            flavor: InstanceFlavor::User,
            status: ScopeStatus::Active,
            created_at: now,
            updated_at: now,
            row_version: 1,
        },
        vault: Vault {
            id: vault_id,
            scope_id,
            slug: VaultSlug::parse(DEFAULT_VAULT_SLUG)
                .map_err(|_| ClientError::InvalidInput("invalid default vault slug"))?,
            name: "Default".to_owned(),
            description: None,
            vault_kind: VaultKind::Personal,
            encryption_mode: EncryptionMode::ServerSealed,
            current_inner_key_id: dek_id,
            current_outer_key_id: None,
            rekey_required: false,
            sync_seq: 0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            row_version: 1,
        },
        epochs: vec![VaultKeyEpoch {
            vault_id,
            id: dek_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            created_at: now,
            retired_at: None,
        }],
        slots: vec![VaultKeySlot {
            vault_id,
            id: key_slot_id,
            key_id: dek_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            principal_kind: PrincipalKind::LocalMk,
            principal_id: scope_id,
            recipient_key_id: None,
            wrapped_key: wrapped_dek,
            status: KeyStatus::Active,
            expires_at: None,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        }],
    };
    Ok(
        bootstrap_local_singleton(store.provider(), is_disk, litestream_managed, &bootstrap)
            .await?,
    )
}

fn init_audit(
    scope_id: Id,
    vault_id: Id,
    slot_id: Id,
    now: vaelguard_core::Timestamp,
) -> VaultAuditInput {
    VaultAuditInput {
        id: Id::now_v7(),
        scope_id: Some(scope_id),
        vault_id: Some(vault_id),
        actor_kind: ActorKind::User,
        actor_id: Some(scope_id),
        token_id: None,
        action: "local.init".to_owned(),
        subject_kind: Some("local_unlock_slot".to_owned()),
        subject_id: Some(slot_id),
        outcome: AuditOutcome::Ok,
        ip: None,
        user_agent: None,
        detail_code: None,
        created_at: now,
    }
}

impl LocalVaultClient {
    /// Initialize a brand-new local singleton vault at `path` with an initial
    /// composite unlock slot (`1..=8` AND-combined factors).
    ///
    /// Defaults to whole-file `VGDB1` encryption for disk paths (or
    /// [`VgdbContainerMode::PlainSqlite`] when `litestream_managed` or `:memory:`).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if a vault already exists there.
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

    /// Initialize with explicit [`InitVgdbOptions`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid options, FIPS violations, conflict, or DB failure.
    pub async fn init_with_options(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        Self::init_internal(path.as_ref(), slot_label, factors, password_params, options).await
    }

    /// Initialize a brand-new `.vgdb` (alias of [`Self::init`]; the singleton
    /// vault is always created by bootstrap in Mark 2).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if a vault already exists there.
    pub async fn init_vgdb(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        Self::init(
            path,
            slot_label,
            factors,
            password_params,
            litestream_managed,
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` with explicit [`InitVgdbOptions`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid options, FIPS violations, conflict, or DB failure.
    pub async fn init_vgdb_with_options(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        Self::init_internal(path.as_ref(), slot_label, factors, password_params, options).await
    }

    #[allow(clippy::too_many_lines)]
    async fn init_internal(
        path_ref: &Path,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        let slot_label = slot_label.trim();
        validate_slot_label(slot_label)
            .map_err(|_| ClientError::InvalidInput("invalid unlock slot label"))?;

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

        let local_mk = super::random_key()?;
        let dek = super::random_key()?;
        let scope_id = Id::now_v7();
        let vault_id = Id::now_v7();
        let dek_id = Id::now_v7();
        let key_slot_id = Id::now_v7();
        let slot_id = Id::now_v7();
        let db_id = *slot_id.as_bytes();
        let now = now_micros()?;

        // Seal `local_mk` and wrap the DEK before touching any on-disk state.
        let owned = to_owned_factors(factors);
        let mk_for_seal = KeyBytes::new(*local_mk.expose());
        let fips_iters = options.fips_pbkdf2_iterations;
        let (factor_manifest, wrapped_local_mk) = seal_local_mk_blocking(
            db_id,
            slot_id,
            mk_for_seal,
            owned,
            password_params,
            is_fips,
            fips_iters,
        )
        .await?;
        let wrapped_dek = wrap_dek_blocking(
            scope_id,
            vault_id,
            key_slot_id,
            dek_id,
            &local_mk,
            &dek,
            is_fips,
        )?;

        let unlock_slot = VaultLocalUnlockSlot {
            id: slot_id,
            slot_label: slot_label.to_owned(),
            factor_manifest,
            wrapped_local_mk: Some(wrapped_local_mk),
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        let audit = init_audit(scope_id, vault_id, slot_id, now);

        if options.container == VgdbContainerMode::PlainSqlite {
            let is_disk = path_ref != Path::new(":memory:");
            let existed_before = is_disk && std::fs::symlink_metadata(path_ref).is_ok();
            let file_store =
                open_with_options(path_ref, local_open_options(options.litestream_managed)).await?;
            let store = SqliteVaultStore::with_options(
                VaultSqlitePool::File(file_store.provider().clone()),
                StoreFormat::LocalSqlite,
                is_disk,
                options.litestream_managed,
            );
            let init_res: Result<(), ClientError> = async {
                if !store.list_scopes().await?.is_empty() {
                    return Err(ClientError::Conflict);
                }
                bootstrap_singleton(
                    &store,
                    is_disk,
                    options.litestream_managed,
                    scope_id,
                    vault_id,
                    dek_id,
                    key_slot_id,
                    wrapped_dek,
                    now,
                )
                .await?;
                store.create_local_unlock_slot(&unlock_slot).await?;
                store.append_audit(audit).await?;
                Ok(())
            }
            .await;
            if let Err(err) = init_res {
                drop(store);
                if !existed_before && is_disk {
                    let _ = std::fs::remove_file(path_ref);
                    remove_sqlite_wal_shm_sidecars(path_ref);
                }
                return Err(err);
            }
            return Ok(Self::from_parts(
                store,
                scope_id,
                vault_id,
                db_id,
                slot_id,
                local_mk,
                false,
                VgdbContainerMode::PlainSqlite,
                None,
                path_ref.to_path_buf(),
                None,
            ));
        }

        validate_vgdb_file_path(path_ref)?;
        ensure_no_symlinks_on_vgdb_path(path_ref)?;
        if std::fs::symlink_metadata(path_ref).is_ok() {
            return Err(ClientError::Conflict);
        }

        let ram_pool = RamSqlitePool::open_ram_new().await?;
        let store = open_with_pool(
            VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
            local_open_options(false),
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
        let client = Self::from_parts(
            store,
            scope_id,
            vault_id,
            db_id,
            slot_id,
            local_mk,
            is_fips,
            options.container,
            Some(Arc::clone(&persister)),
            path_ref.to_path_buf(),
            Some(Arc::clone(&ram_pool)),
        );

        let bootstrap_res: Result<(), ClientError> = async {
            bootstrap_singleton(
                &client.store,
                false,
                false,
                scope_id,
                vault_id,
                dek_id,
                key_slot_id,
                wrapped_dek,
                now,
            )
            .await?;
            client.store.create_local_unlock_slot(&unlock_slot).await?;
            client.store.append_audit(audit).await?;
            Ok(())
        }
        .await;
        if let Err(err) = bootstrap_res {
            ram_pool.close_and_zeroize();
            return Err(err);
        }

        ram_pool.set_persister(Some(persister));
        batch.finish().await?;
        Ok(client)
    }

    /// Open and unlock an existing local database using `factors`.
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] if no matching slot unlocks,
    /// [`ClientError::Store`] with `StoreModeMismatch`/`CorruptSchema` on
    /// remote/pre-Mark-2 databases, or [`ClientError`] on other DB failure.
    pub async fn unlock(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        Self::unlock_with_options(path, slot_id, factors, litestream_managed, false).await
    }

    /// Open and unlock with optional strict `require_fips` enforcement.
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
                    let manifest = slot.factor_manifest.clone();
                    let wrapped = slot.wrapped_local_mk.clone();
                    let mk = unlock_slot_blocking(
                        header.db_id,
                        slot.slot_id,
                        manifest,
                        wrapped,
                        to_owned_factors(factors),
                        limits,
                    )
                    .await?;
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
                        if kdf_trials > super::MAX_UNPINNED_KDF_TRIALS {
                            break;
                        }
                        if let Ok(mk) = unlock_slot_blocking(
                            header.db_id,
                            slot.slot_id,
                            slot.factor_manifest.clone(),
                            slot.wrapped_local_mk.clone(),
                            to_owned_factors(factors),
                            limits,
                        )
                        .await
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

    #[allow(clippy::too_many_lines)]
    async fn unlock_plain_sqlite(
        path_ref: &Path,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let file_store =
            open_with_options(path_ref, local_open_options(litestream_managed)).await?;
        let is_disk = path_ref != Path::new(":memory:");
        let store = SqliteVaultStore::with_options(
            VaultSqlitePool::File(file_store.provider().clone()),
            StoreFormat::LocalSqlite,
            is_disk,
            litestream_managed,
        );

        let (scope_id, vault_id) = Self::scope_and_vault_of(&store).await?;
        let slots = store.list_local_unlock_slots().await?;
        let root_slot = slots
            .iter()
            .min_by_key(|s| (s.created_at, s.id))
            .ok_or(ClientError::NotFound)?;
        let db_id = *root_slot.id.as_bytes();
        let limits = OpenLimits::default();

        if let Some(target_id) = slot_id {
            let slot = slots
                .iter()
                .find(|s| s.id == target_id && s.status == KeyStatus::Active)
                .ok_or(ClientError::NotFound)?;
            let wrapped = slot
                .wrapped_local_mk
                .clone()
                .ok_or(ClientError::Store(StoreError::Corrupt))?;
            let mk = unlock_slot_blocking(
                db_id,
                slot.id,
                slot.factor_manifest.clone(),
                wrapped,
                to_owned_factors(factors),
                limits,
            )
            .await?;
            return Ok(Self::from_parts(
                store,
                scope_id,
                vault_id,
                db_id,
                slot.id,
                mk,
                false,
                VgdbContainerMode::PlainSqlite,
                None,
                path_ref.to_path_buf(),
                None,
            ));
        }

        let mut kdf_trials = 0usize;
        for slot in &slots {
            if slot.status != KeyStatus::Active {
                continue;
            }
            let Some(wrapped) = slot.wrapped_local_mk.clone() else {
                continue;
            };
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
            if kdf_trials > super::MAX_UNPINNED_KDF_TRIALS {
                break;
            }
            if let Ok(mk) = unlock_slot_blocking(
                db_id,
                slot.id,
                slot.factor_manifest.clone(),
                wrapped,
                to_owned_factors(factors),
                limits,
            )
            .await
            {
                return Ok(Self::from_parts(
                    store,
                    scope_id,
                    vault_id,
                    db_id,
                    slot.id,
                    mk,
                    false,
                    VgdbContainerMode::PlainSqlite,
                    None,
                    path_ref.to_path_buf(),
                    None,
                ));
            }
        }
        Err(ClientError::AuthFailed)
    }

    /// Open an already-unlocked `VGDB1` container (RAM pool + persister) by
    /// `local_mk` — used by provider-based unlock after header-slot resolution.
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
            local_open_options(false),
            false,
        )
        .await?;

        verify_store_integrity_and_audit(store.provider(), false, false).await?;

        let (scope_id, vault_id) = Self::scope_and_vault_of(&store).await?;
        let db_slots = store.list_local_unlock_slots().await?;
        let (_, canonical_slots) = build_vgdb1_slots_from_rows(
            &db_slots,
            &header
                .unlock_slots
                .iter()
                .flat_map(|s| s.factor_hints.iter().map(move |h| (s.slot_id, h.clone())))
                .collect::<Vec<_>>(),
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
        persister.seed_hints_from_header(&header);
        let mode = if header.fips_mode() {
            VgdbContainerMode::Vgdb1Fips
        } else {
            VgdbContainerMode::Vgdb1Default
        };
        ram_pool.set_persister(Some(persister.clone() as Arc<dyn Vgdb1Persister>));

        Ok(Self::from_parts(
            store,
            scope_id,
            vault_id,
            header.db_id,
            matched_slot_id,
            local_mk,
            header.fips_mode(),
            mode,
            Some(persister),
            path_ref.to_path_buf(),
            Some(ram_pool),
        ))
    }

    /// Upgrade a plaintext SQLite `.vgdb` at `path` into a whole-file encrypted
    /// `VGDB1` container atomically.
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if already `VGDB1`.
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

    /// Upgrade with explicit `slot_id` and optional cipher-suite override.
    ///
    /// # Errors
    /// Returns [`ClientError`] on conflict, FIPS violations, auth failure, or I/O error.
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
        verify_store_integrity_and_audit(plain_client.store.provider(), true, false).await?;
        plain_client.store.checkpoint_truncate().await?;

        let db_id = plain_client.db_id;
        let scope_id = plain_client.scope_id;
        let vault_id = plain_client.vault_id;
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
            local_open_options(false),
            false,
        )
        .await?;

        let mut ram_client = Self::from_parts(
            store,
            scope_id,
            vault_id,
            db_id,
            unlocked_slot_id.unwrap_or(Id::nil()),
            KeyBytes::new(*local_mk.expose()),
            fips_mode,
            if fips_mode {
                VgdbContainerMode::Vgdb1Fips
            } else {
                VgdbContainerMode::Vgdb1Default
            },
            None,
            path_ref.to_path_buf(),
            Some(Arc::clone(&ram_pool)),
        );
        ram_client.slot_id = unlocked_slot_id;

        let now = now_micros()?;
        let audit = ram_client.make_audit(
            Some(vault_id),
            "local.seal",
            Some("local_unlock_slot"),
            unlocked_slot_id,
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
        let (_, unlock_slots) =
            build_vgdb1_slots_from_rows(&snapshot.slots, &[], Some(db_id), fips_mode, kdf_policy)?;

        let seal_params = Vgdb1SealParams {
            flags,
            cipher_suite: target_suite,
            kdf_policy,
            chunk_size: vaelguard_seal::DEFAULT_VGDB1_CHUNK_SIZE,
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
            vaelguard_seal::DEFAULT_VGDB1_CHUNK_SIZE,
            KeyBytes::new(*local_mk.expose()),
            1,
        )?);
        ram_pool.set_persister(Some(persister.clone() as Arc<dyn Vgdb1Persister>));
        ram_client.persister = Some(persister);
        Ok(ram_client)
    }

    /// Begin a scoped batch persistence guard for `VGDB1` containers
    /// (`Ok(None)` on plaintext pools).
    ///
    /// # Errors
    /// Returns [`ClientError`] if the RAM pool is tainted or closed.
    pub fn begin_batch(&self) -> Result<Option<BatchPersistGuard>, ClientError> {
        match &self.ram_pool {
            Some(ram) => Ok(Some(ram.begin_batch()?)),
            None => Ok(None),
        }
    }

    /// Add an additional composite unlock slot for the existing `local_mk`.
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
        validate_slot_label(label)
            .map_err(|_| ClientError::InvalidInput("invalid unlock slot label"))?;
        let existing = self.store.list_local_unlock_slots().await?;
        if self.container_mode.is_encrypted_vgdb1()
            && existing
                .iter()
                .filter(|s| s.status == KeyStatus::Active)
                .count()
                >= vaelguard_seal::MAX_VGDB1_SLOTS
        {
            return Err(ClientError::InvalidInput(
                "maximum 64 active VGDB1 unlock slots reached",
            ));
        }
        let mut now = now_micros()?;
        if let Some(max_ts) = existing.iter().map(|s| s.created_at).max()
            && now <= max_ts
        {
            now = vaelguard_core::floor_micros(max_ts + time::Duration::microseconds(1))?;
        }
        let slot_id = Id::now_v7();
        let (factor_manifest, wrapped_local_mk) = seal_local_mk_blocking(
            self.db_id,
            slot_id,
            KeyBytes::new(*mk.expose()),
            to_owned_factors(factors),
            password_params,
            self.fips_mode,
            vaelguard_seal::DEFAULT_FIPS_PBKDF2_ITERATIONS,
        )
        .await?;
        let slot = VaultLocalUnlockSlot {
            id: slot_id,
            slot_label: label.to_owned(),
            factor_manifest,
            wrapped_local_mk: Some(wrapped_local_mk),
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

    /// Revoke a local unlock slot (no-lockout guard in the store).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lockout refusal, conflict, or DB error.
    pub async fn revoke_unlock_slot(
        &self,
        slot_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        self.store
            .revoke_local_unlock_slot(slot_id, expected_row_version, now)
            .await?;
        Ok(())
    }
}

/// Path currently locked by this module's helpers (retained for cfg-gated uses).
#[allow(dead_code)]
fn _pathbuf_anchor(_: PathBuf) {}
