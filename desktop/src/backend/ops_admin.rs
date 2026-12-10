//! Multi-`.vgdb` profiles, shared daemon, multi-factor init/unlock, atomic folder
//! rename/move cascade, icons, attachments, password generator, `age`/`.vgdb` merge,
//! agent policies/tokens, backup/Litestream, remote server, and cloud sync.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, AttachmentMetaSummary, ClientError, DbProfile,
    Fido2PrfProvider, Fido2TokenCliProvider, InitVgdbOptions, KeyringPurpose, LocalVaultClient,
    MergeReport, MergeStrategy, OsKeyringProvider, ProviderUnlockInputs, RemoteClient, SyncReport,
    SystemKeyringProvider, UnlockSlotHint, VgdbContainerMode, YkmanCliProvider, YubiKeyProvider,
    check_password_offline_for_mode, export_vault_age as client_export_vault_age,
    generate_litestream_config, import_vault_age as client_import_vault_age,
    list_unlock_slot_hints, list_unlock_slot_hints_with_options, merge_vgdb as client_merge_vgdb,
    sidecar_lock_path, store_unlock_password_in_keyring, sync_vault,
    unlock_with_required_providers_with_options, upsert_slot_factor_hint, validate_config_path,
};
use vaelguard_core::api::{CreateApiKeyRequestDto, FolderDto, SystemStatusDto};
use vaelguard_core::{
    ActorKind, AuditOutcome, GrantEffect, Id, KeyBytes, LocalFactorKind, MAX_ATTACHMENT_BYTES,
    MAX_ICON_BYTES, SecretBytes, SecretText, StoreKind, Timestamp, VaultAgentPolicy, VaultIcon,
    VaultKind, VaultLocalUnlockSlot, VaultSlug, VaultStore, floor_micros, validate_agent_policy,
};
use vaelguard_daemon::{
    DaemonClient, DaemonRequest, DaemonResponse, PingStatus, PolicyUpsertInput, WireFactorInput,
};
use vaelguard_seal::{
    BreachResult, CipherId, FactorManifest, GeneratedSecret, LocalFactorDescriptor,
    LocalFactorInput, LocalPasswordParams, PassphraseGenConfig, PasswordGenConfig,
    Vgdb1CipherSuite, generate_passphrase, generate_password, seal_local_mk_with_manifest,
    yubikey_domain_challenge,
};
use vaelguard_store::sqlite::{OpenOptions as SqliteOpenOptions, open_with_options};

use super::{
    AgentPolicySummary, AgentTokenSummary, AuditSummary, BackendMode, CreatedApiKey,
    DesktopBackend, IssuedAgentToken, MAX_MERGE_VGDB_BYTES, VaultSummary, map_daemon_err,
    read_bounded_zeroizing, validate_litestream_replica_url, validate_regular_nonsymlink_file,
    write_secret_file_0600,
};

impl DesktopBackend {
    // -----------------------------------------------------------------------
    // Multi-.vgdb Configuration Profiles (`config.json`)
    // -----------------------------------------------------------------------

    /// Attach an existing `.vgdb` file under `alias` in [`vaelguard_client::VaelguardConfig`] and persist `config.json`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if alias/path is invalid or saving fails.
    pub fn attach_vgdb(
        &mut self,
        alias: &str,
        path: impl AsRef<Path>,
        default_vault: Option<&str>,
        litestream: bool,
    ) -> Result<(), ClientError> {
        let alias = alias.trim();
        VaultSlug::parse(alias)?;
        let p = path.as_ref();
        validate_config_path(p)?;
        let default_vault_clean = default_vault
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| VaultSlug::parse(s).map(|v| v.as_str().to_owned()))
            .transpose()?;

        self.config.databases.insert(
            alias.to_owned(),
            DbProfile {
                path: p.to_path_buf(),
                default_vault: default_vault_clean,
                litestream,
            },
        );
        if self.config.active_db.is_none() {
            self.config.active_db = Some(alias.to_owned());
            self.active_db_alias = Some(alias.to_owned());
            self.local_db_path = Some(p.to_path_buf());
            self.refresh_detected_container();
        }
        if self.config_path.is_some() {
            self.save_config()?;
        }
        Ok(())
    }

    /// Remove a `.vgdb` profile alias from [`vaelguard_client::VaelguardConfig`].
    ///
    /// # Errors
    /// Returns [`ClientError::NotFound`] if the alias does not exist, or [`ClientError`] on save error.
    pub fn remove_vgdb_profile(&mut self, alias: &str) -> Result<(), ClientError> {
        if self.config.databases.remove(alias).is_none() {
            return Err(ClientError::NotFound);
        }
        self.lock();
        if self.active_db_alias.as_deref() == Some(alias) {
            self.active_db_alias = self.config.databases.keys().next().cloned();
            self.config.active_db = self.active_db_alias.clone();
            self.local_db_path = self
                .active_db_alias
                .as_deref()
                .and_then(|a| self.config.databases.get(a))
                .map(|p| p.path.clone());
            self.refresh_detected_container();
        }
        if self.config_path.is_some() {
            self.save_config()?;
        }
        Ok(())
    }

    /// Switch the active `.vgdb` profile, locking the previous direct session, wiping all
    /// transient secrets, and checking whether the shared daemon already holds the target unlocked.
    ///
    /// # Errors
    /// Returns [`ClientError::NotFound`] if `alias` is unknown.
    pub async fn switch_vgdb_profile(&mut self, alias: &str) -> Result<PathBuf, ClientError> {
        let profile = self
            .config
            .databases
            .get(alias)
            .ok_or(ClientError::NotFound)?
            .clone();

        self.wipe_local_session_and_caches();

        self.active_db_alias = Some(alias.to_owned());
        self.config.active_db = Some(alias.to_owned());
        self.local_db_path = Some(profile.path.clone());
        self.refresh_detected_container();
        if let Some(ref dv) = profile.default_vault {
            self.config.active_vault = Some(dv.clone());
        }
        if self.config_path.is_some() {
            self.save_config()?;
        }

        if self.use_daemon && self.daemon.is_some() {
            let _ = self.sync_daemon_unlocked_status().await;
            if self.daemon_unlocked {
                self.refresh_active().await?;
            }
        }
        self.sync_local_clipboard_digest_mode().await;
        Ok(profile.path)
    }

    // -----------------------------------------------------------------------
    // Shared Local Daemon Connection (`vaelguard-daemon`)
    // -----------------------------------------------------------------------

    /// Connect to a running `vaelguard-daemon` via `DaemonClient::connect_human` (or `connect_human_default`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing `daemon.token`, socket unavailability, or peer UID mismatch.
    pub async fn connect_daemon(
        &mut self,
        runtime_dir: Option<&Path>,
    ) -> Result<PingStatus, ClientError> {
        let mut client = match runtime_dir {
            Some(dir) => DaemonClient::connect_human(dir).await,
            None => DaemonClient::connect_human_default().await,
        }
        .map_err(map_daemon_err)?;

        let ping = match client
            .request(&DaemonRequest::Ping)
            .await
            .map_err(map_daemon_err)?
        {
            DaemonResponse::Ping(st) => st,
            _ => return Err(ClientError::Io("unexpected daemon ping response")),
        };

        self.wipe_local_session_and_caches();
        self.daemon_runtime_dir = runtime_dir.map(Path::to_path_buf);
        self.daemon = Some(client);
        self.daemon_ping = Some(ping.clone());
        self.use_daemon = true;

        if self.local_db_path.is_none()
            && let Some(first_db) = ping.unlocked_dbs.first()
        {
            self.local_db_path = Some(first_db.clone());
        }
        self.refresh_detected_container();
        self.update_daemon_unlocked_from_ping(&ping);
        self.sync_local_clipboard_digest_mode().await;
        if self.daemon_unlocked && self.local.is_none() {
            self.mode = BackendMode::Local;
            self.refresh_active().await?;
        }
        Ok(ping)
    }

    /// Disconnect from `vaelguard-daemon` (without shutting down the daemon itself) and lock
    /// the local session so all cached vault/policy/icon state is cleared.
    pub fn disconnect_daemon(&mut self) {
        self.daemon = None;
        self.daemon_ping = None;
        self.daemon_unlocked = false;
        self.use_daemon = false;
        self.lock();
    }

    fn update_daemon_unlocked_from_ping(&mut self, ping: &PingStatus) {
        self.daemon_unlocked = self.local_db_path.as_ref().is_some_and(|p| {
            let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            ping.unlocked_dbs.iter().any(|u| u == p || u == &canon)
        });
    }

    async fn sync_daemon_unlocked_status(&mut self) -> Result<(), ClientError> {
        let Some(ref mut daemon) = self.daemon else {
            self.daemon_unlocked = false;
            return Ok(());
        };
        let ping = match daemon
            .request(&DaemonRequest::Ping)
            .await
            .map_err(map_daemon_err)?
        {
            DaemonResponse::Ping(st) => st,
            _ => return Err(ClientError::Io("unexpected daemon ping response")),
        };
        self.daemon_ping = Some(ping.clone());
        self.update_daemon_unlocked_from_ping(&ping);
        Ok(())
    }

    /// Place a secret on the shared `vaelguard-daemon` timed clipboard (`daemon.sock`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if daemon is disconnected or IPC fails.
    pub async fn daemon_clipboard_set(
        &mut self,
        secret: &SecretText,
        ttl_secs: Option<u64>,
    ) -> Result<(), ClientError> {
        let daemon = self
            .daemon
            .as_mut()
            .ok_or(ClientError::Unavailable("daemon not connected"))?;
        let _ = daemon
            .request(&DaemonRequest::ClipboardSet {
                secret: secret.clone(),
                ttl_secs,
            })
            .await
            .map_err(map_daemon_err)?;
        Ok(())
    }

    /// Clear the shared `vaelguard-daemon` timed clipboard immediately.
    ///
    /// # Errors
    /// Returns [`ClientError`] if daemon is disconnected or IPC fails.
    pub async fn daemon_clipboard_clear(&mut self) -> Result<(), ClientError> {
        let daemon = self
            .daemon
            .as_mut()
            .ok_or(ClientError::Unavailable("daemon not connected"))?;
        let _ = daemon
            .request(&DaemonRequest::ClipboardClear)
            .await
            .map_err(map_daemon_err)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Local Single-User 1-File / Multi-.vgdb Init & Multi-Factor Unlock
    // -----------------------------------------------------------------------

    /// Initialize a brand-new `local_single_user` SQLite vault file with 1..=8 AND-combined factors.
    ///
    /// # Errors
    /// Returns [`ClientError`] if factors are empty, sealing fails, or DB already exists with slots.
    #[allow(clippy::too_many_arguments)]
    pub async fn init_local(
        &mut self,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        keyfile_bytes: Option<&SecretBytes>,
        recovery_key: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        let mut factors = Vec::new();
        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(kb) = keyfile_bytes
            && !kb.is_empty()
        {
            factors.push(LocalFactorInput::KeyFileBytes(kb));
        }
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required",
            ));
        }

        let path_ref = path.as_ref();
        let client = LocalVaultClient::init(
            path_ref,
            slot_label,
            &factors,
            password_params,
            litestream_managed,
        )
        .await?;

        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.hide_revealed();
        self.refresh_active().await?;
        Ok(())
    }

    /// Initialize a brand-new `.vgdb` database via [`LocalVaultClient::init_vgdb`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid factors, anti-collapse refusal, or DB/config error.
    #[allow(clippy::too_many_arguments)]
    pub async fn init_vgdb(
        &mut self,
        alias: Option<&str>,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring_factor: bool,
        cache_password_in_keyring: bool,
        fido2_prf_factor: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        self.init_vgdb_with_factors(
            alias,
            path,
            slot_label,
            passphrase,
            keyfile_path,
            recovery_key,
            use_os_keyring_factor,
            cache_password_in_keyring,
            fido2_prf_factor,
            password_params,
            litestream_managed,
            false,
            1,
            false,
            None,
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` database with optional hardware enrollment.
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, anti-collapse, hardware provider, or DB/config error.
    #[allow(clippy::too_many_arguments)]
    pub async fn init_vgdb_with_factors(
        &mut self,
        alias: Option<&str>,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring_factor: bool,
        cache_password_in_keyring: bool,
        fido2_prf_factor: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
        use_yubikey_factor: bool,
        yubikey_slot: u8,
        use_fido2_factor: bool,
        fido2_credential_id: Option<&[u8]>,
    ) -> Result<(), ClientError> {
        let container = if litestream_managed {
            VgdbContainerMode::PlainSqlite
        } else {
            VgdbContainerMode::Vgdb1Default
        };
        self.init_vgdb_with_factors_and_options(
            alias,
            path,
            slot_label,
            passphrase,
            keyfile_path,
            recovery_key,
            use_os_keyring_factor,
            cache_password_in_keyring,
            fido2_prf_factor,
            password_params,
            litestream_managed,
            use_yubikey_factor,
            yubikey_slot,
            use_fido2_factor,
            fido2_credential_id,
            container,
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` database with explicit [`VgdbContainerMode`] and optional
    /// hardware enrollment.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] on disallowed FIPS options/factors, or [`ClientError`].
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn init_vgdb_with_factors_and_options(
        &mut self,
        alias: Option<&str>,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring_factor: bool,
        cache_password_in_keyring: bool,
        fido2_prf_factor: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
        use_yubikey_factor: bool,
        yubikey_slot: u8,
        use_fido2_factor: bool,
        fido2_credential_id: Option<&[u8]>,
        container: VgdbContainerMode,
    ) -> Result<(), ClientError> {
        let is_fips = container == VgdbContainerMode::Vgdb1Fips;
        if is_fips && use_yubikey_factor {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }
        if litestream_managed && container != VgdbContainerMode::PlainSqlite {
            if is_fips {
                return Err(ClientError::FipsDisallowed(
                    "litestream is disallowed in FIPS mode",
                ));
            }
            return Err(ClientError::InvalidInput(
                "litestream requires PlainSqlite container mode",
            ));
        }

        let mut kr_secret = Zeroizing::new([0u8; 32]);
        if use_os_keyring_factor && cache_password_in_keyring {
            return Err(ClientError::Forbidden);
        }

        let slot_label_trimmed = slot_label.trim();
        if slot_label_trimmed.is_empty() || slot_label_trimmed.len() > 128 {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }

        let clean_alias = alias.map(str::trim).filter(|s| !s.is_empty());
        if let Some(al) = clean_alias {
            VaultSlug::parse(al)?;
        }

        let path_ref = path.as_ref();
        validate_config_path(path_ref)?;
        if let Ok(meta) = std::fs::symlink_metadata(path_ref) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ClientError::InvalidInput(
                    "refusing symlinked or non-regular database path",
                ));
            }
            return Err(ClientError::Conflict);
        }

        if use_yubikey_factor && !matches!(yubikey_slot, 1 | 2) {
            return Err(ClientError::InvalidInput("yubikey slot must be 1 or 2"));
        }
        if let Some(cred_id) = fido2_credential_id
            && (cred_id.is_empty() || cred_id.len() > 256)
        {
            return Err(ClientError::InvalidInput(
                "FIDO2 credential ID must be 1..=256 bytes",
            ));
        }
        if use_fido2_factor && fido2_prf_factor.is_none() && fido2_credential_id.is_none() {
            return Err(ClientError::InvalidInput(
                "FIDO2 credential ID is required to enroll FIDO2 PRF",
            ));
        }

        let needs_keyring = use_os_keyring_factor
            || (cache_password_in_keyring && passphrase.is_some_and(|p| !p.is_empty()));
        if needs_keyring {
            let sys_kr;
            let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
                Some(p) => p,
                None => {
                    sys_kr = SystemKeyringProvider::new();
                    &sys_kr
                }
            };
            if !kr_provider.is_available() {
                return Err(ClientError::Unavailable("OS keyring provider unavailable"));
            }
        }

        let kr_key = if use_os_keyring_factor {
            getrandom::fill(&mut *kr_secret).map_err(|_| ClientError::Io("rng failure"))?;
            Some(KeyBytes::new(*kr_secret))
        } else {
            None
        };

        let slot_id = Id::now_v7();
        let db_id = *slot_id.as_bytes();
        let mut mk_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *mk_raw).map_err(|_| ClientError::Io("rng failure"))?;
        let local_mk = KeyBytes::from_zeroizing(mk_raw);

        let mut yk_response = None;
        let mut enrolled_fido_prf: Option<KeyBytes> = None;
        let mut descriptors = Vec::new();
        let mut factor_count: usize = 0;

        let push_salt = || -> Result<[u8; 32], ClientError> {
            let mut salt = [0u8; 32];
            getrandom::fill(&mut salt).map_err(|_| ClientError::Io("rng failure"))?;
            Ok(salt)
        };

        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Password {
                    mem_kib: password_params.mem_kib,
                    time: password_params.time,
                    parallelism: password_params.parallelism,
                    salt: push_salt()?,
                });
            }
            factor_count += 1;
        }
        if keyfile_path.is_some() {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::KeyFile { salt: push_salt()? });
            }
            factor_count += 1;
        }
        if recovery_key.is_some() {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Recovery { salt: push_salt()? });
            }
            factor_count += 1;
        }
        if kr_key.is_some() {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::OsKeyring { salt: push_salt()? });
            }
            factor_count += 1;
        }

        let fido_factor_idx: Option<u8> = if let Some(fido) = fido2_prf_factor {
            let idx = u8::try_from(factor_count)
                .map_err(|_| ClientError::InvalidInput("too many unlock factors"))?;
            let _ = fido;
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Fido2HmacSecret { salt: push_salt()? });
            }
            factor_count += 1;
            Some(idx)
        } else if use_fido2_factor {
            let idx = u8::try_from(factor_count)
                .map_err(|_| ClientError::InvalidInput("too many unlock factors"))?;
            let cred_id = fido2_credential_id.ok_or(ClientError::InvalidInput(
                "FIDO2 credential ID is required to enroll FIDO2 PRF",
            ))?;
            let salt = push_salt()?;
            let cli_fido = if self.fido2_provider.is_none() {
                Some(Fido2TokenCliProvider::new(
                    "vaelguard.local",
                    "/dev/hidraw0",
                )?)
            } else {
                None
            };
            let fido_provider: &dyn Fido2PrfProvider = self
                .fido2_provider
                .as_deref()
                .or(cli_fido.as_ref().map(|p| p as &dyn Fido2PrfProvider))
                .ok_or(ClientError::Unavailable("FIDO2 PRF provider unavailable"))?;
            let prf = fido_provider.evaluate_prf(cred_id, &salt).await?;
            enrolled_fido_prf = Some(prf);
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Fido2HmacSecret { salt });
            }
            factor_count += 1;
            Some(idx)
        } else {
            None
        };

        let yk_factor_idx: Option<u8> = if use_yubikey_factor {
            let idx = factor_count;
            let idx_u8 = u8::try_from(idx)
                .map_err(|_| ClientError::InvalidInput("too many unlock factors"))?;
            let challenge = push_salt()?;
            let domain_chal = yubikey_domain_challenge(&db_id, slot_id, idx, &challenge)?;
            let cli_yk = YkmanCliProvider::new();
            let yk_provider: &dyn YubiKeyProvider = self
                .yubikey_provider
                .as_deref()
                .unwrap_or(&cli_yk as &dyn YubiKeyProvider);
            let resp = yk_provider
                .challenge_response(yubikey_slot, &domain_chal)
                .await?;
            yk_response = Some(resp);
            descriptors.push(LocalFactorDescriptor::YubiKeyChallenge {
                slot: yubikey_slot,
                challenge,
            });
            Some(idx_u8)
        } else {
            None
        };

        let mut factors = Vec::new();
        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if let Some(ref kr) = kr_key {
            factors.push(LocalFactorInput::OsKeyring(kr));
        }
        if let Some(fido) = fido2_prf_factor {
            factors.push(LocalFactorInput::Fido2HmacSecret(fido));
        } else if let Some(ref prf) = enrolled_fido_prf {
            factors.push(LocalFactorInput::Fido2HmacSecret(prf));
        }
        if let Some(ref yk_resp) = yk_response {
            factors.push(LocalFactorInput::YubiKeyResponse(yk_resp));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required",
            ));
        }

        let yk_sealed = if use_yubikey_factor {
            let manifest = FactorManifest { descriptors };
            let sealed = seal_local_mk_with_manifest(
                &db_id,
                slot_id,
                1,
                &local_mk,
                &manifest,
                &factors,
                CipherId::XChaCha20Poly1305,
            )?;
            Some(sealed)
        } else {
            None
        };
        drop(local_mk);

        let existed_before = std::fs::symlink_metadata(path_ref).is_ok();
        let lock_path = sidecar_lock_path(path_ref).ok();
        let lock_existed_before = lock_path
            .as_ref()
            .is_some_and(|lp| std::fs::symlink_metadata(lp).is_ok());
        let init_res: Result<LocalVaultClient, ClientError> = async {
            let client = if let Some((factor_manifest, wrapped_local_mk)) = yk_sealed {
                let store = open_with_options(
                    path_ref,
                    SqliteOpenOptions {
                        store_kind: StoreKind::LocalSingleUser,
                        litestream_managed,
                        ..SqliteOpenOptions::default()
                    },
                )
                .await?;
                if !store.list_local_unlock_slots().await?.is_empty() {
                    return Err(ClientError::Conflict);
                }
                let now = floor_micros(Timestamp::now_utc())?;
                store
                    .create_local_unlock_slot(&VaultLocalUnlockSlot {
                        id: slot_id,
                        slot_label: slot_label_trimmed.to_owned(),
                        factor_manifest,
                        wrapped_local_mk,
                        status: vaelguard_core::KeyStatus::Active,
                        created_at: now,
                        updated_at: now,
                        revoked_at: None,
                        row_version: 1,
                    })
                    .await?;
                store
                    .append_audit(vaelguard_core::VaultAuditInput {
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
                drop(store);

                let mut client =
                    LocalVaultClient::unlock(path_ref, Some(slot_id), &factors, litestream_managed)
                        .await?;
                if let Some(yk_idx) = yk_factor_idx {
                    upsert_slot_factor_hint(
                        &client,
                        slot_id,
                        yk_idx,
                        LocalFactorKind::YubiKeyChallenge,
                        &format!(r#"{{"slot":{yubikey_slot}}}"#),
                    )
                    .await?;
                }
                if let Some(f_idx) = fido_factor_idx
                    && let Some(cred_id) = fido2_credential_id
                {
                    let mut cred_hex = String::with_capacity(cred_id.len() * 2);
                    for b in cred_id {
                        let _ = write!(&mut cred_hex, "{b:02x}");
                    }
                    upsert_slot_factor_hint(
                        &client,
                        slot_id,
                        f_idx,
                        LocalFactorKind::Fido2HmacSecret,
                        &format!(r#"{{"rp_id":"vaelguard.local","credential_id":"{cred_hex}"}}"#),
                    )
                    .await?;
                }
                let _ = client
                    .create_vault("default", "Default", None, VaultKind::Personal)
                    .await?;
                if container == VgdbContainerMode::Vgdb1Default {
                    client.lock();
                    drop(client);
                    LocalVaultClient::seal_plaintext_vgdb_with_options(
                        path_ref,
                        Some(slot_id),
                        &factors,
                        false,
                        None,
                        password_params,
                    )
                    .await?
                } else {
                    client
                }
            } else {
                let client = LocalVaultClient::init_vgdb_with_options(
                    path_ref,
                    slot_label_trimmed,
                    &factors,
                    password_params,
                    InitVgdbOptions {
                        container,
                        litestream_managed,
                        ..InitVgdbOptions::default()
                    },
                )
                .await?;
                if let Some(f_idx) = fido_factor_idx
                    && let Some(cred_id) = fido2_credential_id
                {
                    let mut cred_hex = String::with_capacity(cred_id.len() * 2);
                    for b in cred_id {
                        let _ = write!(&mut cred_hex, "{b:02x}");
                    }
                    if let Err(err) = upsert_slot_factor_hint(
                        &client,
                        client.active_slot_id(),
                        f_idx,
                        LocalFactorKind::Fido2HmacSecret,
                        &format!(r#"{{"rp_id":"vaelguard.local","credential_id":"{cred_hex}"}}"#),
                    )
                    .await
                    {
                        drop(client);
                        return Err(err);
                    }
                }
                client
            };

            if let Some(ref kr_val) = kr_key {
                let sys_kr;
                let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
                    Some(p) => p,
                    None => {
                        sys_kr = SystemKeyringProvider::new();
                        &sys_kr
                    }
                };
                kr_provider
                    .store_secret(
                        *client.db_id(),
                        client.active_slot_id(),
                        KeyringPurpose::Factor,
                        &SecretBytes::from_slice(kr_val.expose()),
                    )
                    .await?;
            }

            if cache_password_in_keyring
                && let Some(pw) = passphrase
                && !pw.is_empty()
            {
                let sys_kr;
                let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
                    Some(p) => p,
                    None => {
                        sys_kr = SystemKeyringProvider::new();
                        &sys_kr
                    }
                };
                store_unlock_password_in_keyring(&client, client.active_slot_id(), kr_provider, pw)
                    .await?;
            }

            Ok(client)
        }
        .await;

        let client = match init_res {
            Ok(c) => c,
            Err(e) => {
                if !existed_before {
                    let _ = std::fs::remove_file(path_ref);
                    let mut wal = path_ref.as_os_str().to_os_string();
                    wal.push("-wal");
                    let _ = std::fs::remove_file(PathBuf::from(wal));
                    let mut shm = path_ref.as_os_str().to_os_string();
                    shm.push("-shm");
                    let _ = std::fs::remove_file(PathBuf::from(shm));
                    if !lock_existed_before && let Some(ref lp) = lock_path {
                        let _ = std::fs::remove_file(lp);
                    }
                }
                return Err(e);
            }
        };

        self.lock();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;

        if let Some(al) = clean_alias {
            self.attach_vgdb(al, path_ref, Some("default"), litestream_managed)?;
            self.active_db_alias = Some(al.to_owned());
            self.config.active_db = Some(al.to_owned());
            if self.config_path.is_some() {
                self.save_config()?;
            }
        }

        Ok(())
    }

    /// Cache `password` in the OS keyring for `slot_id` (enforcing the anti-collapse guard).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, anti-collapse violation, or keyring failure.
    pub async fn cache_unlock_password_in_keyring(
        &self,
        slot_id: Id,
        password: &SecretBytes,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let sys_kr;
        let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
            Some(p) => p,
            None => {
                sys_kr = SystemKeyringProvider::new();
                &sys_kr
            }
        };
        store_unlock_password_in_keyring(local, slot_id, kr_provider, password).await
    }

    /// Open and unlock an existing `local_single_user` SQLite vault file.
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] if factors do not match any active unlock slot.
    #[allow(clippy::too_many_arguments)]
    pub async fn unlock_local(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        keyfile_bytes: Option<&SecretBytes>,
        recovery_key: Option<&KeyBytes>,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        self.unlock_local_with_options(
            path,
            slot_id,
            passphrase,
            keyfile_path,
            keyfile_bytes,
            recovery_key,
            litestream_managed,
            false,
        )
        .await
    }

    /// Open and unlock an existing `.vgdb` / SQLite vault file with optional `require_fips` enforcement.
    ///
    /// # Errors
    /// Returns [`ClientError`] on FIPS policy violation, auth failure, or I/O error.
    #[allow(clippy::too_many_arguments)]
    pub async fn unlock_local_with_options(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        keyfile_bytes: Option<&SecretBytes>,
        recovery_key: Option<&KeyBytes>,
        litestream_managed: bool,
        require_fips: bool,
    ) -> Result<(), ClientError> {
        let mut factors = Vec::new();
        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(kb) = keyfile_bytes
            && !kb.is_empty()
        {
            factors.push(LocalFactorInput::KeyFileBytes(kb));
        }
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required",
            ));
        }

        let path_ref = path.as_ref();
        let client = LocalVaultClient::unlock_with_options(
            path_ref,
            slot_id,
            &factors,
            litestream_managed,
            require_fips,
        )
        .await?;

        self.lock();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;
        Ok(())
    }

    /// Install an already-unlocked/initialized [`LocalVaultClient`] produced by a background task.
    ///
    /// # Errors
    /// Returns [`ClientError`] if refreshing active vaults/secrets or saving config fails.
    pub(crate) async fn finish_local_client_session(
        &mut self,
        path: PathBuf,
        client: LocalVaultClient,
        alias: Option<&str>,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        self.lock();
        self.local_db_path = Some(path.clone());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;
        if let Some(al) = alias.map(str::trim).filter(|s| !s.is_empty()) {
            self.attach_vgdb(al, &path, Some("default"), litestream_managed)?;
            self.active_db_alias = Some(al.to_owned());
            self.config.active_db = Some(al.to_owned());
            if self.config_path.is_some() {
                self.save_config()?;
            }
        }
        Ok(())
    }

    /// Unlock an existing `.vgdb` database using multi-factor providers or `vaelguard-daemon`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on discovery, provider, or authentication failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn unlock_with_factors(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring: bool,
        use_yubikey: bool,
        yubikey_slot: u8,
        use_fido2: bool,
        fido2_credential_id_override: Option<&[u8]>,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        self.unlock_with_factors_and_options(
            path,
            slot_id,
            passphrase,
            keyfile_path,
            recovery_key,
            use_os_keyring,
            use_yubikey,
            yubikey_slot,
            use_fido2,
            fido2_credential_id_override,
            litestream_managed,
            false,
        )
        .await
    }

    /// Unlock an existing `.vgdb` database using multi-factor providers or `vaelguard-daemon`
    /// with optional strict `require_fips` policy enforcement.
    ///
    /// # Errors
    /// Returns [`ClientError`] on FIPS policy violation, discovery, provider, or auth failure.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn unlock_with_factors_and_options(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring: bool,
        use_yubikey: bool,
        yubikey_slot: u8,
        use_fido2: bool,
        fido2_credential_id_override: Option<&[u8]>,
        litestream_managed: bool,
        require_fips: bool,
    ) -> Result<(), ClientError> {
        if require_fips && use_yubikey {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }
        let path_ref = path.as_ref();

        if self.use_daemon && self.daemon.is_some() {
            let mut wire_factors = Vec::new();
            if let Some(pw) = passphrase
                && !pw.is_empty()
            {
                wire_factors.push(WireFactorInput::Password(SecretBytes::from_slice(
                    pw.expose(),
                )));
            }
            if let Some(kp) = keyfile_path {
                wire_factors.push(WireFactorInput::KeyFilePath(kp.to_path_buf()));
            }
            if let Some(rk) = recovery_key {
                wire_factors.push(WireFactorInput::Recovery(KeyBytes::new(*rk.expose())));
            }
            if !wire_factors.is_empty() && !use_os_keyring && !use_yubikey && !use_fido2 {
                let daemon = self
                    .daemon
                    .as_mut()
                    .ok_or(ClientError::Unavailable("daemon not connected"))?;
                let _ = daemon
                    .request(&DaemonRequest::UnlockDb {
                        db_path: path_ref.to_path_buf(),
                        slot_id,
                        idle_ttl_secs: Some(self.config.idle_lock_secs),
                        litestream: litestream_managed,
                        require_fips,
                        factors: wire_factors,
                    })
                    .await
                    .map_err(map_daemon_err)?;
                self.lock();
                self.local_db_path = Some(path_ref.to_path_buf());
                self.daemon_unlocked = true;
                self.mode = BackendMode::Local;
                self.refresh_detected_container();
                self.sync_daemon_unlocked_status().await?;
                self.sync_local_clipboard_digest_mode().await;
                self.refresh_active().await?;
                return Ok(());
            }
        }

        if use_yubikey && !matches!(yubikey_slot, 1 | 2) {
            return Err(ClientError::InvalidInput("yubikey slot must be 1 or 2"));
        }

        if use_yubikey
            && let Ok(probe) = Self::probe_container(path_ref)
            && probe.fips_mode
        {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }

        let sys_kr = SystemKeyringProvider::new();
        let kr_ref: Option<&dyn OsKeyringProvider> = if use_os_keyring {
            Some(
                self.keyring_provider
                    .as_deref()
                    .unwrap_or(&sys_kr as &dyn OsKeyringProvider),
            )
        } else {
            None
        };

        let cli_yk = YkmanCliProvider::new();
        let yk_ref: Option<&dyn YubiKeyProvider> = if use_yubikey {
            Some(
                self.yubikey_provider
                    .as_deref()
                    .unwrap_or(&cli_yk as &dyn YubiKeyProvider),
            )
        } else {
            None
        };

        let cli_fido = if use_fido2 && self.fido2_provider.is_none() {
            Some(Fido2TokenCliProvider::new(
                "vaelguard.local",
                "/dev/hidraw0",
            )?)
        } else {
            None
        };
        let fido_ref: Option<&dyn Fido2PrfProvider> = if use_fido2 {
            self.fido2_provider
                .as_deref()
                .or(cli_fido.as_ref().map(|p| p as &dyn Fido2PrfProvider))
        } else {
            None
        };

        let inputs = ProviderUnlockInputs {
            password: passphrase.filter(|p| !p.is_empty()),
            keyfile_path,
            keyfile_bytes: None,
            recovery: recovery_key,
            yubikey: yk_ref,
            fido2: fido_ref,
            keyring: kr_ref,
            fido2_credential_id_override,
        };

        let client = if use_yubikey || use_fido2 {
            let hints =
                list_unlock_slot_hints_with_options(path_ref, litestream_managed, require_fips)
                    .await?;
            let matching_slots: Vec<UnlockSlotHint> = hints
                .into_iter()
                .filter(|h| slot_id.is_none_or(|target| h.slot_id == target))
                .filter(|h| {
                    !use_yubikey
                        || (h.factors.iter().any(|f| {
                            f.kind == LocalFactorKind::YubiKeyChallenge
                                && f.yubikey_slot == Some(yubikey_slot)
                        }) && !h.factors.iter().any(|f| {
                            f.kind == LocalFactorKind::YubiKeyChallenge
                                && f.yubikey_slot != Some(yubikey_slot)
                        }))
                })
                .filter(|h| {
                    !use_fido2
                        || h.factors
                            .iter()
                            .any(|f| f.kind == LocalFactorKind::Fido2HmacSecret)
                })
                .collect();
            if matching_slots.is_empty() {
                return Err(ClientError::AuthFailed);
            }
            let mut unlocked = None;
            let mut last_err = ClientError::AuthFailed;
            for cand in matching_slots {
                match unlock_with_required_providers_with_options(
                    path_ref,
                    Some(cand.slot_id),
                    &inputs,
                    &[],
                    litestream_managed,
                    require_fips,
                )
                .await
                {
                    Ok(c) => {
                        unlocked = Some(c);
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
            unlocked.ok_or(last_err)?
        } else {
            unlock_with_required_providers_with_options(
                path_ref,
                slot_id,
                &inputs,
                &[],
                litestream_managed,
                require_fips,
            )
            .await?
        };
        self.lock();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;
        Ok(())
    }

    /// Upgrade/seal a legacy plaintext SQLite `.vgdb` at `path` into a whole-file encrypted `VGDB1` container.
    ///
    /// # Errors
    /// Returns [`ClientError`] on conflict, FIPS refusal, auth, or I/O error.
    #[allow(clippy::too_many_arguments)]
    pub async fn seal_plaintext_vgdb_with_options(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        fips_mode: bool,
        cipher_suite: Option<Vgdb1CipherSuite>,
    ) -> Result<(), ClientError> {
        let mut factors = Vec::new();
        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required to seal database",
            ));
        }

        let path_ref = path.as_ref();
        if self.daemon_unlocked
            && let Some(ref mut daemon) = self.daemon
        {
            daemon
                .request(&DaemonRequest::LockDb {
                    db_path: path_ref.to_path_buf(),
                })
                .await
                .map_err(map_daemon_err)?;
            self.sync_daemon_unlocked_status().await?;
            if self.daemon_unlocked {
                return Err(ClientError::Conflict);
            }
        }
        if self.local.is_some() || self.daemon_unlocked {
            self.wipe_local_session_and_caches();
        }
        let client = LocalVaultClient::seal_plaintext_vgdb_with_options(
            path_ref,
            slot_id,
            &factors,
            fips_mode,
            cipher_suite,
            LocalPasswordParams::default(),
        )
        .await?;

        self.wipe_local_session_and_caches();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;
        Ok(())
    }

    /// Discover non-secret unlock slot hints for `path`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on database open/read failure.
    pub async fn discover_unlock_slots(
        &self,
        path: impl AsRef<Path>,
        litestream_managed: bool,
    ) -> Result<Vec<UnlockSlotHint>, ClientError> {
        list_unlock_slot_hints(path, litestream_managed).await
    }

    /// Discover non-secret unlock slot hints for `path` with optional `require_fips` policy enforcement.
    ///
    /// # Errors
    /// Returns [`ClientError`] on FIPS refusal or database open/read failure.
    pub async fn discover_unlock_slots_with_options(
        &self,
        path: impl AsRef<Path>,
        litestream_managed: bool,
        require_fips: bool,
    ) -> Result<Vec<UnlockSlotHint>, ClientError> {
        list_unlock_slot_hints_with_options(path, litestream_managed, require_fips).await
    }

    /// Add an offline recovery key unlock slot to the currently unlocked local SQLite vault.
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if local vault is locked.
    pub async fn add_recovery_slot(
        &mut self,
        slot_label: &str,
        recovery_key: &KeyBytes,
        password_params: LocalPasswordParams,
    ) -> Result<VaultLocalUnlockSlot, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let slot = local
            .add_unlock_slot(
                slot_label,
                &[LocalFactorInput::Recovery(recovery_key)],
                password_params,
            )
            .await?;
        self.unlock_slots = local.list_unlock_slots().await?;
        Ok(slot)
    }

    /// Revoke a local unlock slot (respecting the no-lockout guard).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lockout refusal or DB error.
    pub async fn revoke_unlock_slot(
        &mut self,
        slot_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        local
            .revoke_unlock_slot(slot_id, expected_row_version)
            .await?;
        self.unlock_slots = local.list_unlock_slots().await?;
        Ok(())
    }

    /// Create a crash-safe single-file SQLite backup via `VACUUM INTO` and integrity check.
    ///
    /// # Errors
    /// Returns [`ClientError`] if local vault is locked or backup fails.
    pub async fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        local.backup_to(dest_path).await
    }

    /// Generate a Litestream continuous replication YAML configuration for the active local DB.
    ///
    /// # Errors
    /// Returns [`ClientError`] when FIPS/VGDB1 active, no local DB open, or invalid URL.
    pub fn generate_litestream_config(&mut self, replica_url: &str) -> Result<String, ClientError> {
        if self.has_active_fips_session() {
            self.last_litestream_yaml = None;
            return Err(ClientError::FipsDisallowed(
                "Litestream WAL replication is disallowed in FIPS mode",
            ));
        }
        let db_path = self
            .local_db_path
            .as_deref()
            .ok_or(ClientError::InvalidInput("no local vault database open"))?;
        if self.has_active_vgdb1_container()
            || Self::probe_container(db_path).is_ok_and(|p| p.is_vgdb1)
        {
            self.last_litestream_yaml = None;
            return Err(ClientError::InvalidInput(
                "litestream is incompatible with VGDB1 encrypted containers",
            ));
        }
        if let Err(e) = validate_litestream_replica_url(replica_url) {
            self.last_litestream_yaml = None;
            return Err(e);
        }
        let yaml = match generate_litestream_config(db_path, replica_url) {
            Ok(y) => y,
            Err(e) => {
                self.last_litestream_yaml = None;
                return Err(e);
            }
        };
        self.last_litestream_yaml = Some(yaml.clone());
        Ok(yaml)
    }

    // -----------------------------------------------------------------------
    // Nested Groups (Atomic Path Cascade), Icons & Attachments
    // -----------------------------------------------------------------------

    /// Create an encrypted nested group (folder) inside `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, invalid name, depth > 8, or DB error.
    pub async fn create_group(
        &mut self,
        vault_id: Id,
        parent_id: Option<Id>,
        name: &str,
        icon: Option<&str>,
        notes: Option<&str>,
    ) -> Result<FolderDto, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let mut created = local
            .create_group(vault_id, parent_id, name, icon, notes)
            .await?;
        if let Some(icon_id) = icon
            && vaelguard_core::validate_icon_id(icon_id).is_ok()
            && local
                .set_group_icon(vault_id, created.id, Some(icon_id), created.row_version)
                .await
                .is_ok()
        {
            created.row_version = created.row_version.saturating_add(1);
        }
        self.refresh_secrets().await?;
        Ok(created)
    }

    /// Rename and/or move a group atomically via [`LocalVaultClient::rename_or_move_folder`],
    /// cascading canonical derived paths across all descendant folders and items in a single transaction.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, cycle/depth violation, conflict, or DB error.
    #[allow(clippy::too_many_arguments)]
    pub async fn rename_or_move_folder(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        new_parent_id: Option<Id>,
        new_name: &str,
        new_icon_id: Option<&str>,
        new_notes: Option<&str>,
        expected_row_version: u64,
    ) -> Result<FolderDto, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .rename_or_move_folder(
                vault_id,
                folder_id,
                new_parent_id,
                new_name.trim(),
                new_icon_id,
                new_notes,
                expected_row_version,
            )
            .await?;
        self.refresh_secrets().await?;
        if let Some(detail) = self.selected_detail.as_ref() {
            let sid = detail.secret.id;
            let _ = self.select_secret(vault_id, sid).await;
        }
        self.folders
            .iter()
            .find(|f| f.id == folder_id)
            .cloned()
            .ok_or(ClientError::NotFound)
    }

    /// Rename a group in-place using [`LocalVaultClient::rename_or_move_folder`] (atomic cascade).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn rename_group(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        new_name: &str,
        expected_row_version: u64,
    ) -> Result<FolderDto, ClientError> {
        let dto = self
            .folders
            .iter()
            .find(|f| f.id == folder_id)
            .cloned()
            .ok_or(ClientError::NotFound)?;
        let icon_id = self
            .folder_icon_id(folder_id)
            .map(str::to_owned)
            .or_else(|| dto.icon.clone().filter(|s| !s.is_empty()));
        self.rename_or_move_folder(
            vault_id,
            folder_id,
            dto.parent_id,
            new_name,
            icon_id.as_deref(),
            dto.notes.as_deref(),
            expected_row_version,
        )
        .await
    }

    /// Move a group to a new parent group (`None` for root) and cascade descendant item paths.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, cycle/depth violation, or conflict.
    pub async fn move_group(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        new_parent_id: Option<Id>,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        if let Some(dto) = self.folders.iter().find(|f| f.id == folder_id).cloned()
            && let Some(ref name) = dto.name
            && !name.trim().is_empty()
        {
            let icon_id = self
                .folder_icon_id(folder_id)
                .map(str::to_owned)
                .or_else(|| dto.icon.clone().filter(|s| !s.is_empty()));
            let _ = self
                .rename_or_move_folder(
                    vault_id,
                    folder_id,
                    new_parent_id,
                    name,
                    icon_id.as_deref(),
                    dto.notes.as_deref(),
                    expected_row_version,
                )
                .await?;
            return Ok(());
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .move_group(vault_id, folder_id, new_parent_id, expected_row_version)
            .await?;
        self.refresh_secrets().await
    }

    /// Soft-delete (trash) an empty group.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, non-empty conflict, or DB error.
    pub async fn trash_group(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .trash_group(vault_id, folder_id, expected_row_version)
            .await?;
        if self.folder_scope.folder_id() == Some(folder_id) {
            self.folder_scope = super::FolderScope::All;
        }
        self.refresh_secrets().await
    }

    /// Assign or clear a built-in or custom icon on a group.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon ID, or conflict.
    pub async fn set_group_icon(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .set_group_icon(vault_id, folder_id, icon_id, expected_row_version)
            .await?;
        self.refresh_secrets().await
    }

    /// Validate, normalize, and import a custom PNG/JPEG icon from raw bytes into `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, image validation failure, or DB error.
    pub async fn import_custom_icon_bytes(
        &mut self,
        vault_id: Id,
        slug: Option<&str>,
        raw_bytes: &[u8],
    ) -> Result<VaultIcon, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let icon = local.upsert_custom_icon(vault_id, slug, raw_bytes).await?;
        self.icons = local.list_icons(vault_id).await?;
        Ok(icon)
    }

    /// Read a PNG/JPEG file (`<= 128 KiB`, `O_NOFOLLOW`), normalize, and import as a custom icon.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid path, oversized file, image validation failure, or DB error.
    pub async fn import_custom_icon_file(
        &mut self,
        vault_id: Id,
        slug: Option<&str>,
        path: impl AsRef<Path>,
    ) -> Result<VaultIcon, ClientError> {
        let p = path.as_ref().to_path_buf();
        validate_config_path(&p)?;
        let raw = tokio::task::spawn_blocking(move || read_bounded_zeroizing(&p, MAX_ICON_BYTES))
            .await
            .map_err(|_| ClientError::Io("icon read task panicked"))??;
        self.import_custom_icon_bytes(vault_id, slug, &raw).await
    }

    /// Attach raw encrypted bytes (`<= 16 MiB`) to a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, oversized payload, unsafe filename, or DB error.
    pub async fn put_attachment_bytes(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        filename: &str,
        content_type: &str,
        plaintext: &SecretBytes,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let meta = local
            .put_secret_attachment(vault_id, secret_id, filename, content_type, plaintext)
            .await?;
        self.selected_attachments = local.list_secret_attachments(vault_id, secret_id).await?;
        Ok(meta)
    }

    /// Read a local file (`<= 16 MiB`) into [`SecretBytes`] and attach it encrypted to a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on path validation, size limit, lock, or DB error.
    pub async fn attach_file(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        src_path: impl AsRef<Path>,
        content_type: &str,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let p = src_path.as_ref().to_path_buf();
        validate_config_path(&p)?;
        let filename = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ClientError::InvalidInput("invalid attachment filename"))?
            .to_owned();
        let raw = tokio::task::spawn_blocking(move || {
            read_bounded_zeroizing(&p, MAX_ATTACHMENT_BYTES as usize)
        })
        .await
        .map_err(|_| ClientError::Io("attachment read task panicked"))??;
        let sec = SecretBytes::from_slice(&raw);
        self.put_attachment_bytes(vault_id, secret_id, &filename, content_type, &sec)
            .await
    }

    /// Decrypt an attachment and write it atomically (`0600`) to `dest_path`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, integrity mismatch, or file I/O failure.
    pub async fn export_attachment(
        &self,
        vault_id: Id,
        attachment_id: Id,
        dest_path: impl AsRef<Path>,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let dest = dest_path.as_ref().to_path_buf();
        validate_config_path(&dest)?;
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let (summary, plaintext) = local.get_secret_attachment(vault_id, attachment_id).await?;
        tokio::task::spawn_blocking(move || write_secret_file_0600(&dest, plaintext.expose()))
            .await
            .map_err(|_| ClientError::Io("attachment export task panicked"))??;
        Ok(summary)
    }

    /// Permanently delete an encrypted attachment.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn delete_attachment(
        &mut self,
        vault_id: Id,
        attachment_id: Id,
        secret_id: Id,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .delete_secret_attachment(vault_id, attachment_id)
            .await?;
        self.selected_attachments = local.list_secret_attachments(vault_id, secret_id).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Password & Diceware Generator + Offline Breach Check
    // -----------------------------------------------------------------------

    /// Generate a CSPRNG password into zeroizing [`GeneratedSecret`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid config or CSPRNG failure.
    pub fn generate_password(
        &mut self,
        cfg: &PasswordGenConfig,
    ) -> Result<&GeneratedSecret, ClientError> {
        let generated = generate_password(cfg)?;
        self.breach_result = None;
        self.generated_entropy_label = format!("Entropy: {:.1} bits", generated.entropy_bits);
        self.generated_secret = Some(generated);
        Ok(self.generated_secret.as_ref().expect("just set"))
    }

    /// Generate a CSPRNG Diceware passphrase into zeroizing [`GeneratedSecret`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid config or CSPRNG failure.
    pub fn generate_passphrase(
        &mut self,
        cfg: &PassphraseGenConfig,
    ) -> Result<&GeneratedSecret, ClientError> {
        let generated = generate_passphrase(cfg)?;
        self.breach_result = None;
        self.generated_entropy_label = format!("Entropy: {:.1} bits", generated.entropy_bits);
        self.generated_secret = Some(generated);
        Ok(self.generated_secret.as_ref().expect("just set"))
    }

    /// Check `password` offline against a sorted `40HEX:COUNT` HIBP hashlist file (`<= 8 KiB` RAM).
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `is_fips_mode()`, or [`ClientError`].
    pub fn check_password_breach_offline(
        &mut self,
        password: &SecretBytes,
        hashlist_path: &Path,
    ) -> Result<BreachResult, ClientError> {
        let res = check_password_offline_for_mode(
            password,
            hashlist_path,
            self.has_active_fips_session(),
        )?;
        self.breach_result = Some(res);
        Ok(res)
    }

    // -----------------------------------------------------------------------
    // `age` Export / Import & `.vgdb` Merge
    // -----------------------------------------------------------------------

    /// Export `vault_id` to an `age`-encrypted `VGA1` archive at `out_path`.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `is_fips_mode()`, or [`ClientError`].
    pub async fn export_vault_age(
        &self,
        vault_id: Id,
        out_path: &Path,
        target: &AgeExportTarget,
        armored: bool,
    ) -> Result<(), ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "age export is disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        client_export_vault_age(local, vault_id, out_path, target, armored).await
    }

    /// Decrypt an `age`-encrypted `VGA1` archive and merge it into `vault_slug`.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `has_active_fips_session()`, or [`ClientError`].
    pub async fn import_vault_age(
        &mut self,
        vault_slug: &str,
        archive_path: &Path,
        identity: &AgeImportIdentity,
        strategy: MergeStrategy,
    ) -> Result<MergeReport, ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "age import is disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let report =
            client_import_vault_age(local, vault_slug, archive_path, identity, strategy).await?;
        self.last_merge_report = Some(report.clone());
        self.refresh_active().await?;
        Ok(report)
    }

    /// Unlock a source `.vgdb` database, merge `vault_slug` into the active local `.vgdb` using
    /// `strategy`, and immediately lock/drop the source handle.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, source auth failure, or merge failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn merge_vgdb_file(
        &mut self,
        src_path: &Path,
        src_passphrase: Option<&SecretBytes>,
        src_keyfile_path: Option<&Path>,
        src_recovery_key: Option<&KeyBytes>,
        vault_slug: &str,
        strategy: MergeStrategy,
        litestream: bool,
    ) -> Result<MergeReport, ClientError> {
        if self.local.is_none() {
            return Err(if self.daemon_unlocked {
                ClientError::InvalidInput(
                    "merging another .vgdb requires direct local unlock (not daemon-only mode)",
                )
            } else {
                ClientError::Locked
            });
        }
        validate_config_path(src_path)?;
        validate_regular_nonsymlink_file(src_path, Some(MAX_MERGE_VGDB_BYTES))?;
        if let Some(kp) = src_keyfile_path {
            validate_config_path(kp)?;
            validate_regular_nonsymlink_file(kp, Some(64 * 1024))?;
        }
        if let Some(ref cur_path) = self.local_db_path {
            let src_canon = std::fs::canonicalize(src_path)
                .map_err(|_| ClientError::Io("failed resolving source .vgdb path"))?;
            let dst_canon = std::fs::canonicalize(cur_path)
                .map_err(|_| ClientError::Io("failed resolving active .vgdb path"))?;
            if src_canon == dst_canon {
                return Err(ClientError::InvalidInput(
                    "cannot merge a .vgdb database into itself",
                ));
            }
        }

        let dst = self.local.as_ref().ok_or(ClientError::Locked)?;
        let mut factors = Vec::new();
        if let Some(pw) = src_passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = src_keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(rk) = src_recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one source unlock factor required",
            ));
        }
        let mut src = LocalVaultClient::unlock_with_options(
            src_path,
            None,
            &factors,
            litestream,
            dst.is_fips_mode(),
        )
        .await?;
        let res = client_merge_vgdb(dst, &src, vault_slug, strategy).await;
        src.lock();
        let report = res?;
        self.last_merge_report = Some(report.clone());
        self.refresh_active().await?;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Agent Policies & `vgc_*` Tokens
    // -----------------------------------------------------------------------

    /// Create or update an agent authorization policy in `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, policy validation failure, or DB/daemon failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_or_update_agent_policy(
        &mut self,
        vault_id: Id,
        name: &str,
        description: Option<&str>,
        effect: GrantEffect,
        folder_id: Option<Id>,
        include_subfolders: bool,
        secret_id: Option<Id>,
        path_pattern: Option<String>,
        tag_key: Option<String>,
        tag_value: Option<String>,
        allowed_fields: Vec<String>,
        can_use: bool,
        can_read_meta: bool,
        can_reveal: bool,
        can_write: bool,
        allowed_commands: Vec<String>,
    ) -> Result<(), ClientError> {
        if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            let _ = daemon
                .request(&DaemonRequest::PolicyUpsert {
                    db_path,
                    vault_slug,
                    policy: PolicyUpsertInput {
                        id: None,
                        name: name.trim().to_owned(),
                        description: description.map(str::to_owned),
                        effect,
                        folder_id,
                        include_subfolders,
                        secret_id,
                        path_pattern,
                        tag_key,
                        tag_value,
                        allowed_fields,
                        can_use,
                        can_read_meta,
                        can_reveal,
                        can_write,
                        allowed_commands,
                        priority: 0,
                        disabled: false,
                    },
                })
                .await
                .map_err(map_daemon_err)?;
            self.refresh_agent_state(vault_id).await?;
            return Ok(());
        }

        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let policy = VaultAgentPolicy {
            id: Id::now_v7(),
            tenant_id: local.tenant_id(),
            vault_id,
            name: name.trim().to_owned(),
            description: description.map(str::to_owned),
            effect,
            folder_id,
            include_subfolders,
            secret_id,
            path_pattern,
            tag_key,
            tag_value,
            allowed_fields,
            can_use,
            can_read_meta,
            can_reveal,
            can_write,
            allowed_commands,
            priority: 0,
            disabled: false,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        validate_agent_policy(&policy)?;
        let _ = local.upsert_agent_policy(&policy).await?;
        self.refresh_agent_state(vault_id).await
    }

    /// Revoke an active agent authorization policy.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB/daemon failure.
    pub async fn revoke_agent_policy(
        &mut self,
        vault_id: Id,
        policy_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            let _ = daemon
                .request(&DaemonRequest::PolicyRevoke {
                    db_path,
                    vault_slug,
                    policy_id,
                    expected_row_version,
                })
                .await
                .map_err(map_daemon_err)?;
            self.refresh_agent_state(vault_id).await?;
            return Ok(());
        }

        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .revoke_agent_policy(vault_id, policy_id, expected_row_version)
            .await?;
        self.refresh_agent_state(vault_id).await
    }

    /// Mint a show-once `vgc_*` agent bearer token bound to `policy_ids`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid policy IDs/label, or DB/daemon failure.
    pub async fn issue_agent_token(
        &mut self,
        vault_id: Id,
        label: &str,
        policy_ids: &[Id],
        expires_at: Option<Timestamp>,
        max_uses: Option<u64>,
    ) -> Result<&IssuedAgentToken, ClientError> {
        let issued = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::IssueAgentToken {
                    db_path,
                    vault_slug,
                    label: label.trim().to_owned(),
                    policy_ids: policy_ids.to_vec(),
                    expires_at,
                    max_uses,
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::IssuedToken {
                    token_id,
                    token_prefix,
                    raw_token,
                } => IssuedAgentToken {
                    token_id,
                    token_prefix,
                    raw_token,
                },
                _ => return Err(ClientError::Io("unexpected daemon token response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            let (tok, raw_token) = local
                .issue_agent_token(vault_id, label.trim(), policy_ids, expires_at, max_uses)
                .await?;
            IssuedAgentToken {
                token_id: tok.id,
                token_prefix: tok.token_prefix,
                raw_token,
            }
        };

        self.last_issued_agent_token = Some(issued);
        self.refresh_agent_state(vault_id).await?;
        Ok(self.last_issued_agent_token.as_ref().expect("just set"))
    }

    /// Revoke an active `vgc_*` agent bearer token.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn revoke_agent_token(
        &mut self,
        vault_id: Id,
        token_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        local
            .revoke_agent_token(vault_id, token_id, expected_row_version)
            .await?;
        self.refresh_agent_state(vault_id).await
    }

    pub(crate) async fn refresh_agent_state(&mut self, vault_id: Id) -> Result<(), ClientError> {
        if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            let policies = match daemon
                .request(&DaemonRequest::PolicyList {
                    db_path,
                    vault_slug,
                    include_revoked: true,
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::Policies(p) => p,
                _ => return Err(ClientError::Io("unexpected daemon policy list")),
            };
            self.agent_policies = policies
                .into_iter()
                .map(AgentPolicySummary::from_daemon)
                .collect();
            self.agent_tokens.clear();
            return Ok(());
        }

        if let Some(local) = self.local.as_ref() {
            self.agent_policies = local
                .list_agent_policies(vault_id, true)
                .await?
                .iter()
                .map(AgentPolicySummary::from_local)
                .collect::<Result<Vec<_>, _>>()?;
            self.agent_tokens = local
                .list_agent_tokens(vault_id, true)
                .await?
                .into_iter()
                .map(AgentTokenSummary::from_local)
                .collect::<Result<Vec<_>, _>>()?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Remote Server Mode & Cloud Sync
    // -----------------------------------------------------------------------

    /// Connect to a remote `vaelguard-server` using email and password (`session + CSRF`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if URL is invalid, credentials fail, or server is unreachable.
    pub async fn connect_remote_password(
        &mut self,
        base_url: &str,
        email: &str,
        password: &SecretText,
    ) -> Result<(), ClientError> {
        let client = RemoteClient::new(base_url)?;
        client.sign_in(email, password).await?;
        self.finish_remote_connect(client).await
    }

    /// Connect to a remote `vaelguard-server` using a Bearer API key.
    ///
    /// # Errors
    /// Returns [`ClientError`] if URL/API key is invalid or server rejects authentication.
    pub async fn connect_remote_api_key(
        &mut self,
        base_url: &str,
        api_key: SecretText,
    ) -> Result<(), ClientError> {
        let client = RemoteClient::with_api_key(base_url, api_key)?;
        self.finish_remote_connect(client).await
    }

    async fn finish_remote_connect(&mut self, client: RemoteClient) -> Result<(), ClientError> {
        let auth_mode = client.auth_mode().await?;
        let status = client.system_status().await?;
        let me = client.me().await?;
        self.remote_status = Some(status);
        self.remote_auth_mode = Some(auth_mode);
        self.remote_me = Some(me);
        self.remote = Some(client);
        self.refresh_remote_metadata().await?;
        if self.mode == BackendMode::Remote {
            self.refresh_active().await?;
        }
        Ok(())
    }

    /// Refresh remote lock/unlock status, vaults, API keys, roles, members, and audit entries.
    ///
    /// # Errors
    /// Returns [`ClientError`] if disconnected or HTTP calls fail.
    pub async fn refresh_remote_metadata(&mut self) -> Result<(), ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.system_status().await?;
        self.remote_status = Some(status.clone());
        if let Ok(me) = remote.me().await {
            self.remote_me = Some(me);
        }

        if status.locked {
            self.wipe_remote_session_and_caches();
            return Ok(());
        }
        self.remote_vaults = remote
            .list_vaults()
            .await?
            .into_iter()
            .map(VaultSummary::from)
            .collect();

        self.api_keys = remote
            .list_api_keys()
            .await
            .map(|r| r.api_keys)
            .unwrap_or_default();
        self.roles = remote
            .list_roles()
            .await
            .map(|r| r.roles)
            .unwrap_or_default();
        self.members = remote
            .list_members()
            .await
            .map(|r| r.members)
            .unwrap_or_default();
        let audit_entries: Vec<AuditSummary> = remote
            .list_audit(None, 0, 50)
            .await
            .map(|r| r.audit.into_iter().map(AuditSummary::from_remote).collect())
            .unwrap_or_default();
        self.remote_audit = audit_entries;
        if self.mode == BackendMode::Remote {
            self.audit = remote
                .list_audit(self.selected_vault_id, 0, 50)
                .await
                .map(|r| r.audit.into_iter().map(AuditSummary::from_remote).collect())
                .unwrap_or_default();
        }
        Ok(())
    }

    /// Unlock the remote server with an Argon2id-derived passphrase.
    ///
    /// # Errors
    /// Returns [`ClientError`] on unauthorized/wrong passphrase or HTTP failure.
    pub async fn unlock_remote_passphrase(
        &mut self,
        passphrase: SecretText,
        kek_id: Option<String>,
    ) -> Result<SystemStatusDto, ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "Argon2id passphrase remote server unlock is disallowed in FIPS mode; use KEK hex",
            ));
        }
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.unlock_with_passphrase(passphrase, kek_id).await?;
        self.remote_status = Some(status.clone());
        self.refresh_remote_metadata().await?;
        if self.mode == BackendMode::Remote {
            self.refresh_active().await?;
        }
        Ok(status)
    }

    /// Unlock the remote server with a 64-character hex KEK.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid KEK, forbidden, or HTTP failure.
    pub async fn unlock_remote_hex(
        &mut self,
        kek_hex: SecretText,
        kek_id: Option<String>,
    ) -> Result<SystemStatusDto, ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.unlock_with_kek_hex(kek_hex, kek_id).await?;
        self.remote_status = Some(status.clone());
        self.refresh_remote_metadata().await?;
        if self.mode == BackendMode::Remote {
            self.refresh_active().await?;
        }
        Ok(status)
    }

    /// Lock the remote server (`POST /api/v1/system/lock`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn lock_remote(&mut self) -> Result<SystemStatusDto, ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.lock_server().await?;
        self.remote_status = Some(status.clone());
        self.wipe_remote_session_and_caches();
        Ok(status)
    }

    /// Create a remote API key (`POST /api/v1/api-keys`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_remote_api_key(
        &mut self,
        name: &str,
        scopes: Vec<String>,
        expires_at: Option<String>,
    ) -> Result<&CreatedApiKey, ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let resp = remote
            .create_api_key(&CreateApiKeyRequestDto {
                name: name.trim().to_owned(),
                user_id: None,
                scopes,
                expires_at,
            })
            .await?;
        self.last_created_api_key = Some(CreatedApiKey {
            meta: resp.api_key,
            secret_key: resp.key.into_inner(),
        });
        self.api_keys = remote.list_api_keys().await?.api_keys;
        Ok(self
            .last_created_api_key
            .as_ref()
            .expect("just stored created key"))
    }

    /// Clear the one-time newly created API key secret from memory.
    pub fn clear_created_api_key(&mut self) {
        self.last_created_api_key = None;
    }

    /// Revoke a remote API key (`DELETE /api/v1/api-keys/{key_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn revoke_remote_api_key(&mut self, key_id: Id) -> Result<(), ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        remote.revoke_api_key(key_id).await?;
        self.api_keys = remote.list_api_keys().await?.api_keys;
        Ok(())
    }

    /// Link the specified local vault to `remote_vault_id` and run bidirectional [`sync_vault`].
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `is_fips_mode()`, or [`ClientError`].
    pub async fn sync_vault_with_remote(
        &mut self,
        local_vault_id: Id,
        remote_vault_id: Id,
    ) -> Result<SyncReport, ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "remote non-FIPS sync is disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let report = sync_vault(local, local_vault_id, remote, remote_vault_id).await?;
        self.last_sync_report = Some(report.clone());
        self.refresh_active().await?;
        self.refresh_remote_metadata().await?;
        Ok(report)
    }
}
