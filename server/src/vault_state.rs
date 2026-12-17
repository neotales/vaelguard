//! Server vault lock/unlock state, Argon2id passphrase KEK derivation, and shared app state.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use neotales_notification_sinks::{AlertHandle, Severity};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use vaelguard_core::api::{DbModeDto, SystemStatusDto};
use vaelguard_core::{
    AuditOutcome, Id, InstanceFlavor, KeyBytes, SecretText, SlotLayer, StoreError, StoreFormat,
    Timestamp, VaultAuditInput, VaultStore, WrappedDekBody, floor_micros,
};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
};
use vaelguard_store::{SqlDialect, ext::kek::KekRewrapError};
use vaelx_audit::AuditPipeline;
use vaelx_auth::token_digest;
use vaelx_laravel_auth::SharedAuthStore;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::notify_security_event;
use crate::auth::{DigestKey, constant_time_eq};
use crate::backends::BackendRegistry;
use crate::config::AgentProxySettings;
use crate::proxy::TrustedProxySet;
use crate::quorum::QuorumUnlockSession;
use crate::vault_auth::CallerContext;

/// Default `kek_id` used when `unlock` omits an explicit key label.
pub const DEFAULT_KEK_ID: &str = "kek-v1";

/// In-memory server master KEK held only while unlocked, zeroized on lock and drop.
pub struct ServerLockKey {
    /// Logical key identifier (`"kek-v1"` default).
    pub kek_id: String,
    /// 32-byte server master KEK.
    pub kek: KeyBytes,
}

impl Drop for ServerLockKey {
    fn drop(&mut self) {
        self.kek_id.zeroize();
    }
}

impl fmt::Debug for ServerLockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerLockKey")
            .field("kek_id", &self.kek_id)
            .field("kek", &"[redacted]")
            .finish()
    }
}

/// Shared application state for `/api/v1/**` and `/health`.
#[derive(Clone)]
pub struct VaultServerState {
    /// Additive extensions sharing the vault pool and dialect.
    pub ext: Arc<crate::ext_state::ServerExt>,
    /// Accepted authentication providers.
    pub auth_settings: crate::config::AuthSettings,
    /// Shared external verifier and bounded JWKS cache.
    pub vaelspire: Option<Arc<crate::auth::vaelspire::VaelspireAuth>>,
    /// Single-use, bounded browser OIDC transaction records.
    pub vaelspire_oidc_transactions:
        Arc<Mutex<HashMap<Vec<u8>, crate::auth::vaelspire::OidcTransaction>>>,
    /// Bounded server-side browser access-token sessions.
    pub vaelspire_sessions: Arc<Mutex<HashMap<Vec<u8>, crate::auth::vaelspire::VaelspireSession>>>,
    /// Dialect-neutral identity store (`auth_*` tables: SQLite or PostgreSQL).
    pub auth_store: SharedAuthStore,
    /// Underlying `neotales-dbapi` pool for `auth_*` transactional admin queries.
    pub auth_pool: Arc<dyn neotales_dbapi::Pool>,
    /// Active SQL dialect of `auth_pool`.
    pub auth_dialect: SqlDialect,
    /// Dialect-neutral vault store (`vault_*` tables: SQLite or PostgreSQL, shared or separate).
    pub vault_store: Arc<dyn VaultStore>,
    /// Tenant UUID (`vaelguard`, for `vaelx-auth` `auth_*` queries only).
    pub tenant_id: Id,
    /// Sole Mark 2 `vault_scope.id` for this single-instance deployment.
    pub scope_id: Id,
    /// Single-instance flavor (`user` / `family` / `business`).
    pub instance_flavor: InstanceFlavor,
    /// Effective Certs/Keys UI visibility.
    pub cert_key_ui_enabled: bool,
    /// 32-byte digest key used by `vaelx-auth`.
    pub digest_key: DigestKey,
    /// Exact allowed browser `Origin` strings.
    pub allowed_origins: Arc<[String]>,
    /// Whether cookies use `Secure` and `__Host-` prefixes.
    pub cookie_secure: bool,
    /// Deployment DB topology (`shared` vs `separate`).
    pub db_mode: DbModeDto,
    /// In-memory server KEK (`None` when locked).
    pub lock_key: Arc<RwLock<Option<ServerLockKey>>>,
    /// Secondary multi-sink audit pipeline (`vaelx-audit`).
    pub audit_pipeline: Arc<AuditPipeline>,
    /// Non-blocking security notification handle (`neotales-notification-sinks`).
    pub alert_handle: AlertHandle,
    /// Validated reverse-proxy CIDR allowlist for safe client IP resolution.
    pub trusted_proxies: Arc<TrustedProxySet>,
    /// Idle auto-lock timeout in seconds (`0` disables idle auto-lock).
    pub auto_lock_secs: u64,
    /// Unix epoch seconds of the most recent unlock/rotation/authenticated vault operation.
    last_activity_unix_secs: Arc<AtomicU64>,
    /// In-memory bounded-TTL Shamir quorum unlock accumulator.
    pub quorum: Arc<Mutex<QuorumUnlockSession>>,
    /// Terminal shutdown flag checked under `lock_key` to prevent post-shutdown key installs.
    shutting_down: Arc<AtomicBool>,
    /// Serializes passkey login `sign_count` verification + persistence against concurrent races.
    pub passkey_lock: Arc<Mutex<()>>,
    /// Explicitly allowlisted external `vg://` secret backends.
    pub backends: Arc<BackendRegistry>,
    /// Outbound agent credential-injection HTTP proxy configuration.
    pub agent_proxy: AgentProxySettings,
    /// Serializes default Personal vault bootstrap so one user is never double-provisioned.
    pub personal_vault_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for VaultServerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultServerState")
            .field("tenant_id", &self.tenant_id)
            .field("scope_id", &self.scope_id)
            .field("instance_flavor", &self.instance_flavor)
            .field("cert_key_ui_enabled", &self.cert_key_ui_enabled)
            .field("cookie_secure", &self.cookie_secure)
            .field("db_mode", &self.db_mode)
            .finish_non_exhaustive()
    }
}

/// Error returned when unlocking fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockError {
    /// Invalid `hex` / `passphrase` / `kek_id` input.
    InvalidInput,
    /// Candidate KEK failed to unwrap an existing `ServerKek` key slot.
    InvalidKey,
    /// Underlying store or KDF failure.
    Internal,
}

/// Error returned when rotating the server master KEK fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateKekError {
    /// Legacy compatibility variant; coordinated rotation no longer returns it.
    PkiKeysPresent,
    /// Server is currently locked.
    Locked,
    /// Invalid new `kek_id` or malformed input.
    InvalidInput,
    /// Presented current KEK does not match the active unlocked KEK.
    InvalidCurrentKey,
    /// Concurrent vault/slot modification detected; retry rotation.
    Conflict,
    /// Underlying crypto or store error.
    Internal,
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl VaultServerState {
    /// Create new shared state, optionally pre-unlocked with `initial_kek`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ext: Arc<crate::ext_state::ServerExt>,
        auth_store: SharedAuthStore,
        auth_pool: Arc<dyn neotales_dbapi::Pool>,
        auth_dialect: SqlDialect,
        vault_store: Arc<dyn VaultStore>,
        tenant_id: Id,
        scope_id: Id,
        instance_flavor: InstanceFlavor,
        cert_key_ui_enabled: bool,
        digest_key: DigestKey,
        allowed_origins: Arc<[String]>,
        cookie_secure: bool,
        db_mode: DbModeDto,
        initial_kek: Option<KeyBytes>,
        audit_pipeline: Arc<AuditPipeline>,
        alert_handle: AlertHandle,
        trusted_proxies: Arc<TrustedProxySet>,
        auto_lock_secs: u64,
        backends: Arc<BackendRegistry>,
        agent_proxy: AgentProxySettings,
    ) -> Self {
        let initial = initial_kek.map(|kek| ServerLockKey {
            kek_id: DEFAULT_KEK_ID.to_owned(),
            kek,
        });
        Self {
            ext,
            auth_settings: crate::config::AuthSettings::default(),
            vaelspire: None,
            vaelspire_oidc_transactions: Arc::new(Mutex::new(HashMap::new())),
            vaelspire_sessions: Arc::new(Mutex::new(HashMap::new())),
            auth_store,
            auth_pool,
            auth_dialect,
            vault_store,
            tenant_id,
            scope_id,
            instance_flavor,
            cert_key_ui_enabled,
            digest_key,
            allowed_origins,
            cookie_secure,
            db_mode,
            lock_key: Arc::new(RwLock::new(initial)),
            audit_pipeline,
            alert_handle,
            trusted_proxies,
            auto_lock_secs,
            last_activity_unix_secs: Arc::new(AtomicU64::new(unix_secs_now())),
            quorum: Arc::new(Mutex::new(QuorumUnlockSession::default())),
            shutting_down: Arc::new(AtomicBool::new(false)),
            passkey_lock: Arc::new(Mutex::new(())),
            backends,
            agent_proxy,
            personal_vault_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Record recent vault activity so the idle auto-lock timer resets.
    pub fn touch_activity(&self) {
        self.last_activity_unix_secs
            .store(unix_secs_now(), Ordering::Release);
    }

    /// Override `last_activity_unix_secs` (for deterministic auto-lock testing).
    pub fn set_last_activity_for_test(&self, unix_secs: u64) {
        self.last_activity_unix_secs
            .store(unix_secs, Ordering::Release);
    }

    /// Returns `true` once graceful shutdown has begun.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Lock and zeroize the server KEK if `auto_lock_secs > 0` and idle time has elapsed,
    /// and always evict expired partial quorum shares even while already locked.
    /// Returns `true` if an unlocked KEK was auto-locked.
    pub async fn check_and_apply_idle_autolock(&self) -> bool {
        let _ = self.quorum.lock().await.evict_if_expired();
        if self.auto_lock_secs == 0 {
            return false;
        }
        let now = unix_secs_now();
        let last = self.last_activity_unix_secs.load(Ordering::Acquire);
        if now.saturating_sub(last) < self.auto_lock_secs {
            return false;
        }
        let mut guard = self.lock_key.write().await;
        // Re-check inside the write lock in case a request just touched activity.
        let latest = self.last_activity_unix_secs.load(Ordering::Acquire);
        if unix_secs_now().saturating_sub(latest) < self.auto_lock_secs {
            return false;
        }
        let was_unlocked = guard.take().is_some();
        self.quorum.lock().await.reset();
        drop(guard);
        if was_unlocked {
            notify_security_event(
                &self.alert_handle,
                Severity::Info,
                "vault.auto_locked",
                "Vault idle auto-locked",
                "Server master KEK automatically locked and zeroized after idle timeout",
            );
        }
        was_unlocked
    }

    /// Spawn a background task checking idle auto-lock until `cancel` receives `true`.
    #[must_use]
    pub fn spawn_auto_lock_task(
        self,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if self.auto_lock_secs == 0 {
            return None;
        }
        let tick_secs = (self.auto_lock_secs / 4).clamp(1, 30);
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(tick_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    changed = cancel.changed() => {
                        if changed.is_err() || *cancel.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let _ = self.check_and_apply_idle_autolock().await;
                    }
                }
            }
        }))
    }

    /// Execute a portable indexed query returning the first row on `auth_pool`.
    ///
    /// # Errors
    /// Returns [`neotales_dbapi::DbError`] on failure.
    pub async fn auth_fetch_first(
        &self,
        sql: &str,
        opts: neotales_dbapi::QueryOptions,
    ) -> Result<Option<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        self.auth_pool
            .fetch_first_async(sql, opts.indexed([]))
            .await
    }

    /// Execute a portable indexed query returning all rows on `auth_pool`.
    ///
    /// # Errors
    /// Returns [`neotales_dbapi::DbError`] on failure.
    pub async fn auth_fetch_all(
        &self,
        sql: &str,
        opts: neotales_dbapi::QueryOptions,
    ) -> Result<Vec<neotales_dbapi::Row>, neotales_dbapi::DbError> {
        self.auth_pool.fetch_all_async(sql, opts.indexed([])).await
    }

    /// Execute a portable indexed statement on `auth_pool`.
    ///
    /// # Errors
    /// Returns [`neotales_dbapi::DbError`] on failure.
    pub async fn auth_execute(
        &self,
        sql: &str,
        opts: neotales_dbapi::QueryOptions,
    ) -> Result<u64, neotales_dbapi::DbError> {
        self.auth_pool.execute_async(sql, opts.indexed([])).await
    }

    /// Return `true` while the server KEK is absent (locked).
    pub async fn is_locked(&self) -> bool {
        self.lock_key.read().await.is_none()
    }

    /// Return current system lock status DTO.
    pub async fn system_status(&self) -> SystemStatusDto {
        let guard = self.lock_key.read().await;
        match guard.as_ref() {
            Some(k) => SystemStatusDto {
                locked: false,
                kek_id: Some(k.kek_id.clone()),
                db_mode: self.db_mode,
            },
            None => SystemStatusDto {
                locked: true,
                kek_id: None,
                db_mode: self.db_mode,
            },
        }
    }

    /// Clone the unlocked KEK `(kek_id, KeyBytes)` or return `503 Service Unavailable`.
    ///
    /// # Errors
    /// Returns a `503` Axum [`Response`] (`{"error":"vault_locked"}`) when locked.
    pub async fn require_unlocked_kek(&self) -> Result<(String, KeyBytes), Response> {
        let guard = self.lock_key.read().await;
        match guard.as_ref() {
            Some(k) => Ok((k.kek_id.clone(), KeyBytes::new(*k.kek.expose()))),
            None => Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "vault_locked" })),
            )
                .into_response()),
        }
    }

    /// Validate `kek_id` string (`1..=64` ASCII bytes in `[a-zA-Z0-9._-]`).
    pub fn validate_kek_id(kek_id: &str) -> Result<(), UnlockError> {
        if kek_id.is_empty()
            || kek_id.len() > 64
            || !kek_id
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Err(UnlockError::InvalidInput);
        }
        Ok(())
    }

    /// Deterministically derive a 32-byte server KEK from a passphrase via Argon2id.
    ///
    /// Salt is `SHA256("vaelguard-server-kek-salt-v1\0" || scope_id || kek_id)` so restarts
    /// with the same passphrase re-derive the identical KEK without extra schema columns.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidInput`] for an empty passphrase or invalid `kek_id`, or
    /// [`UnlockError::Internal`] if Argon2id or the blocking task fails.
    pub async fn derive_kek_from_passphrase(
        scope_id: Id,
        kek_id: &str,
        passphrase: SecretText,
    ) -> Result<KeyBytes, UnlockError> {
        Self::validate_kek_id(kek_id)?;
        if passphrase.is_empty() || passphrase.len() > 4096 {
            return Err(UnlockError::InvalidInput);
        }
        let mut hasher = Sha256::new();
        hasher.update(b"vaelguard-server-kek-salt-v1\0");
        hasher.update(scope_id.as_bytes());
        hasher.update(kek_id.as_bytes());
        let salt: [u8; 32] = hasher.finalize().into();

        tokio::task::spawn_blocking(move || {
            let params = Params::new(65_536, 3, 1, Some(32)).map_err(|_| UnlockError::Internal)?;
            let mut blocks = Zeroizing::new(vec![Block::new(); params.block_count()]);
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut out = Zeroizing::new([0u8; 32]);
            argon2
                .hash_password_into_with_memory(
                    passphrase.as_bytes(),
                    &salt,
                    &mut *out,
                    &mut *blocks,
                )
                .map_err(|_| UnlockError::Internal)?;
            Ok(KeyBytes::from_zeroizing(out))
        })
        .await
        .map_err(|_| UnlockError::Internal)?
    }

    /// Verify `candidate_kek` against every non-revoked `ServerKek` slot (including
    /// trashed vaults), every X.509/SSH issuer (including revoked CAs), and every
    /// live KDBX snapshot's blob, passphrase, and optional keyfile envelope.
    ///
    /// # Errors
    /// Returns [`UnlockError::InvalidKey`] if an envelope fails authentication or
    /// the expected KEK label mismatches. Soft-deleted KDBX snapshots are excluded.
    pub async fn verify_kek_against_existing_slots(
        &self,
        candidate_kek: &KeyBytes,
    ) -> Result<(), UnlockError> {
        self.verify_kek_against_existing_slots_with_id(None, candidate_kek)
            .await
    }

    pub(crate) async fn verify_kek_against_existing_slots_with_id(
        &self,
        expected_kek_id: Option<&str>,
        candidate_kek: &KeyBytes,
    ) -> Result<(), UnlockError> {
        // A prior cancelled write or unacknowledged COMMIT may still be settling
        // in the database. Acquire its transaction-owned barrier before taking
        // a fresh verification view, while unlock/rotation hold the KEK lease.
        self.kek_store()
            .map_err(|_| UnlockError::Internal)?
            .kek_recovery_barrier()
            .await
            .map_err(|_| UnlockError::Internal)?;
        let slots = self
            .vault_store
            .list_server_kek_slots(self.scope_id)
            .await
            .map_err(|_| UnlockError::Internal)?;
        for slot in slots {
            let aad = ContextAad::key_slot(
                self.scope_id,
                slot.vault_id,
                SlotLayer::from_epoch_layer(slot.layer),
                slot.id,
                slot.key_id,
                u32::try_from(slot.epoch).map_err(|_| UnlockError::Internal)?,
                slot.principal_kind,
                slot.principal_id,
                slot.recipient_key_id,
            )
            .map_err(|_| UnlockError::Internal)?;
            let (hdr, pt) = VgEnvelope::open(
                KeyMaterial::Symmetric(candidate_kek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &aad,
                &slot.wrapped_key,
            )
            .map_err(|_| UnlockError::InvalidKey)?;
            if let Some(expected) = expected_kek_id
                && let Some(slot_kek_id) = hdr.header_ext.kek_id.as_deref()
                && slot_kek_id != expected
            {
                notify_security_event(
                    &self.alert_handle,
                    Severity::Warn,
                    "vault.unlock.denied",
                    "Vault unlock denied",
                    "Presented KEK failed verification against active server lock key",
                );
                return Err(UnlockError::InvalidKey);
            }
            if WrappedDekBody::decode(pt.expose()).is_err() {
                return Err(UnlockError::Internal);
            }
        }
        self.verify_pki_kek(expected_kek_id, candidate_kek).await?;
        let mut after = None;
        loop {
            let rows = self
                .ext
                .remote_blobs()
                .list_live_page(self.scope_id, after)
                .await
                .map_err(|_| UnlockError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                crate::remote_kdbx::verify_blob(row, expected_kek_id, candidate_kek)
                    .map_err(|_| UnlockError::InvalidKey)?;
            }
            after = rows.last().map(|row| row.id);
        }
        let now = floor_micros(Timestamp::now_utc()).map_err(|_| UnlockError::Internal)?;
        let wrapped = self.wrapped_store();
        let mut after = None;
        loop {
            let rows = wrapped
                .list_active_page(self.scope_id, now, after, 100)
                .await
                .map_err(|_| UnlockError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                if expected_kek_id.is_some_and(|id| id != row.kek_id) {
                    return Err(UnlockError::InvalidKey);
                }
                let aad = ContextAad::wrapped_response(self.scope_id, row.id, row.row_version)
                    .map_err(|_| UnlockError::Internal)?;
                VgEnvelope::open(
                    KeyMaterial::Symmetric(candidate_kek),
                    KeyKind::SymmetricKey,
                    &OpenLimits::standard(),
                    &aad,
                    &row.payload_cipher,
                )
                .map_err(|_| UnlockError::InvalidKey)?;
            }
            after = rows.last().map(|row| row.id);
        }
        Ok(())
    }

    async fn verify_pki_kek(
        &self,
        expected_kek_id: Option<&str>,
        candidate_kek: &KeyBytes,
    ) -> Result<(), UnlockError> {
        // PKI-only installations have no legacy ServerKek slots. Authenticate
        // every CA envelope (including revoked issuers) before accepting a KEK.
        let mut after = None;
        loop {
            let rows = self
                .ext
                .pki()
                .list_page::<vaelguard_store::ext::pki::PkiCa>(self.scope_id, None, after, 100)
                .await
                .map_err(|_| UnlockError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for ca in &rows {
                if expected_kek_id.is_some_and(|id| id != ca.kek_id) {
                    return Err(UnlockError::InvalidKey);
                }
                vaelguard_pki::open_ca_key(
                    &ca.ca_key_cipher,
                    candidate_kek,
                    self.scope_id,
                    ca.id,
                    "pki",
                )
                .map_err(|_| UnlockError::InvalidKey)?;
            }
            after = rows.last().map(|ca| ca.id);
        }
        after = None;
        loop {
            let rows = self
                .ext
                .pki()
                .list_page::<vaelguard_store::ext::pki::SshCa>(self.scope_id, None, after, 100)
                .await
                .map_err(|_| UnlockError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for ca in &rows {
                if expected_kek_id.is_some_and(|id| id != ca.kek_id) {
                    return Err(UnlockError::InvalidKey);
                }
                vaelguard_pki::open_ca_key(
                    &ca.ca_key_cipher,
                    candidate_kek,
                    self.scope_id,
                    ca.id,
                    "ssh-ca",
                )
                .map_err(|_| UnlockError::InvalidKey)?;
            }
            after = rows.last().map(|ca| ca.id);
        }
        Ok(())
    }

    /// Verify and install `candidate_kek`, holding `lock_key.write()` across verification,
    /// `vault_audit` append, and key installation.
    ///
    /// # Errors
    /// Returns [`UnlockError`] if `kek_id` is invalid, the server is already unlocked with a
    /// different key, verification fails against existing slots, or audit persistence fails.
    #[allow(clippy::too_many_lines)]
    pub async fn unlock(
        &self,
        kek_id: String,
        candidate_kek: KeyBytes,
        caller: &CallerContext,
    ) -> Result<(), UnlockError> {
        Self::validate_kek_id(&kek_id)?;
        let now = floor_micros(Timestamp::now_utc()).map_err(|_| UnlockError::Internal)?;
        let mut guard = self.lock_key.write().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(UnlockError::InvalidKey);
        }

        if let Some(existing) = guard.as_ref() {
            let matches_existing = existing.kek_id == kek_id
                && constant_time_eq(existing.kek.expose(), candidate_kek.expose());
            if !matches_existing {
                self.vault_store
                    .append_audit(VaultAuditInput {
                        id: Id::now_v7(),
                        scope_id: Some(self.scope_id),
                        vault_id: None,
                        actor_kind: caller.principal_kind,
                        actor_id: Some(caller.user_id),
                        token_id: caller.token_id,
                        action: "system.unlock".to_owned(),
                        subject_kind: Some("server_kek".to_owned()),
                        subject_id: None,
                        outcome: AuditOutcome::Denied,
                        ip: caller.ip.clone(),
                        user_agent: caller.user_agent.clone(),
                        detail_code: Some("invalid_unlock_key".to_owned()),
                        created_at: now,
                    })
                    .await
                    .map_err(|_| UnlockError::Internal)?;
                notify_security_event(
                    &self.alert_handle,
                    Severity::Warn,
                    "vault.unlock.denied",
                    "Vault unlock denied",
                    "Presented KEK failed verification against active server lock key",
                );
                return Err(UnlockError::InvalidKey);
            }
        }

        if let Err(err) = self
            .verify_kek_against_existing_slots_with_id(Some(&kek_id), &candidate_kek)
            .await
        {
            if err == UnlockError::InvalidKey {
                notify_security_event(
                    &self.alert_handle,
                    Severity::Warn,
                    "vault.unlock.denied",
                    "Vault unlock denied",
                    "Presented KEK failed verification against existing vault key slots",
                );
                self.vault_store
                    .append_audit(VaultAuditInput {
                        id: Id::now_v7(),
                        scope_id: Some(self.scope_id),
                        vault_id: None,
                        actor_kind: caller.principal_kind,
                        actor_id: Some(caller.user_id),
                        token_id: caller.token_id,
                        action: "system.unlock".to_owned(),
                        subject_kind: Some("server_kek".to_owned()),
                        subject_id: None,
                        outcome: AuditOutcome::Denied,
                        ip: caller.ip.clone(),
                        user_agent: caller.user_agent.clone(),
                        detail_code: Some("invalid_unlock_key".to_owned()),
                        created_at: now,
                    })
                    .await
                    .map_err(|_| UnlockError::Internal)?;
            }
            return Err(err);
        }

        self.vault_store
            .append_audit(VaultAuditInput {
                id: Id::now_v7(),
                scope_id: Some(self.scope_id),
                vault_id: None,
                actor_kind: caller.principal_kind,
                actor_id: Some(caller.user_id),
                token_id: caller.token_id,
                action: "system.unlock".to_owned(),
                subject_kind: Some("server_kek".to_owned()),
                subject_id: None,
                outcome: AuditOutcome::Ok,
                ip: caller.ip.clone(),
                user_agent: caller.user_agent.clone(),
                detail_code: None,
                created_at: now,
            })
            .await
            .map_err(|_| UnlockError::Internal)?;

        *guard = Some(ServerLockKey {
            kek_id,
            kek: candidate_kek,
        });
        drop(guard);
        self.touch_activity();
        notify_security_event(
            &self.alert_handle,
            Severity::Info,
            "vault.unlocked",
            "Vault unlocked",
            "Server master KEK installed in memory",
        );
        Ok(())
    }

    /// Lock the server by appending `system.lock` audit and then dropping and zeroizing the
    /// in-memory KEK while holding `lock_key.write()`.
    ///
    /// # Errors
    /// Returns [`StoreError`] if audit persistence fails.
    pub async fn lock(&self, caller: &CallerContext) -> Result<(), StoreError> {
        let mut guard = self.lock_key.write().await;
        let now = floor_micros(Timestamp::now_utc())?;
        self.vault_store
            .append_audit(VaultAuditInput {
                id: Id::now_v7(),
                scope_id: Some(self.scope_id),
                vault_id: None,
                actor_kind: caller.principal_kind,
                actor_id: Some(caller.user_id),
                token_id: caller.token_id,
                action: "system.lock".to_owned(),
                subject_kind: Some("server_kek".to_owned()),
                subject_id: None,
                outcome: AuditOutcome::Ok,
                ip: caller.ip.clone(),
                user_agent: caller.user_agent.clone(),
                detail_code: None,
                created_at: now,
            })
            .await?;
        let _dropped = guard.take();
        drop(guard);
        self.quorum.lock().await.reset();
        notify_security_event(
            &self.alert_handle,
            Severity::Info,
            "vault.locked",
            "Vault locked",
            "Server master KEK dropped and zeroized from memory",
        );
        Ok(())
    }

    /// Immediately mark the server shutting down, drop and zeroize the in-memory server KEK,
    /// and clear any partial quorum shares atomically under `lock_key.write()`.
    /// Returns `true` if a KEK was active before locking.
    pub async fn lock_on_shutdown(&self) -> bool {
        let mut guard = self.lock_key.write().await;
        self.shutting_down.store(true, Ordering::Release);
        let was_unlocked = guard.take().is_some();
        self.quorum.lock().await.reset();
        drop(guard);
        was_unlocked
    }

    /// Atomically rotate the active server master KEK (`current_kek` -> `new_kek` under
    /// `new_kek_id`), re-wrapping non-revoked slots, all X.509/SSH CAs (including
    /// revoked issuers), and live KDBX blobs in one vault-database transaction.
    ///
    /// # Errors
    /// Returns [`RotateKekError`] if locked, `current_kek` does not match, `new_kek_id` is
    /// invalid, a concurrent vault/slot change caused a conflict, or sealing/persistence fails.
    #[allow(clippy::too_many_lines)]
    pub async fn rotate_kek(
        &self,
        current_kek: &KeyBytes,
        new_kek_id: String,
        new_kek: KeyBytes,
        caller: &CallerContext,
    ) -> Result<u64, RotateKekError> {
        // Dropping the HTTP request must not cancel COMMIT or release its KEK
        // write lease before the corresponding in-memory key installation.
        let state = self.clone();
        let current_kek = KeyBytes::new(*current_kek.expose());
        let caller = caller.clone();
        tokio::spawn(async move {
            state
                .rotate_kek_owned(&current_kek, new_kek_id, new_kek, &caller)
                .await
        })
        .await
        .map_err(|_| RotateKekError::Internal)?
    }

    #[allow(clippy::too_many_lines)]
    async fn rotate_kek_owned(
        &self,
        current_kek: &KeyBytes,
        new_kek_id: String,
        new_kek: KeyBytes,
        caller: &CallerContext,
    ) -> Result<u64, RotateKekError> {
        Self::validate_kek_id(&new_kek_id).map_err(|_| RotateKekError::InvalidInput)?;

        let mut guard = self.lock_key.write().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(RotateKekError::Locked);
        }
        let Some(active) = guard.as_ref() else {
            return Err(RotateKekError::Locked);
        };
        if !constant_time_eq(active.kek.expose(), current_kek.expose()) {
            return Err(RotateKekError::InvalidCurrentKey);
        }
        // Fail closed on any inconsistent envelope before preparing replacements.
        self.verify_kek_against_existing_slots_with_id(Some(&active.kek_id), &active.kek)
            .await
            .map_err(|_| RotateKekError::Internal)?;

        let slots = self
            .vault_store
            .list_server_kek_slots(self.scope_id)
            .await
            .map_err(|_| RotateKekError::Internal)?;

        let mut updates = Vec::with_capacity(slots.len());
        for slot in &slots {
            let aad = ContextAad::key_slot(
                self.scope_id,
                slot.vault_id,
                SlotLayer::from_epoch_layer(slot.layer),
                slot.id,
                slot.key_id,
                u32::try_from(slot.epoch).map_err(|_| RotateKekError::Internal)?,
                slot.principal_kind,
                slot.principal_id,
                slot.recipient_key_id,
            )
            .map_err(|_| RotateKekError::Internal)?;

            let (_hdr, plaintext) = VgEnvelope::open(
                KeyMaterial::Symmetric(&active.kek),
                KeyKind::SymmetricKey,
                &OpenLimits::standard(),
                &aad,
                &slot.wrapped_key,
            )
            .map_err(|_| RotateKekError::Internal)?;

            let wrapped_dek =
                WrappedDekBody::decode(plaintext.expose()).map_err(|_| RotateKekError::Internal)?;

            let encoded = wrapped_dek.encode();
            let ext = HeaderExt {
                kek_id: Some(new_kek_id.clone()),
                dek_id: Some(slot.key_id),
                dek_epoch: Some(u32::try_from(slot.epoch).map_err(|_| RotateKekError::Internal)?),
                slot_id: Some(slot.id),
                ..HeaderExt::default()
            };
            let rewrapped = VgEnvelope::seal(
                &SealConfig::symmetric_default(),
                KeyMaterial::Symmetric(&new_kek),
                &ext,
                &aad,
                encoded.expose(),
            )
            .map_err(|_| RotateKekError::Internal)?;
            updates.push((slot.id, slot.row_version, rewrapped));
        }

        let now = floor_micros(Timestamp::now_utc()).map_err(|_| RotateKekError::Internal)?;
        let mut plan = vaelguard_store::ext::kek::KekRewrap {
            slots: updates,
            ..Default::default()
        };
        let mut wrapped = Vec::new();
        self.prepare_extension_rewrap(
            &active.kek,
            &active.kek_id,
            &new_kek,
            &new_kek_id,
            &mut plan,
            &mut wrapped,
            now,
        )
        .await?;
        let audit = VaultAuditInput {
            id: Id::now_v7(),
            scope_id: Some(self.scope_id),
            vault_id: None,
            actor_kind: caller.principal_kind,
            actor_id: Some(caller.user_id),
            token_id: caller.token_id,
            action: "system.rotate_kek".to_owned(),
            subject_kind: Some("server_kek".to_owned()),
            subject_id: None,
            outcome: AuditOutcome::Ok,
            ip: caller.ip.clone(),
            user_agent: caller.user_agent.clone(),
            detail_code: Some(format!("kek_id={new_kek_id}")),
            created_at: now,
        };

        let store = self.kek_store().map_err(|_| RotateKekError::Internal)?;
        let result = store
            .rewrap_all_server_kek_with_wrapped(
                self.scope_id,
                &new_kek_id,
                &plan,
                &wrapped,
                now,
                audit,
            )
            .await;
        let rotated = match result {
            Ok(count) => count,
            Err(KekRewrapError::CommitUncertain) => {
                // The database may have committed. Never allow another writer
                // to seal with the old key until persisted state is verified.
                guard.take();
                self.quorum.lock().await.reset();
                return Err(RotateKekError::Internal);
            }
            Err(KekRewrapError::Store(StoreError::Conflict | StoreError::PreconditionFailed)) => {
                return Err(RotateKekError::Conflict);
            }
            Err(KekRewrapError::Store(_)) => return Err(RotateKekError::Internal),
        };

        *guard = Some(ServerLockKey {
            kek_id: new_kek_id,
            kek: new_kek,
        });
        drop(guard);
        self.touch_activity();
        notify_security_event(
            &self.alert_handle,
            Severity::Warn,
            "vault.kek_rotated",
            "Server KEK rotated",
            &format!("Atomically re-wrapped {rotated} server KEK slots"),
        );
        Ok(rotated)
    }

    fn kek_store(&self) -> Result<vaelguard_store::PoolVaultStore, StoreError> {
        let dialect = SqlDialect::from_dbapi(self.ext.dialect).ok_or(StoreError::Unsupported)?;
        Ok(vaelguard_store::PoolVaultStore::new(
            vaelguard_store::PoolVaultSessionProvider::new(
                Arc::clone(&self.ext.pool),
                dialect,
                StoreFormat::RemoteServer,
            ),
        ))
    }

    fn wrapped_store(&self) -> vaelguard_store::ext::wrap::WrappedResponseStore {
        vaelguard_store::ext::wrap::WrappedResponseStore::new(
            Arc::clone(&self.ext.pool),
            self.ext.dialect,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn prepare_extension_rewrap(
        &self,
        old_key: &KeyBytes,
        old_id: &str,
        new_key: &KeyBytes,
        new_id: &str,
        plan: &mut vaelguard_store::ext::kek::KekRewrap,
        wrapped: &mut Vec<vaelguard_store::ext::kek::WrappedResponseRewrap>,
        now: Timestamp,
    ) -> Result<(), RotateKekError> {
        use vaelguard_store::ext::kek::CaKeyRewrap;
        use vaelguard_store::ext::pki::{PkiCa, SshCa};
        let mut after = None;
        loop {
            let rows = self
                .ext
                .pki()
                .list_page::<PkiCa>(self.scope_id, None, after, 100)
                .await
                .map_err(|_| RotateKekError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for ca in &rows {
                if ca.kek_id != old_id {
                    return Err(RotateKekError::Internal);
                }
                let key = vaelguard_pki::open_ca_key(
                    &ca.ca_key_cipher,
                    old_key,
                    self.scope_id,
                    ca.id,
                    "pki",
                )
                .map_err(|_| RotateKekError::Internal)?;
                plan.pki.push(CaKeyRewrap {
                    id: ca.id,
                    row_version: ca.row_version,
                    cipher: vaelguard_pki::seal_ca_key(
                        &key,
                        new_key,
                        self.scope_id,
                        ca.id,
                        "pki",
                        crate::pki_ssh_signer::fips_mode(),
                    )
                    .map_err(|_| RotateKekError::Internal)?,
                });
            }
            after = rows.last().map(|ca| ca.id);
        }
        after = None;
        loop {
            let rows = self
                .ext
                .pki()
                .list_page::<SshCa>(self.scope_id, None, after, 100)
                .await
                .map_err(|_| RotateKekError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for ca in &rows {
                if ca.kek_id != old_id {
                    return Err(RotateKekError::Internal);
                }
                let key = vaelguard_pki::open_ca_key(
                    &ca.ca_key_cipher,
                    old_key,
                    self.scope_id,
                    ca.id,
                    "ssh-ca",
                )
                .map_err(|_| RotateKekError::Internal)?;
                plan.ssh.push(CaKeyRewrap {
                    id: ca.id,
                    row_version: ca.row_version,
                    cipher: vaelguard_pki::seal_ca_key(
                        &key,
                        new_key,
                        self.scope_id,
                        ca.id,
                        "ssh-ca",
                        crate::pki_ssh_signer::fips_mode(),
                    )
                    .map_err(|_| RotateKekError::Internal)?,
                });
            }
            after = rows.last().map(|ca| ca.id);
        }
        after = None;
        loop {
            let rows = self
                .ext
                .remote_blobs()
                .list_live_page(self.scope_id, after)
                .await
                .map_err(|_| RotateKekError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                plan.kdbx.push(
                    crate::remote_kdbx::rewrap_blob(row, old_id, old_key, new_id, new_key)
                        .map_err(|_| RotateKekError::Internal)?,
                );
            }
            after = rows.last().map(|row| row.id);
        }
        let wrap_store = self.wrapped_store();
        let mut after = None;
        loop {
            let rows = wrap_store
                .list_active_page(self.scope_id, now, after, 100)
                .await
                .map_err(|_| RotateKekError::Internal)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                if row.kek_id != old_id {
                    return Err(RotateKekError::Internal);
                }
                let aad = ContextAad::wrapped_response(self.scope_id, row.id, row.row_version)
                    .map_err(|_| RotateKekError::Internal)?;
                let (_hdr, plaintext) = VgEnvelope::open(
                    KeyMaterial::Symmetric(old_key),
                    KeyKind::SymmetricKey,
                    &OpenLimits::standard(),
                    &aad,
                    &row.payload_cipher,
                )
                .map_err(|_| RotateKekError::Internal)?;
                let next = row
                    .row_version
                    .checked_add(1)
                    .ok_or(RotateKekError::Internal)?;
                let aad = ContextAad::wrapped_response(self.scope_id, row.id, next)
                    .map_err(|_| RotateKekError::Internal)?;
                let ext = HeaderExt {
                    kek_id: Some(new_id.to_owned()),
                    ..HeaderExt::default()
                };
                let cipher = VgEnvelope::seal(
                    &SealConfig::symmetric_default(),
                    KeyMaterial::Symmetric(new_key),
                    &ext,
                    &aad,
                    plaintext.expose(),
                )
                .map_err(|_| RotateKekError::Internal)?;
                wrapped.push(vaelguard_store::ext::kek::WrappedResponseRewrap {
                    id: row.id,
                    row_version: next,
                    payload_cipher: cipher,
                });
            }
            after = rows.last().map(|row| row.id);
        }
        Ok(())
    }

    /// Name of the session cookie (`neotales.session` or `__Host-neotales.session`).
    #[must_use]
    pub const fn session_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            "__Host-neotales.session"
        } else {
            "neotales.session"
        }
    }

    /// Name of the CSRF cookie (`neotales.csrf` or `__Host-neotales.csrf`).
    #[must_use]
    pub const fn csrf_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            "__Host-neotales.csrf"
        } else {
            "neotales.csrf"
        }
    }

    /// OIDC transaction cookie name.
    pub const fn oidc_tx_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            "__Host-neotales.oidc_tx"
        } else {
            "neotales.oidc_tx"
        }
    }

    /// Vaelspire browser session cookie name.
    pub const fn vaelspire_session_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            "__Host-neotales.vaelspire_session"
        } else {
            "neotales.vaelspire_session"
        }
    }

    /// Domain-separated keyed digest used for opaque browser cookies.
    pub fn vaelspire_cookie_digest(&self, domain: &str, token: &str) -> Vec<u8> {
        let (digest, _) = token_digest(self.digest_key.as_bytes(), domain, token);
        digest.to_vec()
    }
}

/// Decode 64 hexadecimal characters into a zeroizing [`KeyBytes`].
#[must_use]
pub fn decode_key_hex(value: &str) -> Option<KeyBytes> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (pair, slot) in bytes.as_chunks::<2>().0.iter().zip(key.iter_mut()) {
        let pair = std::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(KeyBytes::from_zeroizing(key))
}
