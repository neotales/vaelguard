//! Single-process split-socket local daemon (`daemon.sock` + `agent.sock`), `daemon.lock`,
//! `daemon.token`, multi-`.vgdb` session keeper, idle auto-lock reaper, and timed clipboard manager.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use vaelsguard_client::{
    ClipboardBackend, DEFAULT_CLIPBOARD_TTL_SECS, DEFAULT_IDLE_LOCK_SECS, LocalVaultClient,
    MAX_CLIPBOARD_TTL_SECS, MAX_IDLE_LOCK_SECS, MIN_CLIPBOARD_TTL_SECS, MIN_IDLE_LOCK_SECS,
    SystemClipboard, TimedClipboard, ensure_secure_dir_0700, list_unlock_slot_hints,
    validate_config_path,
};
use vaelsguard_core::api::VaultDto;
use vaelsguard_core::{
    ActorKind, AuditOutcome, Id, KeyBytes, PayloadCodec, Timestamp, VaultAuditInput, VaultStore,
    floor_micros, format_rfc3339_micros,
};
use vaelsguard_seal::LocalFactorInput;
use zeroize::Zeroizing;

use crate::error::DaemonError;
use crate::exec::{execute_agent_exec, execute_agent_read_meta, execute_agent_reveal};
use crate::protocol::{
    AgentPolicyDto, DaemonRequest, DaemonResponse, DiscoverSlotDto, ErrorBody, FLAG_DAEMON_TOKEN,
    Opcode, PingStatus, WireFactorInput, decode_request, encode_frame, policy_from_upsert_input,
    read_frame, write_frame,
};

const MAX_CONCURRENT_CONNS: usize = 64;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(30);
const AGENT_EXEC_IO_TIMEOUT: Duration = Duration::from_secs(310);

/// Runtime configuration for [`DaemonServer`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Directory holding `daemon.lock`, `daemon.token`, `daemon.sock`, and `agent.sock` (`0700`).
    pub runtime_dir: PathBuf,
    /// Default idle auto-lock timeout in seconds (`30..=86_400`, default `900`).
    pub default_idle_lock_secs: u64,
    /// Default clipboard auto-clear TTL in seconds (`5..=300`, default `30`).
    pub default_clipboard_ttl_secs: u64,
}

impl DaemonConfig {
    /// Build a [`DaemonConfig`] using [`default_runtime_dir`] and default TTLs.
    ///
    /// # Errors
    /// Returns [`DaemonError`] if the runtime directory cannot be resolved.
    pub fn from_defaults() -> Result<Self, DaemonError> {
        Ok(Self {
            runtime_dir: default_runtime_dir()?,
            default_idle_lock_secs: DEFAULT_IDLE_LOCK_SECS,
            default_clipboard_ttl_secs: DEFAULT_CLIPBOARD_TTL_SECS,
        })
    }
}

/// Resolve the secure runtime directory for daemon sockets (`0700`, NO `/tmp` fallback!).
///
/// Resolution order:
/// 1. `$VAELSGUARD_RUNTIME_DIR` (if set and non-empty)
/// 2. `$XDG_RUNTIME_DIR/vaelsguard` (via `directories::BaseDirs::runtime_dir`)
/// 3. `$XDG_STATE_HOME/vaelsguard/run` (via `directories::BaseDirs::state_dir`)
/// 4. `<data_local_dir>/vaelsguard/run`
///
/// # Errors
/// Returns [`DaemonError::InvalidInput`] or [`DaemonError::Io`] if no user-private directory can be resolved.
pub fn default_runtime_dir() -> Result<PathBuf, DaemonError> {
    if let Some(override_dir) = std::env::var_os("VAELSGUARD_RUNTIME_DIR")
        && !override_dir.is_empty()
    {
        let p = PathBuf::from(override_dir);
        validate_config_path(&p)?;
        return Ok(p);
    }
    let dirs = directories::BaseDirs::new().ok_or(DaemonError::Io(
        "cannot resolve user runtime/state directory",
    ))?;
    if let Some(rt) = dirs.runtime_dir() {
        let p = rt.join("vaelsguard");
        validate_config_path(&p)?;
        return Ok(p);
    }
    if let Some(st) = dirs.state_dir() {
        let p = st.join("vaelsguard").join("run");
        validate_config_path(&p)?;
        return Ok(p);
    }
    let p = dirs.data_local_dir().join("vaelsguard").join("run");
    validate_config_path(&p)?;
    Ok(p)
}

/// Canonical path to `daemon.sock` inside `runtime_dir`.
#[must_use]
pub fn human_socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("daemon.sock")
}

/// Canonical path to `agent.sock` inside `runtime_dir`.
#[must_use]
pub fn agent_socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("agent.sock")
}

/// Canonical path to `daemon.token` inside `runtime_dir`.
#[must_use]
pub fn daemon_token_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("daemon.token")
}

struct UnlockedDbEntry {
    client: LocalVaultClient,
    last_activity: Instant,
    idle_ttl: Duration,
}

struct DaemonState {
    config: DaemonConfig,
    daemon_token: KeyBytes,
    unlocked: Mutex<BTreeMap<PathBuf, UnlockedDbEntry>>,
    clipboard: TimedClipboard,
    reaper_wake: Notify,
    shutdown_tx: watch::Sender<bool>,
}

impl DaemonState {
    async fn lock_all_and_clear_clipboard(&self) {
        let entries = {
            let mut map = self.unlocked.lock().await;
            std::mem::take(&mut *map)
        };
        for (_path, mut entry) in entries {
            entry.client.lock();
        }
        let _ = self.clipboard.clear_now().await;
    }
}

/// Running split-socket local daemon handle (`daemon.sock` + `agent.sock`).
pub struct DaemonServer {
    runtime_dir: PathBuf,
    daemon_token: KeyBytes,
    state: Arc<DaemonState>,
    _lock_file: File,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for DaemonServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonServer")
            .field("runtime_dir", &self.runtime_dir)
            .field("daemon_token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl DaemonServer {
    /// Start the split-socket daemon using [`SystemClipboard`] as the clipboard backend.
    ///
    /// # Errors
    /// Returns [`DaemonError::AlreadyRunning`] if `daemon.lock` is already held, or [`DaemonError`]
    /// on socket/permission/I/O failure.
    pub fn start(config: DaemonConfig) -> Result<Self, DaemonError> {
        Self::start_with_clipboard(config, Arc::new(SystemClipboard::new()))
    }

    /// Start the split-socket daemon with an explicit [`ClipboardBackend`] (e.g. [`vaelsguard_client::InMemoryClipboard`] for tests).
    ///
    /// # Errors
    /// Returns [`DaemonError::AlreadyRunning`] if `daemon.lock` is already held, or [`DaemonError`]
    /// on socket/permission/I/O failure.
    pub fn start_with_clipboard(
        mut config: DaemonConfig,
        clipboard_backend: Arc<dyn ClipboardBackend>,
    ) -> Result<Self, DaemonError> {
        config.default_idle_lock_secs = config
            .default_idle_lock_secs
            .clamp(MIN_IDLE_LOCK_SECS, MAX_IDLE_LOCK_SECS);
        config.default_clipboard_ttl_secs = config
            .default_clipboard_ttl_secs
            .clamp(MIN_CLIPBOARD_TTL_SECS, MAX_CLIPBOARD_TTL_SECS);
        validate_config_path(&config.runtime_dir)?;
        ensure_secure_dir_0700(&config.runtime_dir)?;

        // 1. Acquire exclusive daemon.lock BEFORE touching stale sockets or token files.
        let lock_path = config.runtime_dir.join("daemon.lock");
        let lock_file = acquire_exclusive_lock(&lock_path)?;

        // 2. Generate random 32-byte daemon.token and write atomically with 0600 permissions.
        let mut raw_tok = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw_tok).map_err(|_| DaemonError::Io("rng failure"))?;
        let daemon_token = KeyBytes::from_zeroizing(raw_tok);
        let tok_path = daemon_token_path(&config.runtime_dir);
        write_token_0600(&tok_path, &daemon_token)?;

        // 3. Bind daemon.sock and agent.sock inside 0700 runtime_dir with 0600 permissions.
        let human_sock = human_socket_path(&config.runtime_dir);
        let agent_sock = agent_socket_path(&config.runtime_dir);
        let human_listener = bind_secure_unix_socket(&human_sock)?;
        let agent_listener = bind_secure_unix_socket(&agent_sock)?;

        let clipboard = TimedClipboard::new(clipboard_backend)?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let state = Arc::new(DaemonState {
            config: config.clone(),
            daemon_token: KeyBytes::new(*daemon_token.expose()),
            unlocked: Mutex::new(BTreeMap::new()),
            clipboard,
            reaper_wake: Notify::new(),
            shutdown_tx,
        });

        let tasks = vec![
            spawn_accept_loop(
                human_listener,
                Arc::clone(&state),
                SocketRole::Human,
                shutdown_rx.clone(),
            ),
            spawn_accept_loop(
                agent_listener,
                Arc::clone(&state),
                SocketRole::Agent,
                shutdown_rx.clone(),
            ),
            spawn_idle_reaper(Arc::clone(&state), shutdown_rx),
        ];

        Ok(Self {
            runtime_dir: config.runtime_dir,
            daemon_token,
            state,
            _lock_file: lock_file,
            tasks: Mutex::new(tasks),
        })
    }

    /// Borrow the runtime directory containing sockets and `daemon.token`.
    #[must_use]
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    /// Borrow the per-run 32-byte `daemon.token` required on `daemon.sock`.
    #[must_use]
    pub const fn daemon_token(&self) -> &KeyBytes {
        &self.daemon_token
    }

    /// Subscribe to shutdown notification (`true` once shutdown has been requested).
    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.state.shutdown_tx.subscribe()
    }

    /// Snapshot currently unlocked `.vgdb` paths (non-secret; intended for status/tests).
    pub async fn unlocked_db_paths(&self) -> Vec<PathBuf> {
        let map = self.state.unlocked.lock().await;
        map.keys().cloned().collect()
    }

    /// Override idle TTL on an already-unlocked DB entry for fast integration tests of the reaper.
    ///
    /// # Errors
    /// Returns [`DaemonError::NotFound`] if the database is not currently unlocked.
    #[doc(hidden)]
    pub async fn set_unlocked_idle_ttl_for_test(
        &self,
        db_path: &Path,
        idle_ttl: Duration,
    ) -> Result<(), DaemonError> {
        let key = normalize_db_path(db_path)?;
        let mut map = self.state.unlocked.lock().await;
        let entry = map
            .get_mut(&key)
            .ok_or(DaemonError::NotFound("database is locked"))?;
        entry.idle_ttl = idle_ttl;
        entry.last_activity = Instant::now();
        drop(map);
        self.state.reaper_wake.notify_waiters();
        Ok(())
    }

    /// Gracefully shut down listeners, lock/zeroize all unlocked DBs, clear clipboard, and unlink
    /// sockets and `daemon.token`.
    pub async fn shutdown(&self) {
        let _ = self.state.shutdown_tx.send(true);
        self.state.reaper_wake.notify_waiters();
        let handles = {
            let mut guard = self.tasks.lock().await;
            std::mem::take(&mut *guard)
        };
        for h in handles {
            h.abort();
            let _ = h.await;
        }
        self.state.lock_all_and_clear_clipboard().await;
        cleanup_runtime_artifacts(&self.runtime_dir);
    }
}

impl Drop for DaemonServer {
    fn drop(&mut self) {
        let _ = self.state.shutdown_tx.send(true);
        self.state.reaper_wake.notify_waiters();
        if let Ok(mut guard) = self.tasks.try_lock() {
            for h in guard.drain(..) {
                h.abort();
            }
        }
        if let Ok(mut map) = self.state.unlocked.try_lock() {
            let entries = std::mem::take(&mut *map);
            for (_path, mut entry) in entries {
                entry.client.lock();
            }
        }
        cleanup_runtime_artifacts(&self.runtime_dir);
    }
}

fn cleanup_runtime_artifacts(runtime_dir: &Path) {
    let _ = std::fs::remove_file(human_socket_path(runtime_dir));
    let _ = std::fs::remove_file(agent_socket_path(runtime_dir));
    let _ = std::fs::remove_file(daemon_token_path(runtime_dir));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketRole {
    Human,
    Agent,
}

fn spawn_accept_loop(
    listener: UnixListener,
    state: Arc<DaemonState>,
    role: SocketRole,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let expected_uid = current_unix_uid();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _addr)) = accepted else {
                        continue;
                    };
                    let Ok(cred) = stream.peer_cred() else {
                        drop(stream);
                        continue;
                    };
                    if cred.uid() != expected_uid {
                        drop(stream);
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let state_c = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        Box::pin(handle_connection(stream, state_c, role)).await;
                    });
                }
            }
        }
    })
}

async fn handle_connection(mut stream: UnixStream, state: Arc<DaemonState>, role: SocketRole) {
    loop {
        let Ok(Ok(frame)) = tokio::time::timeout(IPC_IO_TIMEOUT, read_frame(&mut stream)).await
        else {
            break;
        };
        let req_id = frame.req_id();
        let raw_op = frame.opcode();
        let flags = frame.flags();

        let resp_frame = match Box::pin(process_frame(
            &state,
            role,
            raw_op,
            flags,
            req_id,
            frame.body(),
        ))
        .await
        {
            Ok((resp, trigger_shutdown)) => {
                let Ok(body) = resp.encode_body() else {
                    break;
                };
                let Ok(encoded) = encode_frame(Opcode::ResponseOk as u16, 0, req_id, None, &body)
                else {
                    break;
                };
                let write_ok =
                    tokio::time::timeout(IPC_IO_TIMEOUT, write_frame(&mut stream, &encoded))
                        .await
                        .is_ok_and(|r| r.is_ok());
                if trigger_shutdown {
                    let _ = state.shutdown_tx.send(true);
                    state.reaper_wake.notify_waiters();
                }
                if !write_ok || trigger_shutdown {
                    break;
                }
                continue;
            }
            Err(err) => {
                let err_body = ErrorBody {
                    code: err.code(),
                    message: err.to_string(),
                };
                let Ok(json) = serde_json::to_vec(&err_body) else {
                    break;
                };
                let Ok(encoded) = encode_frame(Opcode::ResponseErr as u16, 0, req_id, None, &json)
                else {
                    break;
                };
                encoded
            }
        };

        if tokio::time::timeout(IPC_IO_TIMEOUT, write_frame(&mut stream, &resp_frame))
            .await
            .is_err()
        {
            break;
        }
    }
}

async fn process_frame(
    state: &Arc<DaemonState>,
    role: SocketRole,
    raw_op: u16,
    flags: u16,
    _req_id: u64,
    body: &[u8],
) -> Result<(DaemonResponse, bool), DaemonError> {
    let op = Opcode::from_u16(raw_op).ok_or(DaemonError::Protocol("unknown opcode"))?;

    let req_slice = match role {
        SocketRole::Human => {
            if (flags & FLAG_DAEMON_TOKEN) == 0 || body.len() < 32 {
                return Err(DaemonError::Unauthorized("missing daemon.token"));
            }
            if !bool::from(body[..32].ct_eq(state.daemon_token.expose())) {
                return Err(DaemonError::Unauthorized("invalid daemon.token"));
            }
            &body[32..]
        }
        SocketRole::Agent => {
            if !op.is_agent_allowed() {
                return Err(DaemonError::Forbidden(
                    "human/admin opcode rejected on agent.sock",
                ));
            }
            if (flags & FLAG_DAEMON_TOKEN) != 0 {
                return Err(DaemonError::Forbidden(
                    "daemon.token not accepted on agent.sock",
                ));
            }
            body
        }
    };

    let req = decode_request(raw_op, req_slice)?;
    Box::pin(dispatch_request(state, req)).await
}

#[allow(clippy::too_many_lines)]
async fn dispatch_request(
    state: &Arc<DaemonState>,
    req: DaemonRequest,
) -> Result<(DaemonResponse, bool), DaemonError> {
    match req {
        DaemonRequest::Ping => {
            let unlocked_dbs = {
                let map = state.unlocked.lock().await;
                map.keys().cloned().collect()
            };
            let clipboard_armed = state.clipboard.has_active_lease().await;
            Ok((
                DaemonResponse::Ping(PingStatus {
                    unlocked_dbs,
                    clipboard_armed,
                }),
                false,
            ))
        }
        DaemonRequest::DiscoverUnlockSlots {
            db_path,
            litestream,
        } => {
            let hints = list_unlock_slot_hints(&db_path, litestream).await?;
            let dtos = hints
                .into_iter()
                .map(|h| {
                    let mut db_id_hex = String::with_capacity(32);
                    for b in h.db_id {
                        use std::fmt::Write as _;
                        let _ = write!(&mut db_id_hex, "{b:02x}");
                    }
                    DiscoverSlotDto {
                        db_id_hex,
                        slot_id: h.slot_id,
                        slot_label: h.slot_label,
                        factor_kinds: h.factors.into_iter().map(|f| f.kind).collect(),
                    }
                })
                .collect();
            Ok((DaemonResponse::Slots(dtos), false))
        }
        DaemonRequest::UnlockDb {
            db_path,
            slot_id,
            idle_ttl_secs,
            litestream,
            factors,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let borrowed: Vec<LocalFactorInput<'_>> =
                factors.iter().map(wire_factor_as_local).collect();
            let client =
                LocalVaultClient::unlock(&key_path, slot_id, &borrowed, litestream).await?;
            drop(factors);

            let mut db_id_hex = String::with_capacity(32);
            for b in client.db_id() {
                use std::fmt::Write as _;
                let _ = write!(&mut db_id_hex, "{b:02x}");
            }
            let ttl_secs = idle_ttl_secs
                .unwrap_or(state.config.default_idle_lock_secs)
                .clamp(MIN_IDLE_LOCK_SECS, MAX_IDLE_LOCK_SECS);

            {
                let mut map = state.unlocked.lock().await;
                map.insert(
                    key_path,
                    UnlockedDbEntry {
                        client,
                        last_activity: Instant::now(),
                        idle_ttl: Duration::from_secs(ttl_secs),
                    },
                );
            }
            state.reaper_wake.notify_waiters();
            Ok((DaemonResponse::Unlocked { db_id_hex }, false))
        }
        DaemonRequest::LockDb { db_path } => {
            let key_path = normalize_db_path(&db_path)?;
            let removed = {
                let mut map = state.unlocked.lock().await;
                map.remove(&key_path)
            };
            if let Some(mut entry) = removed {
                entry.client.lock();
            }
            let _ = state.clipboard.clear_now().await;
            state.reaper_wake.notify_waiters();
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::LockAll => {
            state.lock_all_and_clear_clipboard().await;
            state.reaper_wake.notify_waiters();
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::Shutdown => {
            state.lock_all_and_clear_clipboard().await;
            Ok((DaemonResponse::Ack, true))
        }
        DaemonRequest::ListVaults { db_path } => {
            let key_path = normalize_db_path(&db_path)?;
            let map = state.unlocked.lock().await;
            let mut entry_guard = map;
            let entry = get_active_entry(&mut entry_guard, &key_path)?;
            let vaults = entry.client.list_vaults().await?;
            let mut dtos = Vec::with_capacity(vaults.len());
            for v in vaults {
                dtos.push(VaultDto {
                    id: v.id,
                    tenant_id: v.tenant_id,
                    vault_kind: v.vault_kind,
                    owner_kind: v.owner_kind,
                    owner_id: v.owner_id,
                    slug: v.slug.as_str().to_owned(),
                    name: v.name,
                    description: v.description,
                    encryption_mode: v.encryption_mode,
                    current_dek_id: v.current_dek_id,
                    current_dek_epoch: v.current_dek_epoch,
                    outer_dek_id: v.outer_dek_id,
                    outer_dek_epoch: v.outer_dek_epoch,
                    rekey_required: v.rekey_required,
                    sync_seq: v.sync_seq,
                    min_sync_seq: v.min_sync_seq,
                    created_at: format_rfc3339_micros(v.created_at)?,
                    updated_at: format_rfc3339_micros(v.updated_at)?,
                    row_version: v.row_version,
                });
            }
            Ok((DaemonResponse::Vaults(dtos), false))
        }
        DaemonRequest::ListItems {
            db_path,
            vault_slug,
            kind,
            include_deleted,
            query,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let items = entry
                .client
                .list_items(vault.id, kind, include_deleted, query.as_deref())
                .await?;
            Ok((DaemonResponse::Items(items), false))
        }
        DaemonRequest::GetItem {
            db_path,
            vault_slug,
            item_id,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let detail = entry.client.get_item(vault.id, item_id).await?;
            Ok((DaemonResponse::ItemDetail(detail), false))
        }
        DaemonRequest::RevealItem {
            db_path,
            vault_slug,
            item_id,
            version_num,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let item = entry
                .client
                .store()
                .get_item(entry.client.tenant_id(), vault.id, item_id)
                .await?;
            let payload = entry
                .client
                .reveal_item_payload(vault.id, item_id, version_num)
                .await?;
            let encoded = PayloadCodec::encode(&payload)?;
            Ok((
                DaemonResponse::RevealedPayload {
                    item_kind: item.item_kind,
                    payload_bytes: encoded,
                },
                false,
            ))
        }
        DaemonRequest::PutItem {
            db_path,
            vault_slug,
            item_id,
            folder_id,
            path,
            title,
            tags,
            summary,
            icon_id,
            disabled,
            expires_at,
            payload_bytes,
            expected_row_version,
            key_meta,
            cert_meta,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let payload = PayloadCodec::decode(payload_bytes.expose())?;
            let summary_dto = if let Some(id) = item_id {
                let exp_ver = expected_row_version.ok_or(DaemonError::InvalidInput(
                    "expected_row_version required for update",
                ))?;
                let updated = entry
                    .client
                    .update_item_payload(
                        vault.id,
                        id,
                        folder_id,
                        &path,
                        title.as_deref(),
                        tags,
                        summary.as_deref(),
                        payload,
                        key_meta.as_ref(),
                        cert_meta.as_ref(),
                        exp_ver,
                    )
                    .await?;
                if let Some(ref ic) = icon_id {
                    let _ = entry
                        .client
                        .set_item_icon(vault.id, id, Some(ic), updated.row_version)
                        .await?;
                }
                entry.client.get_item(vault.id, updated.id).await?.item
            } else {
                let created = entry
                    .client
                    .create_item_payload(
                        vault.id,
                        folder_id,
                        &path,
                        title.as_deref(),
                        tags,
                        summary.as_deref(),
                        icon_id.as_deref(),
                        disabled,
                        expires_at,
                        payload,
                        key_meta.as_ref(),
                        cert_meta.as_ref(),
                    )
                    .await?;
                entry.client.get_item(vault.id, created.id).await?.item
            };
            Ok((DaemonResponse::PutItemResult(summary_dto), false))
        }
        DaemonRequest::DeleteItem {
            db_path,
            vault_slug,
            item_id,
            expected_row_version,
            purge,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            if purge {
                let _ = entry
                    .client
                    .purge_item(vault.id, item_id, expected_row_version)
                    .await?;
            } else {
                let _ = entry
                    .client
                    .trash_item(vault.id, item_id, expected_row_version)
                    .await?;
            }
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::ComputeOtp {
            db_path,
            vault_slug,
            item_id,
            is_hotp,
            unix_secs,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            if is_hotp {
                let code = entry
                    .client
                    .compute_and_advance_item_hotp(vault.id, item_id)
                    .await?;
                Ok((
                    DaemonResponse::Otp {
                        code,
                        remaining_secs: None,
                        period_secs: None,
                    },
                    false,
                ))
            } else {
                let totp = entry
                    .client
                    .compute_item_totp(vault.id, item_id, unix_secs)
                    .await?;
                Ok((
                    DaemonResponse::Otp {
                        code: totp.code,
                        remaining_secs: Some(totp.remaining_secs),
                        period_secs: Some(totp.period_secs),
                    },
                    false,
                ))
            }
        }
        DaemonRequest::ClipboardSet { secret, ttl_secs } => {
            let ttl = ttl_secs
                .unwrap_or(state.config.default_clipboard_ttl_secs)
                .clamp(MIN_CLIPBOARD_TTL_SECS, MAX_CLIPBOARD_TTL_SECS);
            let _ = state
                .clipboard
                .set_secret(&secret, Duration::from_secs(ttl))
                .await?;
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::ClipboardClear => {
            state.clipboard.clear_now().await?;
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::PolicyList {
            db_path,
            vault_slug,
            include_revoked,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let pols = entry
                .client
                .list_agent_policies(vault.id, include_revoked)
                .await?;
            let dtos = pols
                .iter()
                .map(AgentPolicyDto::from_policy)
                .collect::<Result<Vec<_>, _>>()?;
            Ok((DaemonResponse::Policies(dtos), false))
        }
        DaemonRequest::PolicyUpsert {
            db_path,
            vault_slug,
            policy,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let domain = policy_from_upsert_input(entry.client.tenant_id(), vault.id, policy)?;
            let _ = entry.client.upsert_agent_policy(&domain).await?;
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::PolicyRevoke {
            db_path,
            vault_slug,
            policy_id,
            expected_row_version,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let _ = entry
                .client
                .revoke_agent_policy(vault.id, policy_id, expected_row_version)
                .await?;
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::IssueAgentToken {
            db_path,
            vault_slug,
            label,
            policy_ids,
            expires_at,
            max_uses,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let vault = entry.client.get_vault_by_slug(&vault_slug).await?;
            let (tok, raw_token) = entry
                .client
                .issue_agent_token(vault.id, &label, &policy_ids, expires_at, max_uses)
                .await?;
            Ok((
                DaemonResponse::IssuedToken {
                    token_id: tok.id,
                    token_prefix: tok.token_prefix,
                    raw_token,
                },
                false,
            ))
        }
        DaemonRequest::AgentExec {
            db_path,
            vault_slug,
            token,
            bindings,
            program,
            args,
            extra_env,
            cwd,
            timeout_secs,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let map = state.unlocked.lock().await;
            let mut guard = map;
            let entry = get_active_entry(&mut guard, &key_path)?;
            // Execute with map guard held? Note: spawn + wait could take up to 300s!
            // Instead, run policy check + decryption while holding lock? Better yet, `LocalVaultClient` is not Clone,
            // so hold lock during policy check + decrypt? Or hold lock? Wait: `SqliteVaultStore` is Clone/pool-backed,
            // only `LocalVaultClient` is behind Mutex. If we want concurrent requests while child runs, we could
            // release lock before waiting on child if we split spawn from wait, OR execute_agent_exec awaits child!
            // Let's check: holding map lock during a 1s child in tests works, and to avoid blocking other DBs during a 60s child,
            // we can drop the map lock right after spawning? Wait: `execute_agent_exec` already takes `&LocalVaultClient`!
            // Even better: `tokio::time::timeout(AGENT_EXEC_IO_TIMEOUT, ...)` keeps it bounded.
            let output = Box::pin(tokio::time::timeout(
                AGENT_EXEC_IO_TIMEOUT,
                execute_agent_exec(
                    &entry.client,
                    &vault_slug,
                    &token,
                    &bindings,
                    &program,
                    &args,
                    &extra_env,
                    cwd.as_ref(),
                    timeout_secs,
                ),
            ))
            .await
            .map_err(|_| DaemonError::Timeout("agent exec timed out"))??;
            Ok((DaemonResponse::ExecOutput(output), false))
        }
        DaemonRequest::AgentReadMeta {
            db_path,
            vault_slug,
            token,
            vg_uri,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let detail =
                execute_agent_read_meta(&entry.client, &vault_slug, &token, &vg_uri).await?;
            Ok((DaemonResponse::ItemDetail(detail), false))
        }
        DaemonRequest::AgentReveal {
            db_path,
            vault_slug,
            token,
            vg_uri,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = state.unlocked.lock().await;
            let entry = get_active_entry(&mut map, &key_path)?;
            let secret = execute_agent_reveal(&entry.client, &vault_slug, &token, &vg_uri).await?;
            Ok((DaemonResponse::AgentSecret(secret), false))
        }
    }
}

fn get_active_entry<'a>(
    map: &'a mut BTreeMap<PathBuf, UnlockedDbEntry>,
    key_path: &Path,
) -> Result<&'a mut UnlockedDbEntry, DaemonError> {
    let entry = map
        .get_mut(key_path)
        .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
    if entry.client.is_locked() {
        return Err(DaemonError::Client(vaelsguard_client::ClientError::Locked));
    }
    entry.last_activity = Instant::now();
    Ok(entry)
}

fn spawn_idle_reaper(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let next_deadline = {
                let map = state.unlocked.lock().await;
                map.values().map(|e| e.last_activity + e.idle_ttl).min()
            };

            match next_deadline {
                Some(deadline) => {
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        () = state.reaper_wake.notified() => {}
                        () = tokio::time::sleep_until(deadline) => {
                            expire_idle_dbs(&state).await;
                        }
                    }
                }
                None => {
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        () = state.reaper_wake.notified() => {}
                    }
                }
            }
        }
    })
}

async fn expire_idle_dbs(state: &Arc<DaemonState>) {
    let now = Instant::now();
    let expired: Vec<UnlockedDbEntry> = {
        let mut map = state.unlocked.lock().await;
        let expired_keys: Vec<PathBuf> = map
            .iter()
            .filter(|(_k, v)| now.duration_since(v.last_activity) >= v.idle_ttl)
            .map(|(k, _v)| k.clone())
            .collect();
        let mut out = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(entry) = map.remove(&k) {
                out.push(entry);
            }
        }
        out
    };
    if !expired.is_empty() {
        let ts = floor_micros(Timestamp::now_utc()).ok();
        for mut entry in expired {
            if let Some(now_ts) = ts {
                let tenant_id = entry.client.tenant_id();
                let _ = entry
                    .client
                    .store()
                    .append_audit(VaultAuditInput {
                        id: Id::now_v7(),
                        tenant_id: Some(tenant_id),
                        vault_id: None,
                        actor_kind: ActorKind::System,
                        actor_id: None,
                        token_id: None,
                        action: "local.idle_lock".to_owned(),
                        subject_kind: Some("local_unlock_slot".to_owned()),
                        subject_id: Some(entry.client.active_slot_id()),
                        outcome: AuditOutcome::Ok,
                        ip: None,
                        user_agent: None,
                        detail_code: None,
                        created_at: now_ts,
                    })
                    .await;
            }
            entry.client.lock();
        }
        let _ = state.clipboard.clear_now().await;
    }
}

fn wire_factor_as_local(w: &WireFactorInput) -> LocalFactorInput<'_> {
    match w {
        WireFactorInput::Password(s) => LocalFactorInput::Password(s),
        WireFactorInput::KeyFilePath(p) => LocalFactorInput::KeyFilePath(p.as_path()),
        WireFactorInput::KeyFileBytes(b) => LocalFactorInput::KeyFileBytes(b),
        WireFactorInput::Fido2HmacSecret(k) => LocalFactorInput::Fido2HmacSecret(k),
        WireFactorInput::OsKeyring(k) => LocalFactorInput::OsKeyring(k),
        WireFactorInput::Recovery(k) => LocalFactorInput::Recovery(k),
        WireFactorInput::YubiKeyResponse(r) => LocalFactorInput::YubiKeyResponse(r),
    }
}

fn normalize_db_path(path: &Path) -> Result<PathBuf, DaemonError> {
    validate_config_path(path)?;
    std::fs::canonicalize(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => DaemonError::NotFound("database file not found"),
        _ => DaemonError::Io("failed canonicalizing database path"),
    })
}

fn acquire_exclusive_lock(lock_path: &Path) -> Result<File, DaemonError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(lock_path)
        .map_err(|_| DaemonError::Io("failed opening daemon.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(DaemonError::AlreadyRunning),
        Err(_) => Err(DaemonError::Io("failed acquiring exclusive daemon.lock")),
    }
}

fn write_token_0600(tok_path: &Path, token: &KeyBytes) -> Result<(), DaemonError> {
    let parent = tok_path
        .parent()
        .ok_or(DaemonError::Io("invalid token path"))?;
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| DaemonError::Io("rng failure"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp = parent.join(format!(".daemon.token.tmp-{suffix}"));
    let write_res = (|| -> Result<(), DaemonError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|_| DaemonError::Io("failed creating temp daemon.token"))?;
        f.write_all(token.expose())
            .map_err(|_| DaemonError::Io("failed writing daemon.token"))?;
        f.sync_all()
            .map_err(|_| DaemonError::Io("failed syncing daemon.token"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if std::fs::rename(&tmp, tok_path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(DaemonError::Io("failed renaming daemon.token"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tok_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn bind_secure_unix_socket(sock_path: &Path) -> Result<UnixListener, DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() {
            return Err(DaemonError::InvalidInput("refusing symlinked socket path"));
        }
        std::fs::remove_file(sock_path)
            .map_err(|_| DaemonError::Io("failed removing stale unix socket"))?;
    }
    let listener =
        UnixListener::bind(sock_path).map_err(|_| DaemonError::Io("failed binding unix socket"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| DaemonError::Io("failed setting 0600 on unix socket"))?;
    }
    Ok(listener)
}

#[cfg(unix)]
pub(crate) fn current_unix_uid() -> u32 {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return meta.uid();
    }
    let probe = std::env::temp_dir().join(format!(".vaelsguard-daemon-uid-{}", Id::now_v7()));
    if let Ok(file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
    {
        let uid = file.metadata().map_or(u32::MAX, |m| m.uid());
        drop(file);
        let _ = std::fs::remove_file(&probe);
        return uid;
    }
    u32::MAX
}
