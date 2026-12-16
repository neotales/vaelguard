//! Single-process split-socket local daemon (`daemon.sock` + `agent.sock`), `daemon.lock`,
//! `daemon.token`, multi-`.vgdb` session keeper, idle auto-lock reaper, and timed clipboard manager.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use subtle::ConstantTimeEq;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use vaelguard_client::{
    ClipboardBackend, ClipboardDigestMode, DEFAULT_CLIPBOARD_TTL_SECS, DEFAULT_IDLE_LOCK_SECS,
    LocalVaultClient, MAX_CLIPBOARD_TTL_SECS, MAX_IDLE_LOCK_SECS, MIN_CLIPBOARD_TTL_SECS,
    MIN_IDLE_LOCK_SECS, RemoteClient, SystemClipboard, TimedClipboard, ensure_secure_dir_0700,
    list_unlock_slot_hints_with_options, validate_config_path,
};
use vaelguard_core::api::{
    AttachmentMetaDto, Base64Bytes, SecretDetailDto, SecretFieldDto, SecretSummaryDto,
    SecretTagDto, SshSignRequestDto, VaultDto,
};
use vaelguard_core::{
    EncryptionMode, FieldStorage, Id, KeyBytes, Vault, VaultSecret, format_rfc3339_micros,
};
use vaelguard_seal::LocalFactorInput;
use zeroize::Zeroizing;

use crate::error::DaemonError;
use crate::exec::{
    execute_agent_read_meta, execute_agent_reveal, prepare_agent_exec, spawn_and_wait_agent_exec,
};
use crate::protocol::{
    AgentPolicyDto, DaemonRequest, DaemonResponse, DiscoverSlotDto, ErrorBody, FLAG_DAEMON_TOKEN,
    FactorHintDto, Opcode, PingStatus, SshAgentRemoteSessionDto, SshAgentStatus, UnlockedDbDto,
    WireFactorInput, decode_request, encode_frame, policy_from_upsert_input, read_frame,
    write_frame,
};
use crate::ssh_agent::{
    MAX_SSH_AGENT_IDENTITIES, SshAgentIdentityEntry, SshAgentRequest, SshAgentResponse,
    decode_ssh_agent_request, read_ssh_agent_frame, write_ssh_agent_frame,
};

const MAX_CONCURRENT_CONNS: usize = 64;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(30);
const AGENT_EXEC_IO_TIMEOUT: Duration = Duration::from_secs(310);

/// Default ssh-agent lease TTL in seconds (15 minutes).
pub const DEFAULT_SSH_AGENT_LEASE_TTL_SECS: u64 = 900;
/// Maximum ssh-agent lease TTL in seconds (24 hours).
pub const MAX_SSH_AGENT_LEASE_TTL_SECS: u64 = 86_400;

/// Runtime configuration for [`DaemonServer`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Directory holding `daemon.lock`, `daemon.token`, `daemon.sock`, and `agent.sock` (`0700`).
    pub runtime_dir: PathBuf,
    /// Default idle auto-lock timeout in seconds (`30..=86_400`, default `900`).
    pub default_idle_lock_secs: u64,
    /// Default clipboard auto-clear TTL in seconds (`5..=300`, default `30`).
    pub default_clipboard_ttl_secs: u64,
    /// Enforce strict `FIPS_MODE` for every unlock, discovery, and clipboard lease.
    pub require_fips: bool,
    /// Whether to serve the dedicated OpenSSH `ssh-agent` socket.
    ///
    /// Defaults to `true` on Unix; the listener is Unix-only.
    pub ssh_agent_enabled: bool,
    /// Default ssh-agent lease TTL granted on unlock (clamped to 24h at start).
    pub ssh_agent_lease_ttl: Duration,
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
            require_fips: false,
            ssh_agent_enabled: cfg!(unix),
            ssh_agent_lease_ttl: Duration::from_secs(DEFAULT_SSH_AGENT_LEASE_TTL_SECS),
        })
    }
}

/// Resolve the secure runtime directory for daemon sockets (`0700`, NO `/tmp` fallback!).
///
/// Resolution order:
/// 1. `$VAELGUARD_RUNTIME_DIR` (if set and non-empty)
/// 2. `$XDG_RUNTIME_DIR/vaelguard` (via `directories::BaseDirs::runtime_dir`)
/// 3. `$XDG_STATE_HOME/vaelguard/run` (via `directories::BaseDirs::state_dir`)
/// 4. `<data_local_dir>/vaelguard/run`
///
/// # Errors
/// Returns [`DaemonError::InvalidInput`] or [`DaemonError::Io`] if no user-private directory can be resolved.
pub fn default_runtime_dir() -> Result<PathBuf, DaemonError> {
    if let Some(override_dir) = std::env::var_os("VAELGUARD_RUNTIME_DIR")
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
        let p = rt.join("vaelguard");
        validate_config_path(&p)?;
        return Ok(p);
    }
    if let Some(st) = dirs.state_dir() {
        let p = st.join("vaelguard").join("run");
        validate_config_path(&p)?;
        return Ok(p);
    }
    let p = dirs.data_local_dir().join("vaelguard").join("run");
    validate_config_path(&p)?;
    Ok(p)
}

#[cfg(any(windows, test))]
fn windows_pipe_tag_from_canon_bytes(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"vaelguard-winpipe-v1\0");
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[cfg(windows)]
fn windows_pipe_tag(runtime_dir: &Path) -> String {
    let canon = std::fs::canonicalize(runtime_dir).unwrap_or_else(|_| runtime_dir.to_path_buf());
    windows_pipe_tag_from_canon_bytes(canon.as_os_str().as_encoded_bytes())
}

/// Canonical IPC endpoint path for the human/CLI/GUI channel (`daemon.sock` on Unix,
/// deterministic local-only `\\.\pipe\vaelguard-daemon-<hex32>` Named Pipe on Windows).
#[must_use]
pub fn human_socket_path(runtime_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        runtime_dir.join("daemon.sock")
    }
    #[cfg(windows)]
    {
        PathBuf::from(format!(
            r"\\.\pipe\vaelguard-daemon-{}",
            windows_pipe_tag(runtime_dir)
        ))
    }
}

/// Canonical IPC endpoint path for the agent channel (`agent.sock` on Unix,
/// deterministic local-only `\\.\pipe\vaelguard-agent-<hex32>` Named Pipe on Windows).
#[must_use]
pub fn agent_socket_path(runtime_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        runtime_dir.join("agent.sock")
    }
    #[cfg(windows)]
    {
        PathBuf::from(format!(
            r"\\.\pipe\vaelguard-agent-{}",
            windows_pipe_tag(runtime_dir)
        ))
    }
}

/// Canonical IPC endpoint path for the dedicated OpenSSH `ssh-agent` socket.
#[must_use]
pub fn ssh_agent_socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("ssh-agent.sock")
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

struct RemoteSshSession {
    client: Arc<RemoteClient>,
    base_url: String,
    expires_at: Instant,
    cancel_tx: watch::Sender<bool>,
}

struct DaemonState {
    config: DaemonConfig,
    daemon_token: KeyBytes,
    unlocked: Mutex<BTreeMap<PathBuf, UnlockedDbEntry>>,
    clipboard: TimedClipboard,
    reaper_wake: Notify,
    shutdown_tx: watch::Sender<bool>,
    conn_tasks: Mutex<tokio::task::JoinSet<()>>,
    /// Canonical `.vgdb` path -> ssh-agent lease expiry instant.
    ssh_leases: Mutex<BTreeMap<PathBuf, Instant>>,
    /// Remote vault id -> attached remote ssh-agent session (credentials inside client).
    ssh_remote_sessions: std::sync::Mutex<BTreeMap<Id, RemoteSshSession>>,
}

impl DaemonState {
    /// Whether the dedicated ssh-agent listener is active (`ssh_agent_enabled` + Unix).
    fn ssh_agent_enabled(&self) -> bool {
        cfg!(unix) && self.config.ssh_agent_enabled
    }

    /// Drop every local ssh-agent lease and wipe every remote session's credentials.
    async fn clear_ssh_agent_state(&self) {
        {
            let mut leases = self.ssh_leases.lock().await;
            leases.clear();
        }
        let removed: Vec<RemoteSshSession> = {
            let mut sessions = self
                .ssh_remote_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *sessions).into_values().collect()
        };
        for session in removed {
            let _ = session.cancel_tx.send(true);
        }
    }

    /// Drop the ssh-agent lease for one `.vgdb` (no-op if absent).
    async fn remove_ssh_lease(&self, db_path: &Path) {
        let mut leases = self.ssh_leases.lock().await;
        leases.remove(db_path);
    }

    /// Purge expired local leases and remote sessions (dropping their clients).
    async fn purge_expired_ssh_state(&self) {
        let now = Instant::now();
        {
            let mut leases = self.ssh_leases.lock().await;
            leases.retain(|_path, expiry| *expiry > now);
        }
        let expired: Vec<RemoteSshSession> = {
            let mut sessions = self
                .ssh_remote_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let expired_keys: Vec<Id> = sessions
                .iter()
                .filter(|(_vault, session)| session.expires_at <= now)
                .map(|(vault, _session)| *vault)
                .collect();
            expired_keys
                .into_iter()
                .filter_map(|vault| sessions.remove(&vault))
                .collect()
        };
        for session in expired {
            let _ = session.cancel_tx.send(true);
        }
    }

    async fn lock_all_and_clear_clipboard(&self) {
        let entries = {
            let mut map = self.unlocked.lock().await;
            std::mem::take(&mut *map)
        };
        for (_path, mut entry) in entries {
            entry.client.lock();
        }
        self.clear_ssh_agent_state().await;
        let _ = self.clipboard.clear_now().await;
        self.clipboard
            .set_digest_mode(ClipboardDigestMode::HmacSha256)
            .await;
    }

    async fn sync_clipboard_digest_mode(&self) {
        self.clipboard
            .set_digest_mode(ClipboardDigestMode::HmacSha256)
            .await;
    }
}

/// Running split-socket local daemon handle (`daemon.sock` + `agent.sock`).
///
/// # Security Boundary (Windows Named Pipes)
///
/// On Windows, Named Pipes enforce `reject_remote_clients(true)` and require the per-instance
/// 32-byte `daemon.token` on the human pipe (and `vgc_*` tokens on the agent pipe). Because
/// `vaelguard-daemon` operates under `#![forbid(unsafe_code)]`, this provides a single-user local
/// security boundary; multi-user SID/DACL enforcement requires a dedicated audited Win32 FFI
/// wrapper.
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

    /// Start the split-socket daemon with an explicit [`ClipboardBackend`] (e.g. [`vaelguard_client::InMemoryClipboard`] for tests).
    ///
    /// # Errors
    /// Returns [`DaemonError::AlreadyRunning`] if `daemon.lock` is already held, or [`DaemonError`]
    /// on socket/permission/I/O failure.
    #[allow(clippy::too_many_lines)]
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
        config.ssh_agent_lease_ttl = config
            .ssh_agent_lease_ttl
            .min(Duration::from_secs(MAX_SSH_AGENT_LEASE_TTL_SECS));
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

        // 3. Bind daemon.sock and agent.sock (or local-only Named Pipes on Windows).
        let human_sock = human_socket_path(&config.runtime_dir);
        let agent_sock = agent_socket_path(&config.runtime_dir);
        #[cfg(unix)]
        let human_listener = bind_secure_unix_socket(&human_sock)?;
        #[cfg(unix)]
        let agent_listener = bind_secure_unix_socket(&agent_sock)?;
        #[cfg(windows)]
        let human_listener = bind_secure_windows_pipe(&human_sock)?;
        #[cfg(windows)]
        let agent_listener = bind_secure_windows_pipe(&agent_sock)?;
        #[cfg(unix)]
        let ssh_agent_listener = if config.ssh_agent_enabled {
            Some(bind_secure_unix_socket(&ssh_agent_socket_path(
                &config.runtime_dir,
            ))?)
        } else {
            None
        };

        let clipboard = TimedClipboard::new_fips(clipboard_backend)?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let state = Arc::new(DaemonState {
            config: config.clone(),
            daemon_token: KeyBytes::new(*daemon_token.expose()),
            unlocked: Mutex::new(BTreeMap::new()),
            clipboard,
            reaper_wake: Notify::new(),
            shutdown_tx,
            conn_tasks: Mutex::new(tokio::task::JoinSet::new()),
            ssh_leases: Mutex::new(BTreeMap::new()),
            ssh_remote_sessions: std::sync::Mutex::new(BTreeMap::new()),
        });

        #[cfg(unix)]
        let tasks = {
            let expected_uid = current_unix_uid()?;
            let mut tasks = vec![
                spawn_accept_loop(
                    human_listener,
                    Arc::clone(&state),
                    SocketRole::Human,
                    expected_uid,
                    shutdown_rx.clone(),
                ),
                spawn_accept_loop(
                    agent_listener,
                    Arc::clone(&state),
                    SocketRole::Agent,
                    expected_uid,
                    shutdown_rx.clone(),
                ),
                spawn_idle_reaper(Arc::clone(&state), shutdown_rx.clone()),
            ];
            if let Some(ssh_listener) = ssh_agent_listener {
                tasks.push(spawn_ssh_agent_accept_loop(
                    ssh_listener,
                    Arc::clone(&state),
                    expected_uid,
                    shutdown_rx.clone(),
                ));
            }
            tasks
        };
        #[cfg(windows)]
        let tasks = vec![
            spawn_accept_loop_windows(
                human_listener,
                human_sock,
                Arc::clone(&state),
                SocketRole::Human,
                shutdown_rx.clone(),
            ),
            spawn_accept_loop_windows(
                agent_listener,
                agent_sock,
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
        self.state.reaper_wake.notify_one();
        Ok(())
    }

    /// Gracefully shut down listeners, cancel/join all active connection tasks, lock/zeroize all
    /// unlocked DBs, clear clipboard, and unlink sockets and `daemon.token`.
    pub async fn shutdown(&self) {
        let _ = self.state.shutdown_tx.send(true);
        self.state.reaper_wake.notify_one();
        let handles = {
            let mut guard = self.tasks.lock().await;
            std::mem::take(&mut *guard)
        };
        for h in handles {
            h.abort();
            let _ = h.await;
        }
        {
            let mut conns = self.state.conn_tasks.lock().await;
            conns.shutdown().await;
        }
        self.state.lock_all_and_clear_clipboard().await;
        cleanup_runtime_artifacts(&self.runtime_dir);
    }
}

impl Drop for DaemonServer {
    fn drop(&mut self) {
        let _ = self.state.shutdown_tx.send(true);
        self.state.reaper_wake.notify_one();
        if let Ok(mut guard) = self.tasks.try_lock() {
            for h in guard.drain(..) {
                h.abort();
            }
        }
        if let Ok(mut conns) = self.state.conn_tasks.try_lock() {
            conns.abort_all();
        }
        if let Ok(mut map) = self.state.unlocked.try_lock() {
            let entries = std::mem::take(&mut *map);
            for (_path, mut entry) in entries {
                entry.client.lock();
            }
        }
        if let Ok(mut leases) = self.state.ssh_leases.try_lock() {
            leases.clear();
        }
        {
            let mut sessions = self
                .state
                .ssh_remote_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for session in sessions.values() {
                let _ = session.cancel_tx.send(true);
            }
            sessions.clear();
        }
        self.state.clipboard.clear_now_blocking();
        cleanup_runtime_artifacts(&self.runtime_dir);
    }
}

fn cleanup_runtime_artifacts(runtime_dir: &Path) {
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(human_socket_path(runtime_dir));
        let _ = std::fs::remove_file(agent_socket_path(runtime_dir));
        let _ = std::fs::remove_file(ssh_agent_socket_path(runtime_dir));
    }
    let _ = std::fs::remove_file(daemon_token_path(runtime_dir));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketRole {
    Human,
    Agent,
}

#[cfg(unix)]
fn spawn_accept_loop(
    listener: UnixListener,
    state: Arc<DaemonState>,
    role: SocketRole,
    expected_uid: u32,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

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
                    let conn_shutdown = shutdown_rx.clone();
                    let mut conns = state.conn_tasks.lock().await;
                    while conns.try_join_next().is_some() {}
                    conns.spawn(async move {
                        let _permit = permit;
                        Box::pin(handle_connection(stream, state_c, role, conn_shutdown)).await;
                    });
                }
            }
        }
    })
}

/// One collected ssh-agent identity and where signing must be routed.
enum CollectedSshSource {
    Local { db_path: PathBuf, secret_id: Id },
    Remote { vault_id: Id, secret_id: Id },
}

struct CollectedSshIdentity {
    wire_public_blob: Vec<u8>,
    comment: String,
    source: CollectedSshSource,
}

#[cfg(unix)]
fn spawn_ssh_agent_accept_loop(
    listener: UnixListener,
    state: Arc<DaemonState>,
    expected_uid: u32,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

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
                    // Verify peer UID on every ssh-agent connection.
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
                    let conn_shutdown = shutdown_rx.clone();
                    let mut conns = state.conn_tasks.lock().await;
                    while conns.try_join_next().is_some() {}
                    conns.spawn(async move {
                        let _permit = permit;
                        handle_ssh_agent_connection(stream, state_c, conn_shutdown).await;
                    });
                }
            }
        }
    })
}

#[cfg(unix)]
async fn handle_ssh_agent_connection(
    mut stream: UnixStream,
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let payload = tokio::select! {
            () = wait_for_shutdown(&mut shutdown_rx) => break,
            res = tokio::time::timeout(IPC_IO_TIMEOUT, read_ssh_agent_frame(&mut stream)) => {
                let Ok(Ok(payload)) = res else {
                    break;
                };
                payload
            }
        };
        let response = match decode_ssh_agent_request(&payload) {
            Ok(req) => handle_ssh_agent_request(&state, req).await,
            Err(_) => SshAgentResponse::Failure,
        };
        let encoded = match response.encode_ssh_agent_response() {
            Ok(frame) => frame,
            Err(_) => match SshAgentResponse::Failure.encode_ssh_agent_response() {
                Ok(frame) => frame,
                Err(_) => break,
            },
        };
        let write_ok =
            tokio::time::timeout(IPC_IO_TIMEOUT, write_ssh_agent_frame(&mut stream, &encoded))
                .await
                .is_ok_and(|r| r.is_ok());
        if !write_ok {
            break;
        }
    }
}

/// Convert a tokio `Instant` expiry to Unix seconds (saturating at `now`).
fn ssh_expiry_unix_secs(expires_at: Instant) -> u64 {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let remaining = expires_at.saturating_duration_since(Instant::now());
    now_unix.saturating_add(remaining.as_secs())
}

/// Identities from unlocked local `.vgdb`s whose ssh-agent lease is active.
/// Reads plaintext `public_key` fields only (never decrypts private keys).
async fn collect_local_ssh_identities(state: &Arc<DaemonState>) -> Vec<CollectedSshIdentity> {
    if !state.ssh_agent_enabled() {
        return Vec::new();
    }
    state.purge_expired_ssh_state().await;
    let leased_paths: Vec<PathBuf> = {
        let leases = state.ssh_leases.lock().await;
        leases.keys().cloned().collect()
    };
    if leased_paths.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let map = state.unlocked.lock().await;
    let now = Instant::now();
    for db_path in leased_paths {
        let Some(entry) = map.get(&db_path) else {
            continue;
        };
        if entry.client.is_locked() || now.duration_since(entry.last_activity) >= entry.idle_ttl {
            continue;
        }
        let Ok(identities) = entry.client.list_ssh_secret_identities().await else {
            continue;
        };
        for identity in identities {
            out.push(CollectedSshIdentity {
                wire_public_blob: identity.wire_public_blob,
                comment: identity.comment,
                source: CollectedSshSource::Local {
                    db_path: db_path.clone(),
                    secret_id: identity.secret_id,
                },
            });
        }
    }
    out
}

/// Identities from attached, non-expired remote sessions. Never reads
/// `vault_key`, never falls back to `reveal` for whole secrets.
async fn collect_remote_ssh_identities(state: &Arc<DaemonState>) -> Vec<CollectedSshIdentity> {
    if !state.ssh_agent_enabled() {
        return Vec::new();
    }
    state.purge_expired_ssh_state().await;
    let sessions: Vec<(Id, Arc<RemoteClient>, Instant, watch::Receiver<bool>)> = {
        let map = state
            .ssh_remote_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.iter()
            .map(|(vault_id, session)| {
                (
                    *vault_id,
                    Arc::clone(&session.client),
                    session.expires_at,
                    session.cancel_tx.subscribe(),
                )
            })
            .collect()
    };
    let mut out = Vec::new();
    for (vault_id, client, expires_at, mut cancel_rx) in sessions {
        if Instant::now() >= expires_at {
            continue;
        }
        let listed = tokio::select! {
            biased;
            () = wait_cancelled(&mut cancel_rx) => continue,
            res = tokio::time::timeout_at(expires_at, client.list_ssh_secret_identities(vault_id)) => res,
        };
        let Ok(Ok(identities)) = listed else {
            continue;
        };
        // Re-check the session was not detached/expired while listing.
        let still_attached = {
            let map = state
                .ssh_remote_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.get(&vault_id)
                .is_some_and(|session| session.expires_at > Instant::now())
        };
        if !still_attached {
            continue;
        }
        for identity in identities {
            out.push(CollectedSshIdentity {
                wire_public_blob: identity.wire_public_blob,
                comment: identity.comment,
                source: CollectedSshSource::Remote {
                    vault_id,
                    secret_id: identity.secret_id,
                },
            });
        }
    }
    out
}

/// All currently servable ssh-agent identities (local leases + remote sessions).
async fn collect_all_ssh_identities(state: &Arc<DaemonState>) -> Vec<CollectedSshIdentity> {
    let mut out = collect_local_ssh_identities(state).await;
    out.extend(collect_remote_ssh_identities(state).await);
    out
}

#[allow(clippy::too_many_lines)]
async fn handle_ssh_agent_request(
    state: &Arc<DaemonState>,
    req: SshAgentRequest,
) -> SshAgentResponse {
    match req {
        SshAgentRequest::RequestIdentities => {
            let collected = collect_all_ssh_identities(state).await;
            if collected.len() > MAX_SSH_AGENT_IDENTITIES {
                return SshAgentResponse::Failure;
            }
            SshAgentResponse::IdentitiesAnswer(
                collected
                    .into_iter()
                    .map(|identity| SshAgentIdentityEntry {
                        key_blob: identity.wire_public_blob,
                        comment: identity.comment,
                    })
                    .collect(),
            )
        }
        SshAgentRequest::SignRequest {
            key_blob,
            data,
            flags,
        } => {
            // Ed25519/ECDSA P-256 require flags == 0; RSA flags are unsupported.
            if flags != 0 {
                return SshAgentResponse::Failure;
            }
            let collected = collect_all_ssh_identities(state).await;
            let mut matches = collected
                .into_iter()
                .filter(|identity| identity.wire_public_blob == key_blob);
            let Some(identity) = matches.next() else {
                return SshAgentResponse::Failure;
            };
            // Ambiguous duplicate public keys fail closed rather than guessing.
            if matches.next().is_some() {
                return SshAgentResponse::Failure;
            }
            match identity.source {
                CollectedSshSource::Local { db_path, secret_id } => {
                    // Live lease revalidation at signing time: never rely
                    // solely on the identity-enumeration snapshot above.
                    // Lock order is `unlocked` first, then `ssh_leases`;
                    // both guards are held across signing so neither
                    // `LockDb`/`LockAll` nor `SshAgentSetLease(0)` can
                    // race signing.
                    let map = state.unlocked.lock().await;
                    let leases = state.ssh_leases.lock().await;
                    let lease_valid = leases
                        .get(&db_path)
                        .is_some_and(|expires_at| Instant::now() < *expires_at);
                    if !lease_valid {
                        return SshAgentResponse::Failure;
                    }
                    let Some(entry) = map.get(&db_path) else {
                        return SshAgentResponse::Failure;
                    };
                    if entry.client.is_locked()
                        || Instant::now().duration_since(entry.last_activity) >= entry.idle_ttl
                    {
                        return SshAgentResponse::Failure;
                    }
                    match entry.client.sign_ssh_secret(secret_id, &data).await {
                        Ok(output) if output.public_key == key_blob => {
                            SshAgentResponse::SignResponse {
                                sig_blob: output.signature,
                            }
                        }
                        _ => SshAgentResponse::Failure,
                    }
                }
                CollectedSshSource::Remote {
                    vault_id,
                    secret_id,
                } => {
                    let (client, expires_at, mut cancel_rx) = {
                        let map = state
                            .ssh_remote_sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        match map.get(&vault_id) {
                            Some(session) if session.expires_at > Instant::now() => (
                                Arc::clone(&session.client),
                                session.expires_at,
                                session.cancel_tx.subscribe(),
                            ),
                            _ => return SshAgentResponse::Failure,
                        }
                    };
                    let request = SshSignRequestDto {
                        data: Base64Bytes(data),
                    };
                    let signed = tokio::select! {
                        biased;
                        () = wait_cancelled(&mut cancel_rx) => return SshAgentResponse::Failure,
                        res = tokio::time::timeout_at(expires_at, client.ssh_sign(vault_id, secret_id, &request)) => res,
                    };
                    match signed {
                        Ok(Ok(dto)) if dto.public_key.0 == key_blob => {
                            SshAgentResponse::SignResponse {
                                sig_blob: dto.signature.0,
                            }
                        }
                        _ => SshAgentResponse::Failure,
                    }
                }
            }
        }
        SshAgentRequest::Unsupported { .. } => SshAgentResponse::Failure,
    }
}

#[cfg(windows)]
fn spawn_accept_loop_windows(
    mut server: NamedPipeServer,
    pipe_path: PathBuf,
    state: Arc<DaemonState>,
    role: SocketRole,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = server.connect() => {
                    if res.is_err() {
                        let _ = server.disconnect();
                        drop(server);
                        tokio::select! {
                            () = wait_for_shutdown(&mut shutdown_rx) => break,
                            () = tokio::time::sleep(Duration::from_millis(10)) => {}
                        }
                        let mut next_opts = ServerOptions::new();
                        next_opts.reject_remote_clients(true);
                        server = match next_opts.create(&pipe_path) {
                            Ok(next) => next,
                            Err(_) => break,
                        };
                        continue;
                    }
                    let connected = server;
                    // Create the next pipe instance BEFORE dispatching the connected handle so
                    // clients do not hit ERROR_FILE_NOT_FOUND between connections.
                    let mut next_opts = ServerOptions::new();
                    next_opts.reject_remote_clients(true);
                    server = match next_opts.create(&pipe_path) {
                        Ok(next) => next,
                        Err(_) => break,
                    };
                    let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                        drop(connected);
                        continue;
                    };
                    let state_c = Arc::clone(&state);
                    let conn_shutdown = shutdown_rx.clone();
                    let mut conns = state.conn_tasks.lock().await;
                    while conns.try_join_next().is_some() {}
                    conns.spawn(async move {
                        let _permit = permit;
                        Box::pin(handle_connection(connected, state_c, role, conn_shutdown)).await;
                    });
                }
            }
        }
    })
}

/// Resolve when a remote ssh-agent session is cancelled (detach, lock,
/// expiry sweep, or shutdown sends `true` on its cancel watch).
async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            return;
        }
    }
}

fn encode_error_frame(req_id: u64, err: &DaemonError) -> Option<Zeroizing<Vec<u8>>> {
    let err_body = ErrorBody {
        code: err.code(),
        message: err.to_string(),
    };
    let json = serde_json::to_vec(&err_body).ok()?;
    encode_frame(Opcode::ResponseErr as u16, 0, req_id, None, &json).ok()
}

async fn handle_connection<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<DaemonState>,
    role: SocketRole,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let frame = tokio::select! {
            () = wait_for_shutdown(&mut shutdown_rx) => break,
            res = tokio::time::timeout(IPC_IO_TIMEOUT, read_frame(&mut stream)) => {
                let Ok(Ok(frame)) = res else {
                    break;
                };
                frame
            }
        };
        let req_id = frame.req_id();
        let raw_op = frame.opcode();
        let flags = frame.flags();

        let proc_res = tokio::select! {
            () = wait_for_shutdown(&mut shutdown_rx) => break,
            res = Box::pin(process_frame(
                &state,
                role,
                raw_op,
                flags,
                req_id,
                frame.body(),
            )) => res,
        };

        let resp_frame = match proc_res {
            Ok((resp, trigger_shutdown)) => {
                let encoded_res = resp.encode_body().and_then(|body| {
                    encode_frame(Opcode::ResponseOk as u16, 0, req_id, None, &body)
                });
                let encoded = match encoded_res {
                    Ok(frame) => frame,
                    Err(err) => {
                        let Some(err_frame) = encode_error_frame(req_id, &err) else {
                            break;
                        };
                        err_frame
                    }
                };
                let write_ok =
                    tokio::time::timeout(IPC_IO_TIMEOUT, write_frame(&mut stream, &encoded))
                        .await
                        .is_ok_and(|r| r.is_ok());
                if trigger_shutdown {
                    let _ = state.shutdown_tx.send(true);
                    state.reaper_wake.notify_one();
                }
                if !write_ok || trigger_shutdown {
                    break;
                }
                continue;
            }
            Err(err) => {
                let Some(encoded) = encode_error_frame(req_id, &err) else {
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
            if (flags & !FLAG_DAEMON_TOKEN) != 0 {
                return Err(DaemonError::Protocol("undefined frame flags"));
            }
            if flags != FLAG_DAEMON_TOKEN || body.len() < 32 {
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
            if flags != 0 {
                return Err(DaemonError::Protocol("undefined frame flags"));
            }
            body
        }
    };

    let req = decode_request(raw_op, req_slice)?;
    let res = Box::pin(dispatch_request(state, req)).await;
    if role == SocketRole::Agent {
        return res.map_err(collapse_agent_error);
    }
    res
}

fn collapse_agent_error(err: DaemonError) -> DaemonError {
    match err {
        DaemonError::InvalidInput(_)
        | DaemonError::Protocol(_)
        | DaemonError::Timeout(_)
        | DaemonError::Client(
            vaelguard_client::ClientError::InvalidInput(_) | vaelguard_client::ClientError::Uri(_),
        ) => err,
        _ => DaemonError::Forbidden("access denied"),
    }
}

#[allow(clippy::too_many_lines)]
async fn dispatch_request(
    state: &Arc<DaemonState>,
    req: DaemonRequest,
) -> Result<(DaemonResponse, bool), DaemonError> {
    match req {
        DaemonRequest::Ping => {
            let (unlocked_dbs, dbs) = {
                let map = state.unlocked.lock().await;
                let mut paths = Vec::with_capacity(map.len());
                let mut dtos = Vec::with_capacity(map.len());
                for (path, entry) in &*map {
                    paths.push(path.clone());
                    dtos.push(UnlockedDbDto {
                        path: path.clone(),
                        fips_mode: entry.client.is_fips_mode(),
                        is_vgdb1: entry.client.is_vgdb1_container(),
                    });
                }
                (paths, dtos)
            };
            let clipboard_armed = state.clipboard.has_active_lease().await;
            Ok((
                DaemonResponse::Ping(PingStatus {
                    unlocked_dbs,
                    clipboard_armed,
                    dbs,
                    fips_only: state.config.require_fips,
                }),
                false,
            ))
        }
        DaemonRequest::DiscoverUnlockSlots {
            db_path,
            litestream,
        } => {
            let hints = list_unlock_slot_hints_with_options(
                &db_path,
                litestream,
                state.config.require_fips,
            )
            .await?;
            let dtos = hints
                .into_iter()
                .map(|h| {
                    let mut db_id_hex = String::with_capacity(32);
                    for b in h.db_id {
                        use std::fmt::Write as _;
                        let _ = write!(&mut db_id_hex, "{b:02x}");
                    }
                    let factor_kinds = h.factors.iter().map(|f| f.kind).collect();
                    let factors = h
                        .factors
                        .into_iter()
                        .map(|f| FactorHintDto {
                            factor_idx: f.factor_idx,
                            kind: f.kind,
                            yubikey_slot: f.yubikey_slot,
                            yubikey_domain_challenge: f.yubikey_domain_challenge,
                            yubikey_serial: f.yubikey_serial,
                            fido2_salt: f.fido2_salt,
                            fido2_rp_id: f.fido2_rp_id,
                            fido2_credential_id: f.fido2_credential_id,
                        })
                        .collect();
                    DiscoverSlotDto {
                        db_id_hex,
                        slot_id: h.slot_id,
                        slot_label: h.slot_label,
                        factor_kinds,
                        factors,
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
            require_fips,
            factors,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let borrowed: Vec<LocalFactorInput<'_>> =
                factors.iter().map(wire_factor_as_local).collect();
            let effective_require_fips = require_fips || state.config.require_fips;
            let client = LocalVaultClient::unlock_with_options(
                &key_path,
                slot_id,
                &borrowed,
                litestream,
                effective_require_fips,
            )
            .await?;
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
                    key_path.clone(),
                    UnlockedDbEntry {
                        client,
                        last_activity: Instant::now(),
                        idle_ttl: Duration::from_secs(ttl_secs),
                    },
                );
            }
            if state.ssh_agent_enabled() {
                let mut leases = state.ssh_leases.lock().await;
                leases.insert(key_path, Instant::now() + state.config.ssh_agent_lease_ttl);
            }
            state.sync_clipboard_digest_mode().await;
            state.reaper_wake.notify_one();
            Ok((DaemonResponse::Unlocked { db_id_hex }, false))
        }
        DaemonRequest::LockDb { db_path } => {
            let key_path = normalize_db_path(&db_path)?;
            state.remove_ssh_lease(&key_path).await;
            let removed = {
                let mut map = state.unlocked.lock().await;
                map.remove(&key_path)
            };
            if let Some(mut entry) = removed {
                entry.client.lock();
            }
            let _ = state.clipboard.clear_now().await;
            state.sync_clipboard_digest_mode().await;
            state.reaper_wake.notify_one();
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::LockAll => {
            state.lock_all_and_clear_clipboard().await;
            state.reaper_wake.notify_one();
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::Shutdown => {
            state.lock_all_and_clear_clipboard().await;
            Ok((DaemonResponse::Ack, true))
        }
        DaemonRequest::ListVaults { db_path } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            let vault = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                // Singleton `.vgdb`: exactly one vault per unlocked DB.
                entry.client.vault().await?
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::Vaults(vec![vault_dto(&vault)?]), false))
        }
        DaemonRequest::ListSecrets {
            db_path,
            vault_slug,
            secret_type,
            include_deleted,
            query,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            let secrets = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                let all = entry.client.list_secrets(include_deleted).await?;
                let prefixes = group_prefix_map(&entry.client).await?;
                let mut out = Vec::new();
                for secret in all {
                    if let Some(want_type) = &secret_type
                        && secret.secret_type != *want_type
                    {
                        continue;
                    }
                    if let Some(q) = query.as_deref()
                        && !q.is_empty()
                    {
                        let key_str = key_string_for(&secret, &prefixes);
                        let hit = key_str.contains(q)
                            || secret.leaf_key.as_str().contains(q)
                            || secret.username.as_deref().is_some_and(|u| u.contains(q))
                            || secret.url.as_deref().is_some_and(|u| u.contains(q));
                        if !hit {
                            continue;
                        }
                    }
                    out.push(secret_summary_dto(&entry.client, &secret, &prefixes).await?);
                }
                out
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::SecretsList(secrets), false))
        }
        DaemonRequest::GetSecret {
            db_path,
            vault_slug,
            secret_id,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            let detail = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                let secret = entry.client.get_secret(secret_id).await?;
                secret_detail_dto(&entry.client, &secret).await?
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::SecretDetail(detail), false))
        }
        DaemonRequest::RevealSecret {
            db_path,
            vault_slug,
            secret_id,
            version_num,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            let revealed = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                match version_num {
                    Some(version) => {
                        entry
                            .client
                            .reveal_secret_version(secret_id, version)
                            .await?
                    }
                    None => entry.client.reveal_secret(secret_id).await?,
                }
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::RevealedSecret(revealed), false))
        }
        DaemonRequest::PutSecret {
            db_path,
            vault_slug,
            write,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            let summary_dto = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                let written = match write {
                    crate::protocol::SecretWriteInput::Create(dto) => {
                        entry.client.create_secret(dto).await?
                    }
                    crate::protocol::SecretWriteInput::Update { secret_id, dto } => {
                        entry.client.update_secret(secret_id, dto).await?
                    }
                };
                // Re-fetch: a create-by-key may have materialized missing
                // ancestor groups in the store transaction, so the returned
                // header's group assignment can be stale.
                let secret = entry.client.get_secret(written.id).await?;
                secret_summary_dto(
                    &entry.client,
                    &secret,
                    &group_prefix_map(&entry.client).await?,
                )
                .await?
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::PutSecretResult(summary_dto), false))
        }
        DaemonRequest::DeleteSecret {
            db_path,
            vault_slug,
            secret_id,
            expected_row_version,
            purge,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                if purge {
                    let _ = entry
                        .client
                        .purge_secret(secret_id, expected_row_version)
                        .await?;
                } else {
                    let _ = entry
                        .client
                        .trash_secret(secret_id, expected_row_version)
                        .await?;
                }
            }
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::ComputeOtp {
            db_path,
            vault_slug,
            secret_id,
            is_hotp,
            unix_secs,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            let resp = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                if is_hotp {
                    let code = entry
                        .client
                        .compute_and_advance_secret_hotp(secret_id)
                        .await?;
                    DaemonResponse::Otp {
                        code,
                        remaining_secs: None,
                        period_secs: None,
                    }
                } else {
                    let totp = entry
                        .client
                        .compute_secret_totp(secret_id, unix_secs)
                        .await?;
                    DaemonResponse::Otp {
                        code: totp.code,
                        remaining_secs: Some(totp.remaining_secs),
                        period_secs: Some(totp.period_secs),
                    }
                }
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((resp, false))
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
            let mut map = get_active_client_checked(state, &key_path).await?;
            let dtos = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                let pols = entry.client.list_agent_policies(include_revoked).await?;
                pols.iter()
                    .map(AgentPolicyDto::from_policy)
                    .collect::<Result<Vec<_>, _>>()?
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::Policies(dtos), false))
        }
        DaemonRequest::PolicyUpsert {
            db_path,
            vault_slug,
            policy,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                let domain = policy_from_upsert_input(
                    entry.client.scope_id(),
                    entry.client.vault_id(),
                    policy,
                )?;
                let _ = entry.client.upsert_agent_policy(&domain).await?;
            }
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::PolicyRevoke {
            db_path,
            vault_slug,
            policy_id,
            expected_row_version,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                let _ = entry
                    .client
                    .revoke_agent_policy(policy_id, expected_row_version)
                    .await?;
            }
            touch_active_entry(&mut map, &key_path, state);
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
            let mut map = get_active_client_checked(state, &key_path).await?;
            let (tok, raw_token) = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                require_singleton_slug(&entry.client, &vault_slug).await?;
                entry
                    .client
                    .issue_agent_token(&label, &policy_ids, expires_at, max_uses)
                    .await?
            };
            touch_active_entry(&mut map, &key_path, state);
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
            require_fips,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let prepared = {
                let mut map = get_active_client_checked(state, &key_path).await?;
                let prepared = {
                    let entry = map
                        .get(&key_path)
                        .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                    if require_fips && !entry.client.is_fips_mode() {
                        return Err(DaemonError::FipsDisallowed(
                            "target database is not unlocked in strict FIPS mode",
                        ));
                    }
                    prepare_agent_exec(
                        &entry.client,
                        &vault_slug,
                        &token,
                        &bindings,
                        &program,
                        &args,
                        &extra_env,
                        cwd.as_ref(),
                        timeout_secs,
                    )
                    .await?
                };
                touch_active_entry(&mut map, &key_path, state);
                prepared
            };
            // `state.unlocked` mutex is released BEFORE spawning/waiting on child process!
            let output = Box::pin(tokio::time::timeout(
                AGENT_EXEC_IO_TIMEOUT,
                spawn_and_wait_agent_exec(prepared),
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
            let mut map = get_active_client_checked(state, &key_path).await?;
            let detail = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                execute_agent_read_meta(&entry.client, &vault_slug, &token, &vg_uri).await?
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::SecretDetail(detail), false))
        }
        DaemonRequest::AgentReveal {
            db_path,
            vault_slug,
            token,
            vg_uri,
        } => {
            let key_path = normalize_db_path(&db_path)?;
            let mut map = get_active_client_checked(state, &key_path).await?;
            let secret = {
                let entry = map
                    .get(&key_path)
                    .ok_or(DaemonError::NotFound("database is not unlocked in daemon"))?;
                execute_agent_reveal(&entry.client, &vault_slug, &token, &vg_uri).await?
            };
            touch_active_entry(&mut map, &key_path, state);
            Ok((DaemonResponse::AgentSecret(secret), false))
        }
        DaemonRequest::SshAgentStatus => {
            state.purge_expired_ssh_state().await;
            let local_identities = collect_local_ssh_identities(state).await.len();
            let remote_sessions = {
                let map = state
                    .ssh_remote_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.iter()
                    .map(|(vault_id, session)| SshAgentRemoteSessionDto {
                        vault_id: *vault_id,
                        base_url: session.base_url.clone(),
                        expires_at_unix_secs: ssh_expiry_unix_secs(session.expires_at),
                    })
                    .collect()
            };
            Ok((
                DaemonResponse::SshAgentStatus(SshAgentStatus {
                    socket_path: ssh_agent_socket_path(&state.config.runtime_dir),
                    enabled: state.ssh_agent_enabled(),
                    local_identities,
                    remote_sessions,
                }),
                false,
            ))
        }
        DaemonRequest::SshAgentAttachRemote {
            base_url,
            vault_id,
            api_key,
            lease_ttl_secs,
        } => {
            if !state.ssh_agent_enabled() {
                return Err(DaemonError::InvalidInput("ssh-agent is disabled"));
            }
            if lease_ttl_secs == 0 {
                return Err(DaemonError::InvalidInput(
                    "ssh-agent lease_ttl_secs must be at least 1",
                ));
            }
            if lease_ttl_secs > MAX_SSH_AGENT_LEASE_TTL_SECS {
                return Err(DaemonError::InvalidInput(
                    "ssh-agent lease_ttl_secs exceeds 86400",
                ));
            }
            let client = match api_key {
                Some(key) => RemoteClient::with_api_key(&base_url, key)?,
                None => RemoteClient::new(&base_url)?,
            };
            // Prerequisite: only `ServerSealed` vaults can be signed for
            // remotely; a `ClientE2eeDouble` vault's server cannot open
            // or sign its client-sealed SSH material.
            let vault = client.get_vault(vault_id).await?;
            if vault.encryption_mode != EncryptionMode::ServerSealed {
                return Err(DaemonError::InvalidInput(
                    "ssh-agent remote attach requires a server_sealed vault",
                ));
            }
            let expires_at = Instant::now() + Duration::from_secs(lease_ttl_secs);
            let (cancel_tx, _cancel_rx) = watch::channel(false);
            let replaced = {
                let mut sessions = state
                    .ssh_remote_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                sessions.insert(
                    vault_id,
                    RemoteSshSession {
                        client: Arc::new(client),
                        base_url,
                        expires_at,
                        cancel_tx,
                    },
                )
            };
            if let Some(old) = replaced {
                let _ = old.cancel_tx.send(true);
            }
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::SshAgentDetachRemote { vault_id } => {
            let removed: Vec<RemoteSshSession> = {
                let mut sessions = state
                    .ssh_remote_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match vault_id {
                    Some(vault_id) => sessions.remove(&vault_id).into_iter().collect(),
                    None => std::mem::take(&mut *sessions).into_values().collect(),
                }
            };
            for session in removed {
                let _ = session.cancel_tx.send(true);
            }
            Ok((DaemonResponse::Ack, false))
        }
        DaemonRequest::SshAgentSetLease {
            db_path,
            lease_ttl_secs,
        } => {
            if !state.ssh_agent_enabled() {
                return Err(DaemonError::InvalidInput("ssh-agent is disabled"));
            }
            if lease_ttl_secs > MAX_SSH_AGENT_LEASE_TTL_SECS {
                return Err(DaemonError::InvalidInput(
                    "ssh-agent lease_ttl_secs exceeds 86400",
                ));
            }
            if lease_ttl_secs == 0 {
                if let Some(path) = &db_path {
                    let key_path = normalize_db_path(path)?;
                    state.remove_ssh_lease(&key_path).await;
                } else {
                    let mut leases = state.ssh_leases.lock().await;
                    leases.clear();
                }
                return Ok((DaemonResponse::Ack, false));
            }
            let expires_at = Instant::now() + Duration::from_secs(lease_ttl_secs);
            if let Some(path) = &db_path {
                let key_path = normalize_db_path(path)?;
                {
                    let map = state.unlocked.lock().await;
                    if !map.contains_key(&key_path) {
                        return Err(DaemonError::NotFound("database is not unlocked in daemon"));
                    }
                }
                let mut leases = state.ssh_leases.lock().await;
                leases.insert(key_path, expires_at);
            } else {
                let paths: Vec<PathBuf> = {
                    let map = state.unlocked.lock().await;
                    map.keys().cloned().collect()
                };
                let mut leases = state.ssh_leases.lock().await;
                for path in paths {
                    leases.insert(path, expires_at);
                }
            }
            Ok((DaemonResponse::Ack, false))
        }
    }
}

/// Require `vault_slug` to name the singleton vault of an unlocked `.vgdb`.
async fn require_singleton_slug(
    client: &LocalVaultClient,
    vault_slug: &str,
) -> Result<(), DaemonError> {
    let vault = client.vault().await?;
    if vault.slug.as_str() != vault_slug {
        return Err(DaemonError::NotFound("vault not found"));
    }
    Ok(())
}

fn vault_dto(v: &Vault) -> Result<VaultDto, DaemonError> {
    Ok(VaultDto {
        id: v.id,
        scope_id: v.scope_id,
        slug: v.slug.as_str().to_owned(),
        name: v.name.clone(),
        description: v.description.clone(),
        vault_kind: v.vault_kind,
        encryption_mode: v.encryption_mode,
        current_inner_key_id: v.current_inner_key_id,
        current_outer_key_id: v.current_outer_key_id,
        rekey_required: v.rekey_required,
        sync_seq: v.sync_seq,
        created_at: format_rfc3339_micros(v.created_at)?,
        updated_at: format_rfc3339_micros(v.updated_at)?,
        deleted_at: match v.deleted_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        row_version: v.row_version,
    })
}

fn key_string_for(secret: &VaultSecret, prefixes: &HashMap<Id, String>) -> String {
    match secret.group_id.and_then(|g| prefixes.get(&g)) {
        Some(prefix) => format!("{prefix}/{}", secret.leaf_key.as_str()),
        None => secret.leaf_key.as_str().to_owned(),
    }
}

async fn group_prefix_map(client: &LocalVaultClient) -> Result<HashMap<Id, String>, DaemonError> {
    let groups = client.list_groups().await?;
    Ok(groups
        .into_iter()
        .map(|g| (g.id, g.full_prefix.as_str().to_owned()))
        .collect())
}

/// Build a [`SecretSummaryDto`] for `secret` using an already-loaded prefix map.
pub(crate) async fn secret_summary_dto(
    client: &LocalVaultClient,
    secret: &VaultSecret,
    prefixes: &HashMap<Id, String>,
) -> Result<SecretSummaryDto, DaemonError> {
    let tags = client.list_secret_tags(secret.id).await?;
    Ok(SecretSummaryDto {
        id: secret.id,
        vault_id: secret.vault_id,
        group_id: secret.group_id,
        leaf_key: secret.leaf_key.as_str().to_owned(),
        key: key_string_for(secret, prefixes),
        secret_type: secret.secret_type.clone(),
        template_revision: secret.template_revision,
        url: secret.url.clone(),
        url_origin: secret.url_origin.as_ref().map(|o| o.as_str().to_owned()),
        username: secret.username.clone(),
        icon_id: secret.icon_id.clone(),
        sort_order: secret.sort_order,
        tags: tags
            .into_iter()
            .map(|t| SecretTagDto {
                key: t.tag_key,
                value: t.tag_value,
            })
            .collect(),
        disabled: secret.disabled,
        expires_at: match secret.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        deleted_at: match secret.deleted_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        created_at: format_rfc3339_micros(secret.created_at)?,
        updated_at: format_rfc3339_micros(secret.updated_at)?,
        row_version: secret.row_version,
    })
}

/// Build a metadata-only [`SecretDetailDto`] (field descriptors carry no values).
pub(crate) async fn secret_detail_dto(
    client: &LocalVaultClient,
    secret: &VaultSecret,
) -> Result<SecretDetailDto, DaemonError> {
    let prefixes = group_prefix_map(client).await?;
    let summary = secret_summary_dto(client, secret, &prefixes).await?;
    let fields = client.list_secret_fields(secret.id).await?;
    let attachments = client.list_secret_attachments(secret.id).await?;
    Ok(SecretDetailDto {
        secret: summary,
        fields: fields
            .into_iter()
            .map(|field| SecretFieldDto {
                field_id: Some(field.field_id),
                name: field.field_key.as_str().to_owned(),
                label: field.label.clone(),
                type_hint: field.type_hint,
                encrypted: field.storage == FieldStorage::Sealed,
                sort_order: field.sort_order,
                value: None,
                sealed_value: None,
                seal_id: field.seal_id,
                key_id: field.key_id,
                outer_key_id: field.outer_key_id,
            })
            .collect(),
        attachments: attachments
            .into_iter()
            .map(|meta| AttachmentMetaDto {
                secret_id: meta.secret_id,
                attachment_id: meta.attachment_id,
                name: meta.name.as_str().to_owned(),
                filename: meta.filename.clone(),
                media_type: meta.media_type.clone(),
                sort_order: meta.sort_order,
                byte_len: meta.byte_len,
                seal_id: meta.seal_id,
            })
            .collect(),
    })
}

async fn get_active_client_checked<'a>(
    state: &'a Arc<DaemonState>,
    key_path: &Path,
) -> Result<tokio::sync::MutexGuard<'a, BTreeMap<PathBuf, UnlockedDbEntry>>, DaemonError> {
    let mut map = state.unlocked.lock().await;
    let status = match map.get(key_path) {
        None => return Err(DaemonError::NotFound("database is not unlocked in daemon")),
        Some(entry) if entry.client.is_locked() => Some(false),
        Some(entry) if Instant::now().duration_since(entry.last_activity) >= entry.idle_ttl => {
            Some(true)
        }
        Some(_) => None,
    };
    if let Some(expired_by_idle) = status {
        let removed = map.remove(key_path);
        drop(map);
        if let Some(mut entry) = removed {
            if expired_by_idle {
                audit_and_lock_expired_entry(entry).await;
                let _ = state.clipboard.clear_now().await;
            } else {
                entry.client.lock();
            }
        }
        state.remove_ssh_lease(key_path).await;
        return Err(DaemonError::Client(vaelguard_client::ClientError::Locked));
    }
    Ok(map)
}

fn touch_active_entry(
    map: &mut BTreeMap<PathBuf, UnlockedDbEntry>,
    key_path: &Path,
    state: &Arc<DaemonState>,
) {
    if let Some(entry) = map.get_mut(key_path) {
        entry.last_activity = Instant::now();
        state.reaper_wake.notify_one();
    }
}

async fn audit_and_lock_expired_entry(mut entry: UnlockedDbEntry) {
    let subject_id = entry.client.active_slot_id();
    let _ = entry
        .client
        .record_system_audit("local.idle_lock", Some("local_unlock_slot"), subject_id)
        .await;
    entry.client.lock();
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
    state.purge_expired_ssh_state().await;
    let now = Instant::now();
    let mut expired_paths: Vec<PathBuf> = Vec::new();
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
                expired_paths.push(k);
                out.push(entry);
            }
        }
        out
    };
    for path in &expired_paths {
        state.remove_ssh_lease(path).await;
    }
    if !expired.is_empty() {
        let _ = state.clipboard.clear_now().await;
        for entry in expired {
            audit_and_lock_expired_entry(entry).await;
        }
        state.sync_clipboard_digest_mode().await;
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
    if let Ok(meta) = std::fs::symlink_metadata(tok_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(DaemonError::InvalidInput(
            "refusing symlinked or non-regular daemon.token target",
        ));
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

#[cfg(unix)]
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
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| DaemonError::Io("failed setting 0600 on unix socket"))?;
    }
    Ok(listener)
}

#[cfg(windows)]
fn bind_secure_windows_pipe(pipe_path: &Path) -> Result<NamedPipeServer, DaemonError> {
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(true).reject_remote_clients(true);
    opts.create(pipe_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied
            || e.kind() == std::io::ErrorKind::AddrInUse
        {
            DaemonError::AlreadyRunning
        } else {
            DaemonError::Io("failed binding windows named pipe")
        }
    })
}

#[cfg(unix)]
pub(crate) fn current_unix_uid() -> Result<u32, DaemonError> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let _guard = handle.enter();
        let (a, _b) = UnixStream::pair()
            .map_err(|_| DaemonError::Io("failed creating unix socket pair for uid check"))?;
        let cred = a
            .peer_cred()
            .map_err(|_| DaemonError::Io("failed reading peer_cred for uid check"))?;
        return Ok(cred.uid());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(|_| DaemonError::Io("failed creating runtime for uid check"))?;
    rt.block_on(async {
        let (a, _b) = UnixStream::pair()
            .map_err(|_| DaemonError::Io("failed creating unix socket pair for uid check"))?;
        let cred = a
            .peer_cred()
            .map_err(|_| DaemonError::Io("failed reading peer_cred for uid check"))?;
        Ok(cred.uid())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pipe_tag_is_deterministic_hex32() {
        let tag_a =
            windows_pipe_tag_from_canon_bytes(br"\\?\C:\Users\dev\AppData\Local\vaelguard\run");
        let tag_a2 =
            windows_pipe_tag_from_canon_bytes(br"\\?\C:\Users\dev\AppData\Local\vaelguard\run");
        let tag_b =
            windows_pipe_tag_from_canon_bytes(br"\\?\C:\Users\other\AppData\Local\vaelguard\run");
        assert_eq!(tag_a, tag_a2);
        assert_ne!(tag_a, tag_b);
        assert_eq!(tag_a.len(), 32);
        assert!(
            tag_a
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }
}
