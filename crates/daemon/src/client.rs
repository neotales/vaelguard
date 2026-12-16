//! Hardened async IPC client for connecting to `daemon.sock` (human/GUI/CLI) and `agent.sock` (`vgc_*`).

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use vaelguard_core::{Id, KeyBytes, SecretText};
use zeroize::Zeroizing;

use crate::error::DaemonError;
use crate::protocol::{
    DaemonRequest, DaemonResponse, ErrorBody, FLAG_DAEMON_TOKEN, Opcode, OwnedFrame,
    SshAgentStatus, encode_frame, read_frame, write_frame,
};
#[cfg(unix)]
use crate::server::current_unix_uid;
use crate::server::{
    agent_socket_path, daemon_token_path, default_runtime_dir, human_socket_path,
    ssh_agent_socket_path,
};

const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(320);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientRole {
    Human,
    Agent,
}

/// Async IPC client for `vaelguard-daemon` (`daemon.sock` or `agent.sock`).
///
/// Verifies `peer_cred().uid() == current_unix_uid()` on Unix before sending any credential,
/// `daemon.token`, or `vgc_*` token over the wire.
///
/// # Security Boundary (Windows Named Pipes)
///
/// On Windows, [`crate::DaemonServer`] binds local Named Pipes with `reject_remote_clients(true)` and
/// authenticates human channel requests with the per-instance 32-byte `daemon.token` (and agent
/// channel requests with `vgc_*` tokens). Because `vaelguard-daemon` operates under
/// `#![forbid(unsafe_code)]`, this forms a single-user local security boundary; multi-user
/// SID/DACL enforcement requires a dedicated audited Win32 FFI wrapper.
pub struct DaemonClient {
    #[cfg(unix)]
    stream: UnixStream,
    #[cfg(windows)]
    stream: NamedPipeClient,
    role: ClientRole,
    daemon_token: Option<KeyBytes>,
    next_req_id: AtomicU64,
}

impl fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonClient")
            .field("role", &self.role)
            .field(
                "daemon_token",
                &self.daemon_token.as_ref().map(|_| "[redacted]"),
            )
            .finish_non_exhaustive()
    }
}

impl DaemonClient {
    /// Connect to `daemon.sock` using the default runtime directory resolution.
    ///
    /// # Errors
    /// Returns [`DaemonError`] if the runtime dir cannot be resolved, `daemon.token` cannot be
    /// read, socket connection fails, or the server peer UID does not match the current user.
    pub async fn connect_human_default() -> Result<Self, DaemonError> {
        let dir = default_runtime_dir()?;
        Self::connect_human(&dir).await
    }

    /// Connect to `daemon.sock` inside `runtime_dir` and load `daemon.token`.
    ///
    /// # Errors
    /// Returns [`DaemonError`] on missing/invalid `daemon.token`, connection error, or peer UID mismatch.
    pub async fn connect_human(runtime_dir: &Path) -> Result<Self, DaemonError> {
        let token = read_daemon_token_file(&daemon_token_path(runtime_dir))?;
        Self::connect_human_with_token(&human_socket_path(runtime_dir), Some(token)).await
    }

    /// Connect to `daemon.sock` inside `runtime_dir` bounded by `timeout` (so interactive helpers
    /// such as `shell export` can fall back promptly when the daemon is unavailable).
    ///
    /// # Errors
    /// Returns [`DaemonError::Timeout`] if connecting exceeds `timeout`, or [`DaemonError`] on I/O/auth errors.
    pub async fn connect_human_with_timeout(
        runtime_dir: &Path,
        timeout: Duration,
    ) -> Result<Self, DaemonError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let tok_path = daemon_token_path(runtime_dir);
        let token = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || read_daemon_token_file(&tok_path)),
        )
        .await
        .map_err(|_| DaemonError::Timeout("daemon token read timed out"))?
        .map_err(|_| DaemonError::Io("daemon token read task failed"))??;

        let sock_path = human_socket_path(runtime_dir);
        let stream = tokio::time::timeout_at(deadline, connect_and_verify_peer(&sock_path))
            .await
            .map_err(|_| DaemonError::Timeout("daemon IPC connect timed out"))??;
        Ok(Self {
            stream,
            role: ClientRole::Human,
            daemon_token: Some(token),
            next_req_id: AtomicU64::new(1),
        })
    }

    /// Connect to a `daemon.sock` path with an explicit optional `daemon.token` (useful for tests).
    ///
    /// # Errors
    /// Returns [`DaemonError`] on connection failure or peer UID mismatch.
    pub async fn connect_human_with_token(
        socket_path: &Path,
        daemon_token: Option<KeyBytes>,
    ) -> Result<Self, DaemonError> {
        let stream = connect_and_verify_peer(socket_path).await?;
        Ok(Self {
            stream,
            role: ClientRole::Human,
            daemon_token,
            next_req_id: AtomicU64::new(1),
        })
    }

    /// Connect to a `daemon.sock` path with an explicit optional `daemon.token` bounded by `timeout`.
    ///
    /// # Errors
    /// Returns [`DaemonError::Timeout`] if establishing the socket connection exceeds `timeout`.
    pub async fn connect_human_with_token_timeout(
        socket_path: &Path,
        daemon_token: Option<KeyBytes>,
        timeout: Duration,
    ) -> Result<Self, DaemonError> {
        let stream = tokio::time::timeout(timeout, connect_and_verify_peer(socket_path))
            .await
            .map_err(|_| DaemonError::Timeout("daemon IPC connect timed out"))??;
        Ok(Self {
            stream,
            role: ClientRole::Human,
            daemon_token,
            next_req_id: AtomicU64::new(1),
        })
    }

    /// Connect to `agent.sock` using the default runtime directory resolution.
    ///
    /// # Errors
    /// Returns [`DaemonError`] on connection failure or peer UID mismatch.
    pub async fn connect_agent_default() -> Result<Self, DaemonError> {
        let dir = default_runtime_dir()?;
        Self::connect_agent(&dir).await
    }

    /// Connect to `agent.sock` inside `runtime_dir` (no `daemon.token` attached).
    ///
    /// # Errors
    /// Returns [`DaemonError`] on connection failure or peer UID mismatch.
    pub async fn connect_agent(runtime_dir: &Path) -> Result<Self, DaemonError> {
        let stream = connect_and_verify_peer(&agent_socket_path(runtime_dir)).await?;
        Ok(Self {
            stream,
            role: ClientRole::Agent,
            daemon_token: None,
            next_req_id: AtomicU64::new(1),
        })
    }

    /// Send a typed [`DaemonRequest`] and decode its [`DaemonResponse`].
    ///
    /// # Errors
    /// Returns [`DaemonError`] on framing/IO error or server-side error response.
    pub async fn request(&mut self, req: &DaemonRequest) -> Result<DaemonResponse, DaemonError> {
        self.request_with_timeout(req, CLIENT_IO_TIMEOUT).await
    }

    /// Send a typed [`DaemonRequest`] with an explicit per-request I/O timeout and decode its
    /// [`DaemonResponse`].
    ///
    /// # Errors
    /// Returns [`DaemonError::Timeout`] if write or read exceeds `timeout`, or [`DaemonError`] on error.
    pub async fn request_with_timeout(
        &mut self,
        req: &DaemonRequest,
        timeout: Duration,
    ) -> Result<DaemonResponse, DaemonError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let body = req.encode_body()?;
        let (flags, tok_ref) = match self.role {
            ClientRole::Human => {
                if let Some(ref tok) = self.daemon_token {
                    (FLAG_DAEMON_TOKEN, Some(tok))
                } else {
                    (0, None)
                }
            }
            ClientRole::Agent => (0, None),
        };
        let frame = encode_frame(req.opcode() as u16, flags, req_id, tok_ref, &body)?;
        let resp_frame = self.exchange_frame_with_timeout(&frame, timeout).await?;
        if resp_frame.req_id() != req_id {
            return Err(DaemonError::Protocol("response req_id mismatch"));
        }
        decode_response_frame(&resp_frame)
    }

    /// Query dedicated `ssh-agent` status (`human.sock` only).
    ///
    /// # Errors
    /// Returns [`DaemonError`] on framing/IO error, server-side error response, or wrong response type.
    pub async fn ssh_agent_status(&mut self) -> Result<SshAgentStatus, DaemonError> {
        match self.request(&DaemonRequest::SshAgentStatus).await? {
            DaemonResponse::SshAgentStatus(status) => Ok(status),
            _ => Err(DaemonError::Protocol(
                "unexpected ssh-agent status response",
            )),
        }
    }

    /// Attach a remote server session to the dedicated `ssh-agent` (`human.sock` only).
    ///
    /// # Errors
    /// Returns [`DaemonError`] on framing/IO error or server-side validation failure.
    pub async fn ssh_agent_attach_remote(
        &mut self,
        base_url: &str,
        vault_id: Id,
        api_key: Option<SecretText>,
        lease_ttl_secs: u64,
    ) -> Result<(), DaemonError> {
        match self
            .request(&DaemonRequest::SshAgentAttachRemote {
                base_url: base_url.to_owned(),
                vault_id,
                api_key,
                lease_ttl_secs,
            })
            .await?
        {
            DaemonResponse::Ack => Ok(()),
            _ => Err(DaemonError::Protocol("unexpected attach-remote response")),
        }
    }

    /// Detach one (or, with `None`, all) remote ssh-agent sessions (`human.sock` only).
    ///
    /// # Errors
    /// Returns [`DaemonError`] on framing/IO error or server-side failure.
    pub async fn ssh_agent_detach_remote(
        &mut self,
        vault_id: Option<Id>,
    ) -> Result<(), DaemonError> {
        match self
            .request(&DaemonRequest::SshAgentDetachRemote { vault_id })
            .await?
        {
            DaemonResponse::Ack => Ok(()),
            _ => Err(DaemonError::Protocol("unexpected detach-remote response")),
        }
    }

    /// Set, refresh, or revoke (`0`) an ssh-agent lease on an unlocked local
    /// `.vgdb` (or all unlocked `.vgdb`s with `None`) (`human.sock` only).
    ///
    /// # Errors
    /// Returns [`DaemonError`] on framing/IO error or server-side failure.
    pub async fn ssh_agent_set_lease(
        &mut self,
        db_path: Option<PathBuf>,
        lease_ttl_secs: u64,
    ) -> Result<(), DaemonError> {
        match self
            .request(&DaemonRequest::SshAgentSetLease {
                db_path,
                lease_ttl_secs,
            })
            .await?
        {
            DaemonResponse::Ack => Ok(()),
            _ => Err(DaemonError::Protocol("unexpected set-lease response")),
        }
    }

    /// Send a raw opcode/flags/body frame (primarily for negative protocol/authorization tests)
    /// and return the raw [`OwnedFrame`] response.
    ///
    /// # Errors
    /// Returns [`DaemonError`] on encoding or stream I/O failure.
    pub async fn send_raw_frame(
        &mut self,
        opcode: u16,
        flags: u16,
        daemon_token: Option<&KeyBytes>,
        body: &[u8],
    ) -> Result<OwnedFrame, DaemonError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = encode_frame(opcode, flags, req_id, daemon_token, body)?;
        self.exchange_frame(&frame).await
    }

    /// Decode a raw [`OwnedFrame`] returned by [`Self::send_raw_frame`] into [`DaemonResponse`].
    ///
    /// # Errors
    /// Returns [`DaemonError`] if the frame was `ResponseErr` or malformed.
    pub fn decode_raw_response(frame: &OwnedFrame) -> Result<DaemonResponse, DaemonError> {
        decode_response_frame(frame)
    }

    async fn exchange_frame(&mut self, encoded: &[u8]) -> Result<OwnedFrame, DaemonError> {
        self.exchange_frame_with_timeout(encoded, CLIENT_IO_TIMEOUT)
            .await
    }

    async fn exchange_frame_with_timeout(
        &mut self,
        encoded: &[u8],
        timeout: Duration,
    ) -> Result<OwnedFrame, DaemonError> {
        let deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(deadline, write_frame(&mut self.stream, encoded))
            .await
            .map_err(|_| DaemonError::Timeout("daemon IPC write timed out"))??;
        tokio::time::timeout_at(deadline, read_frame(&mut self.stream))
            .await
            .map_err(|_| DaemonError::Timeout("daemon IPC read timed out"))?
    }
}

fn decode_response_frame(frame: &OwnedFrame) -> Result<DaemonResponse, DaemonError> {
    if frame.flags() != 0 {
        return Err(DaemonError::Protocol("unexpected response frame flags"));
    }
    let op =
        Opcode::from_u16(frame.opcode()).ok_or(DaemonError::Protocol("unknown response opcode"))?;
    match op {
        Opcode::ResponseOk => DaemonResponse::decode_body(frame.body()),
        Opcode::ResponseErr => {
            let err: ErrorBody = serde_json::from_slice(frame.body())
                .map_err(|_| DaemonError::Protocol("invalid ResponseErr body"))?;
            Err(map_error_code(err.code, &err.message))
        }
        _ => Err(DaemonError::Protocol(
            "unexpected non-response frame opcode",
        )),
    }
}

fn map_error_code(code: u16, _msg: &str) -> DaemonError {
    let static_msg: &'static str = match code {
        400 => "invalid request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not found",
        408 => "timed out",
        409 => "conflict",
        410 => "key revoked",
        412 => "precondition failed",
        423 => "locked",
        451 => "disallowed in FIPS mode",
        501 => "unsupported operation",
        502 => "bad ipc frame",
        503 => "unavailable",
        _ => "daemon request failed",
    };
    match code {
        400 => DaemonError::InvalidInput(static_msg),
        401 => DaemonError::Unauthorized(static_msg),
        403 => DaemonError::Forbidden(static_msg),
        404 => DaemonError::NotFound(static_msg),
        408 => DaemonError::Timeout(static_msg),
        409 | 412 => DaemonError::Conflict,
        410 => DaemonError::KeyRevoked,
        423 => DaemonError::Locked(static_msg),
        451 => DaemonError::FipsDisallowed(static_msg),
        501 => DaemonError::Client(vaelguard_client::ClientError::Unsupported(static_msg)),
        502 => DaemonError::Protocol(static_msg),
        503 => DaemonError::Unavailable(static_msg),
        _ => DaemonError::Io(static_msg),
    }
}

/// Connect to the dedicated `ssh-agent.sock` inside `runtime_dir`, verifying
/// the daemon peer UID matches the current user (Unix only).
///
/// # Errors
/// Returns [`DaemonError`] on connection failure or peer UID mismatch.
#[cfg(unix)]
pub async fn connect_ssh_agent(runtime_dir: &Path) -> Result<UnixStream, DaemonError> {
    connect_and_verify_peer(&ssh_agent_socket_path(runtime_dir)).await
}

#[cfg(unix)]
async fn connect_and_verify_peer(socket_path: &Path) -> Result<UnixStream, DaemonError> {
    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|_| DaemonError::Unavailable("failed connecting to daemon unix socket"))?;
    let cred = stream
        .peer_cred()
        .map_err(|_| DaemonError::Unauthorized("failed reading daemon socket peer_cred"))?;
    if cred.uid() != current_unix_uid()? {
        return Err(DaemonError::Unauthorized("daemon socket peer UID mismatch"));
    }
    Ok(stream)
}

#[cfg(windows)]
async fn connect_and_verify_peer(pipe_path: &Path) -> Result<NamedPipeClient, DaemonError> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let opts = ClientOptions::new();
    for _ in 0..40 {
        match opts.open(pipe_path) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(_) => {
                return Err(DaemonError::Unavailable(
                    "failed connecting to daemon named pipe",
                ));
            }
        }
    }
    Err(DaemonError::Timeout("daemon named pipe busy"))
}

fn read_daemon_token_file(path: &Path) -> Result<KeyBytes, DaemonError> {
    #[cfg(not(unix))]
    {
        let sym_meta = std::fs::symlink_metadata(path)
            .map_err(|_| DaemonError::Unauthorized("failed stating daemon.token"))?;
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            return Err(DaemonError::Unauthorized(
                "daemon.token is not a regular non-symlink file",
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts
        .open(path)
        .map_err(|_| DaemonError::Unauthorized("failed opening daemon.token"))?;
    let meta = file
        .metadata()
        .map_err(|_| DaemonError::Unauthorized("failed reading daemon.token metadata"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DaemonError::Unauthorized(
            "daemon.token is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != current_unix_uid()? || (meta.permissions().mode() & 0o777) != 0o600 {
            return Err(DaemonError::Unauthorized(
                "invalid daemon.token ownership or 0600 permissions",
            ));
        }
    }
    if meta.len() > 128 {
        return Err(DaemonError::Unauthorized("daemon.token exceeds 128 bytes"));
    }
    let mut exact = Zeroizing::new(Vec::with_capacity(129));
    std::io::Read::by_ref(&mut file)
        .take(129)
        .read_to_end(&mut exact)
        .map_err(|_| DaemonError::Unauthorized("failed reading daemon.token"))?;
    if exact.len() != 32 {
        return Err(DaemonError::Unauthorized(
            "unexpected daemon.token byte count",
        ));
    }
    let mut buf = Zeroizing::new([0u8; 32]);
    buf.copy_from_slice(&exact);
    Ok(KeyBytes::from_zeroizing(buf))
}
