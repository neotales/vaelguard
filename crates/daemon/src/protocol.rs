//! `VGDA1` bounded binary IPC framing and secret-safe request/response codecs (`12..=262_144` bytes).
//!
//! Frame layout:
//! `b"VGDA1"` (5B) || `payload_len: u32_le` (`12..=262_144`) || `opcode: u16_le` || `flags: u16_le` || `req_id: u64_le` || `body`
//!
//! Every frame is allocated in a single exact-size [`Zeroizing<Vec<u8>>`] buffer (never resized or
//! cleared via `.clear()`). All secret-bearing fields (`Password`, `KeyFileBytes`, `Recovery`,
//! `YubiKeyResponse`, `Fido2HmacSecret`, `OsKeyring`, `vgc_*` tokens, `daemon.token`, OTP codes,
//! clipboard secrets, revealed secrets) are encoded/decoded in binary directly into [`SecretBytes`],
//! [`SecretText`], [`KeyBytes`], and [`YubiKeyResponse`] with zero intermediate bare `String`s.
//! Mark 2 secret writes use `CreateSecretDto`/`UpdateSecretDto` wire wrappers and reveals use
//! `RevealedLocalSecret` (value/notes/fields in zeroizing buffers).

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vaelguard_client::RevealedLocalSecret;
use vaelguard_core::api::{
    CreateSecretDto, SecretDetailDto, SecretSummaryDto, UpdateSecretDto, VaultDto,
};
use vaelguard_core::{
    FieldTypeHint, GrantEffect, Id, KeyBytes, LocalFactorKind, SecretBytes, SecretText, Timestamp,
    VaultAgentPolicy, floor_micros, format_rfc3339_micros, parse_rfc3339_micros,
    timestamp_to_unix_micros,
};
use vaelguard_seal::YubiKeyResponse;
use zeroize::Zeroizing;

use crate::error::DaemonError;

/// 5-byte `VGDA1` IPC protocol magic header.
pub const VGDA1_MAGIC: [u8; 5] = *b"VGDA1";
/// Fixed prefix size before payload (`magic(5) + payload_len(4)`).
pub const FRAME_PREFIX_LEN: usize = 9;
/// Minimum valid `payload_len` (`opcode(2) + flags(2) + req_id(8)`).
pub const MIN_FRAME_PAYLOAD_BYTES: usize = 12;
/// Maximum valid `payload_len` (`256 KiB`).
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 262_144;
/// Maximum combined stdout + stderr bytes for `AgentExecOutput` (`MAX_FRAME_PAYLOAD_BYTES - 64`).
pub const MAX_EXEC_COMBINED_OUTPUT_BYTES: usize = MAX_FRAME_PAYLOAD_BYTES - 64;
/// Flag indicating a 32-byte `daemon.token` authentication prefix precedes the request body on `daemon.sock`.
pub const FLAG_DAEMON_TOKEN: u16 = 0x0001;

/// Closed `VGDA1` IPC opcode registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Opcode {
    /// Health / unlocked DB summary.
    Ping = 0x0001,
    /// Discover active unlock slots and hardware/keyring hints for a `.vgdb`.
    DiscoverUnlockSlots = 0x0002,
    /// Unlock a `.vgdb` in daemon memory.
    UnlockDb = 0x0003,
    /// Lock a single `.vgdb` and clear its clipboard lease.
    LockDb = 0x0004,
    /// Lock all `.vgdb` databases and clear clipboard.
    LockAll = 0x0005,
    /// Gracefully shut down the daemon, wiping all keys and sockets.
    Shutdown = 0x0006,
    /// List vaults in an unlocked `.vgdb`.
    ListVaults = 0x0010,
    /// List secret metadata in a vault.
    ListSecrets = 0x0011,
    /// Fetch secret detail metadata.
    GetSecret = 0x0012,
    /// Decrypt and return a revealed secret (value, notes, fields).
    RevealSecret = 0x0013,
    /// Create or update a secret (Mark 2 DTOs).
    PutSecret = 0x0014,
    /// Trash or hard-purge a secret.
    DeleteSecret = 0x0015,
    /// Compute TOTP or atomically advance + compute HOTP.
    ComputeOtp = 0x0016,
    /// Copy a secret to the timed clipboard with keyed-BLAKE3 verification.
    ClipboardSet = 0x0020,
    /// Immediately clear the timed clipboard if owned.
    ClipboardClear = 0x0021,
    /// List `vault_agent_policy` rows.
    PolicyList = 0x0030,
    /// Create or update a `vault_agent_policy`.
    PolicyUpsert = 0x0031,
    /// Revoke a `vault_agent_policy`.
    PolicyRevoke = 0x0032,
    /// Issue a new `vgc_*` agent token (returns raw token once in `SecretText`).
    IssueAgentToken = 0x0033,
    /// Execute an allowlisted command with injected `vg://` secrets via `vgc_*` token (`agent.sock`).
    AgentExec = 0x0040,
    /// Read item metadata via `vgc_*` token (`can_read_meta`, `agent.sock`).
    AgentReadMeta = 0x0041,
    /// Reveal a secret field via `vgc_*` token (`can_reveal`, `agent.sock`).
    AgentReveal = 0x0042,
    /// Dedicated `ssh-agent` status (`human.sock` only).
    SshAgentStatus = 0x0050,
    /// Attach a remote server session to the `ssh-agent` (`human.sock` only).
    SshAgentAttachRemote = 0x0051,
    /// Detach a remote server session from the `ssh-agent` (`human.sock` only).
    SshAgentDetachRemote = 0x0052,
    /// Set/revoke a local `.vgdb` ssh-agent lease (`human.sock` only).
    SshAgentSetLease = 0x0053,
    /// Success response frame.
    ResponseOk = 0x8000,
    /// Error response frame.
    ResponseErr = 0x8001,
}

impl Opcode {
    /// Convert a raw `u16` opcode byte pair into [`Opcode`].
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0x0001 => Some(Self::Ping),
            0x0002 => Some(Self::DiscoverUnlockSlots),
            0x0003 => Some(Self::UnlockDb),
            0x0004 => Some(Self::LockDb),
            0x0005 => Some(Self::LockAll),
            0x0006 => Some(Self::Shutdown),
            0x0010 => Some(Self::ListVaults),
            0x0011 => Some(Self::ListSecrets),
            0x0012 => Some(Self::GetSecret),
            0x0013 => Some(Self::RevealSecret),
            0x0014 => Some(Self::PutSecret),
            0x0015 => Some(Self::DeleteSecret),
            0x0016 => Some(Self::ComputeOtp),
            0x0020 => Some(Self::ClipboardSet),
            0x0021 => Some(Self::ClipboardClear),
            0x0030 => Some(Self::PolicyList),
            0x0031 => Some(Self::PolicyUpsert),
            0x0032 => Some(Self::PolicyRevoke),
            0x0033 => Some(Self::IssueAgentToken),
            0x0040 => Some(Self::AgentExec),
            0x0041 => Some(Self::AgentReadMeta),
            0x0042 => Some(Self::AgentReveal),
            0x0050 => Some(Self::SshAgentStatus),
            0x0051 => Some(Self::SshAgentAttachRemote),
            0x0052 => Some(Self::SshAgentDetachRemote),
            0x0053 => Some(Self::SshAgentSetLease),
            0x8000 => Some(Self::ResponseOk),
            0x8001 => Some(Self::ResponseErr),
            _ => None,
        }
    }

    /// Returns `true` if this opcode is permitted on `agent.sock` (restricted to `vgc_*` tokens).
    #[must_use]
    pub const fn is_agent_allowed(self) -> bool {
        matches!(
            self,
            Self::AgentExec | Self::AgentReadMeta | Self::AgentReveal
        )
    }
}

/// Zero-copy view of a validated `VGDA1` frame returned by [`decode_frame`].
#[derive(PartialEq, Eq)]
pub struct BorrowedFrame<'a> {
    /// Raw wire opcode.
    pub opcode: u16,
    /// Wire flags (`FLAG_DAEMON_TOKEN`, etc.).
    pub flags: u16,
    /// Client request correlation ID.
    pub req_id: u64,
    /// Borrowed frame body (`0..=262_132` bytes).
    pub body: &'a [u8],
}

impl fmt::Debug for BorrowedFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedFrame")
            .field("opcode", &self.opcode)
            .field("flags", &self.flags)
            .field("req_id", &self.req_id)
            .field("body", &"[redacted]")
            .finish()
    }
}

/// Owned zeroizing `VGDA1` frame read from an async stream.
pub struct OwnedFrame {
    payload: Zeroizing<Vec<u8>>,
}

impl OwnedFrame {
    /// Raw wire opcode (`u16`).
    #[must_use]
    pub fn opcode(&self) -> u16 {
        u16::from_le_bytes([self.payload[0], self.payload[1]])
    }

    /// Wire flags (`u16`).
    #[must_use]
    pub fn flags(&self) -> u16 {
        u16::from_le_bytes([self.payload[2], self.payload[3]])
    }

    /// Request correlation ID (`u64`).
    #[must_use]
    pub fn req_id(&self) -> u64 {
        u64::from_le_bytes([
            self.payload[4],
            self.payload[5],
            self.payload[6],
            self.payload[7],
            self.payload[8],
            self.payload[9],
            self.payload[10],
            self.payload[11],
        ])
    }

    /// Frame body slice after the 12-byte `(opcode, flags, req_id)` header.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.payload[MIN_FRAME_PAYLOAD_BYTES..]
    }
}

impl fmt::Debug for OwnedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedFrame")
            .field("opcode", &self.opcode())
            .field("flags", &self.flags())
            .field("req_id", &self.req_id())
            .field("body", &"[redacted]")
            .finish()
    }
}

/// Pure, pre-allocation-gated `VGDA1` frame decoder (fuzzed in `daemon_ipc_frame`).
///
/// Rejects wrong magic, `payload_len < 12`, `payload_len > 262_144`, truncated frames, and trailing bytes.
///
/// # Errors
/// Returns [`DaemonError::Protocol`] if the frame header or length is invalid.
pub fn decode_frame(bytes: &[u8]) -> Result<BorrowedFrame<'_>, DaemonError> {
    if bytes.len() < FRAME_PREFIX_LEN + MIN_FRAME_PAYLOAD_BYTES {
        return Err(DaemonError::Protocol("frame shorter than minimum 21 bytes"));
    }
    if bytes[..5] != VGDA1_MAGIC {
        return Err(DaemonError::Protocol("invalid VGDA1 magic"));
    }
    let payload_len = usize::try_from(u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]))
        .map_err(|_| DaemonError::Protocol("frame length overflow"))?;
    if !(MIN_FRAME_PAYLOAD_BYTES..=MAX_FRAME_PAYLOAD_BYTES).contains(&payload_len) {
        return Err(DaemonError::Protocol(
            "frame payload_len out of 12..=262144 bounds",
        ));
    }
    if bytes.len() != FRAME_PREFIX_LEN + payload_len {
        return Err(DaemonError::Protocol(
            "frame length mismatch or trailing bytes",
        ));
    }
    let p = &bytes[FRAME_PREFIX_LEN..];
    let opcode = u16::from_le_bytes([p[0], p[1]]);
    let flags = u16::from_le_bytes([p[2], p[3]]);
    let req_id = u64::from_le_bytes([p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11]]);
    Ok(BorrowedFrame {
        opcode,
        flags,
        req_id,
        body: &p[MIN_FRAME_PAYLOAD_BYTES..],
    })
}

/// Encode a `VGDA1` frame into a single exact-sized [`Zeroizing<Vec<u8>>`] buffer (never resized).
///
/// # Errors
/// Returns [`DaemonError::Protocol`] if the total payload exceeds `262_144` bytes.
pub fn encode_frame(
    opcode: u16,
    flags: u16,
    req_id: u64,
    daemon_token: Option<&KeyBytes>,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DaemonError> {
    let token_len = daemon_token.map_or(0usize, |_| 32usize);
    let payload_len = MIN_FRAME_PAYLOAD_BYTES
        .checked_add(token_len)
        .and_then(|n| n.checked_add(body.len()))
        .ok_or(DaemonError::Protocol("frame size overflow"))?;
    if payload_len > MAX_FRAME_PAYLOAD_BYTES {
        return Err(DaemonError::Protocol("frame exceeds 256 KiB limit"));
    }
    let payload_len_u32 = u32::try_from(payload_len)
        .map_err(|_| DaemonError::Protocol("frame payload_len overflow"))?;

    let mut frame = Zeroizing::new(vec![0u8; FRAME_PREFIX_LEN + payload_len]);
    frame[..5].copy_from_slice(&VGDA1_MAGIC);
    frame[5..9].copy_from_slice(&payload_len_u32.to_le_bytes());
    frame[9..11].copy_from_slice(&opcode.to_le_bytes());
    frame[11..13].copy_from_slice(&flags.to_le_bytes());
    frame[13..21].copy_from_slice(&req_id.to_le_bytes());
    let mut pos = 21usize;
    if let Some(tok) = daemon_token {
        frame[pos..pos + 32].copy_from_slice(tok.expose());
        pos += 32;
    }
    frame[pos..pos + body.len()].copy_from_slice(body);
    Ok(frame)
}

/// Read one `VGDA1` frame from an async stream using an exact per-frame [`Zeroizing<Vec<u8>>`] allocation.
///
/// # Errors
/// Returns [`DaemonError::Protocol`] on invalid magic/bounds or [`DaemonError::Io`] on EOF/stream failure.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<OwnedFrame, DaemonError> {
    let mut prefix = Zeroizing::new([0u8; FRAME_PREFIX_LEN]);
    reader
        .read_exact(&mut *prefix)
        .await
        .map_err(|_| DaemonError::Io("failed reading frame prefix"))?;
    if prefix[..5] != VGDA1_MAGIC {
        return Err(DaemonError::Protocol("invalid VGDA1 magic"));
    }
    let payload_len = usize::try_from(u32::from_le_bytes([
        prefix[5], prefix[6], prefix[7], prefix[8],
    ]))
    .map_err(|_| DaemonError::Protocol("frame length overflow"))?;
    if !(MIN_FRAME_PAYLOAD_BYTES..=MAX_FRAME_PAYLOAD_BYTES).contains(&payload_len) {
        return Err(DaemonError::Protocol("frame payload_len out of bounds"));
    }
    let mut payload = Zeroizing::new(vec![0u8; payload_len]);
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|_| DaemonError::Io("failed reading frame payload"))?;
    Ok(OwnedFrame { payload })
}

/// Write a pre-encoded frame to an async stream and flush.
///
/// # Errors
/// Returns [`DaemonError::Io`] on stream write/flush failure.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), DaemonError> {
    writer
        .write_all(frame)
        .await
        .map_err(|_| DaemonError::Io("failed writing frame"))?;
    writer
        .flush()
        .await
        .map_err(|_| DaemonError::Io("failed flushing frame"))?;
    Ok(())
}

/// Owned factor input decoded directly from binary `UnlockDb` frames without bare `String`s.
pub enum WireFactorInput {
    /// User passphrase (`SecretBytes`).
    Password(SecretBytes),
    /// Filesystem keyfile path (`PathBuf`).
    KeyFilePath(PathBuf),
    /// In-memory keyfile bytes (`SecretBytes`).
    KeyFileBytes(SecretBytes),
    /// 32-byte FIDO2 `hmac-secret` PRF output (`KeyBytes`).
    Fido2HmacSecret(KeyBytes),
    /// 32-byte OS keyring factor (`KeyBytes`).
    OsKeyring(KeyBytes),
    /// 32-byte offline recovery key (`KeyBytes`).
    Recovery(KeyBytes),
    /// 20-byte `YubiKey` HMAC-SHA1 response (`YubiKeyResponse`).
    YubiKeyResponse(YubiKeyResponse),
}

impl fmt::Debug for WireFactorInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("WireFactorInput::Password([redacted])"),
            Self::KeyFilePath(_) => f.write_str("WireFactorInput::KeyFilePath([redacted])"),
            Self::KeyFileBytes(_) => f.write_str("WireFactorInput::KeyFileBytes([redacted])"),
            Self::Fido2HmacSecret(_) => f.write_str("WireFactorInput::Fido2HmacSecret([redacted])"),
            Self::OsKeyring(_) => f.write_str("WireFactorInput::OsKeyring([redacted])"),
            Self::Recovery(_) => f.write_str("WireFactorInput::Recovery([redacted])"),
            Self::YubiKeyResponse(_) => f.write_str("WireFactorInput::YubiKeyResponse([redacted])"),
        }
    }
}

/// Secret environment variable binding for `AgentExec` (`vg x`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEnvBinding {
    /// Target environment variable name in child process.
    pub env_var: String,
    /// Canonical `vg://<vault>/<key>[#<selector>]` URI.
    pub vg_uri: String,
}

/// Mark 2 secret write carried by `PutSecret` (create or CAS update).
#[derive(Serialize, Deserialize)]
pub enum SecretWriteInput {
    /// Create a new secret from a [`CreateSecretDto`].
    Create(CreateSecretDto),
    /// Update an existing secret by ID from an [`UpdateSecretDto`].
    Update {
        /// Target secret UUID.
        secret_id: Id,
        /// CAS update DTO (`expected_row_version` inside).
        dto: UpdateSecretDto,
    },
}

impl fmt::Debug for SecretWriteInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create(_) => f.write_str("SecretWriteInput::Create([redacted])"),
            Self::Update { secret_id, .. } => f
                .debug_struct("SecretWriteInput::Update")
                .field("secret_id", secret_id)
                .field("dto", &"[redacted]")
                .finish(),
        }
    }
}

/// Wire DTO for `PolicyUpsert` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct PolicyUpsertInput {
    /// Policy UUID (`None` creates a new `UUIDv7`).
    pub id: Option<Id>,
    /// Policy name (`1..=128` bytes).
    pub name: String,
    /// Optional policy description (`<= 512` bytes).
    pub description: Option<String>,
    /// `allow` or `deny`.
    pub effect: GrantEffect,
    /// Optional group scope.
    pub group_id: Option<Id>,
    /// Include descendant groups.
    pub include_subgroups: bool,
    /// Optional specific secret scope.
    pub secret_id: Option<Id>,
    /// Optional non-regex path pattern.
    pub path_pattern: Option<String>,
    /// Optional tag key scope.
    pub tag_key: Option<String>,
    /// Optional tag value scope.
    pub tag_value: Option<String>,
    /// Allowed field names (`"*"` excludes `"private_key"`).
    pub allowed_fields: Vec<String>,
    /// Allow `vg x` injection without revealing secret.
    pub can_use: bool,
    /// Allow reading non-secret metadata.
    pub can_read_meta: bool,
    /// Allow revealing secret plaintext.
    pub can_reveal: bool,
    /// Allow creating/updating items.
    pub can_write: bool,
    /// Allowed canonical absolute executable paths.
    pub allowed_commands: Vec<String>,
    /// Priority hint.
    pub priority: i64,
    /// Administrative disable flag.
    pub disabled: bool,
}

/// Decoded `VGDA1` request union across `daemon.sock` and `agent.sock`.
#[allow(clippy::large_enum_variant)]
pub enum DaemonRequest {
    /// `0x0001 Ping`.
    Ping,
    /// `0x0002 DiscoverUnlockSlots`.
    DiscoverUnlockSlots {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Litestream journal mode.
        litestream: bool,
    },
    /// `0x0003 UnlockDb`.
    UnlockDb {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Optional explicit slot ID.
        slot_id: Option<Id>,
        /// Optional idle lock override in seconds.
        idle_ttl_secs: Option<u64>,
        /// Litestream journal mode.
        litestream: bool,
        /// Require strict `FIPS_MODE` on the unlocked `.vgdb`.
        require_fips: bool,
        /// `1..=8` unlock factors (zeroized).
        factors: Vec<WireFactorInput>,
    },
    /// `0x0004 LockDb`.
    LockDb {
        /// `.vgdb` path to lock.
        db_path: PathBuf,
    },
    /// `0x0005 LockAll`.
    LockAll,
    /// `0x0006 Shutdown`.
    Shutdown,
    /// `0x0010 ListVaults`.
    ListVaults {
        /// `.vgdb` path.
        db_path: PathBuf,
    },
    /// `0x0011 ListSecrets`.
    ListSecrets {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Optional secret-type (template) filter.
        secret_type: Option<String>,
        /// Include trashed secrets.
        include_deleted: bool,
        /// Optional substring query.
        query: Option<String>,
    },
    /// `0x0012 GetSecret`.
    GetSecret {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Target secret ID.
        secret_id: Id,
    },
    /// `0x0013 RevealSecret`.
    RevealSecret {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Target secret ID.
        secret_id: Id,
        /// Optional specific version number.
        version_num: Option<u64>,
    },
    /// `0x0014 PutSecret` (Mark 2 create or CAS update DTO).
    PutSecret {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Create or update DTO (secret values in redacted wire wrappers).
        write: SecretWriteInput,
    },
    /// `0x0015 DeleteSecret`.
    DeleteSecret {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Target secret ID.
        secret_id: Id,
        /// Expected optimistic row version.
        expected_row_version: u64,
        /// Hard-purge if `true`, soft-trash if `false`.
        purge: bool,
    },
    /// `0x0016 ComputeOtp`.
    ComputeOtp {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Target `Login` secret ID.
        secret_id: Id,
        /// `true` for HOTP (advances counter before returning), `false` for TOTP.
        is_hotp: bool,
        /// Unix timestamp seconds for TOTP.
        unix_secs: u64,
    },
    /// `0x0020 ClipboardSet`.
    ClipboardSet {
        /// Secret text to place on clipboard (`SecretText`).
        secret: SecretText,
        /// Optional TTL override in seconds (`5..=300`).
        ttl_secs: Option<u64>,
    },
    /// `0x0021 ClipboardClear`.
    ClipboardClear,
    /// `0x0030 PolicyList`.
    PolicyList {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Include revoked policies.
        include_revoked: bool,
    },
    /// `0x0031 PolicyUpsert`.
    PolicyUpsert {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Policy definition.
        policy: PolicyUpsertInput,
    },
    /// `0x0032 PolicyRevoke`.
    PolicyRevoke {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Policy ID to revoke.
        policy_id: Id,
        /// Expected optimistic row version.
        expected_row_version: u64,
    },
    /// `0x0033 IssueAgentToken`.
    IssueAgentToken {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// Token label.
        label: String,
        /// Bound policy UUIDs (`1..=32`).
        policy_ids: Vec<Id>,
        /// Optional expiry timestamp.
        expires_at: Option<Timestamp>,
        /// Optional maximum uses.
        max_uses: Option<u64>,
    },
    /// `0x0040 AgentExec` (`agent.sock` & `daemon.sock`).
    AgentExec {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// `vgc_*` agent bearer token (`SecretText`).
        token: SecretText,
        /// Env var -> `vg://` secret bindings.
        bindings: Vec<AgentEnvBinding>,
        /// Canonical absolute executable path.
        program: String,
        /// Command arguments.
        args: Vec<String>,
        /// Caller-supplied allowlisted safe env overrides.
        extra_env: Vec<(String, String)>,
        /// Optional working directory.
        cwd: Option<PathBuf>,
        /// Bounded timeout in seconds (`1..=300`).
        timeout_secs: u64,
        /// Require the unlocked target database to be running in strict `FIPS_MODE`.
        require_fips: bool,
    },
    /// `0x0041 AgentReadMeta` (`agent.sock` & `daemon.sock`).
    AgentReadMeta {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// `vgc_*` agent bearer token (`SecretText`).
        token: SecretText,
        /// `vg://` URI (without revealing secret payload).
        vg_uri: String,
    },
    /// `0x0042 AgentReveal` (`agent.sock` & `daemon.sock`, requires `can_reveal = true`).
    AgentReveal {
        /// `.vgdb` path.
        db_path: PathBuf,
        /// Target vault slug.
        vault_slug: String,
        /// `vgc_*` agent bearer token (`SecretText`).
        token: SecretText,
        /// `vg://` URI specifying item and optional `#field`.
        vg_uri: String,
    },
    /// `0x0050 SshAgentStatus` (`human.sock` only).
    SshAgentStatus,
    /// `0x0051 SshAgentAttachRemote` (`human.sock` only).
    ///
    /// Prerequisite: the target remote vault must use
    /// `EncryptionMode::ServerSealed`; the daemon rejects
    /// `ClientE2eeDouble` vaults because the server cannot sign SSH
    /// challenges for client-sealed material it cannot open.
    SshAgentAttachRemote {
        /// Remote server base URL (redacted in `Debug`).
        base_url: String,
        /// Remote vault UUID whose `ssh` secrets are served.
        vault_id: Id,
        /// Optional Bearer API key (`SecretText`, redacted in `Debug`).
        api_key: Option<SecretText>,
        /// Lease TTL in seconds (`1..=86400`; `0` is rejected).
        lease_ttl_secs: u64,
    },
    /// `0x0052 SshAgentDetachRemote` (`human.sock` only).
    SshAgentDetachRemote {
        /// Vault to detach (`None` detaches all remote sessions).
        vault_id: Option<Id>,
    },
    /// `0x0053 SshAgentSetLease` (`human.sock` only).
    SshAgentSetLease {
        /// Target unlocked `.vgdb` (`None` applies to all unlocked `.vgdb`s).
        db_path: Option<PathBuf>,
        /// Lease TTL in seconds; `0` revokes the lease.
        lease_ttl_secs: u64,
    },
}

impl fmt::Debug for DaemonRequest {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ping => f.write_str("DaemonRequest::Ping"),
            Self::DiscoverUnlockSlots {
                db_path,
                litestream,
            } => f
                .debug_struct("DaemonRequest::DiscoverUnlockSlots")
                .field("db_path", db_path)
                .field("litestream", litestream)
                .finish(),
            Self::UnlockDb {
                db_path,
                slot_id,
                idle_ttl_secs,
                litestream,
                require_fips,
                factors,
            } => f
                .debug_struct("DaemonRequest::UnlockDb")
                .field("db_path", db_path)
                .field("slot_id", slot_id)
                .field("idle_ttl_secs", idle_ttl_secs)
                .field("litestream", litestream)
                .field("require_fips", require_fips)
                .field("factors_len", &factors.len())
                .field("factors", &"[redacted]")
                .finish(),
            Self::LockDb { db_path } => f
                .debug_struct("DaemonRequest::LockDb")
                .field("db_path", db_path)
                .finish(),
            Self::LockAll => f.write_str("DaemonRequest::LockAll"),
            Self::Shutdown => f.write_str("DaemonRequest::Shutdown"),
            Self::ListVaults { db_path } => f
                .debug_struct("DaemonRequest::ListVaults")
                .field("db_path", db_path)
                .finish(),
            Self::ListSecrets {
                db_path,
                vault_slug,
                secret_type,
                include_deleted,
                ..
            } => f
                .debug_struct("DaemonRequest::ListSecrets")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("secret_type", secret_type)
                .field("include_deleted", include_deleted)
                .finish(),
            Self::GetSecret {
                db_path,
                vault_slug,
                secret_id,
            } => f
                .debug_struct("DaemonRequest::GetSecret")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("secret_id", secret_id)
                .finish(),
            Self::RevealSecret {
                db_path,
                vault_slug,
                secret_id,
                version_num,
            } => f
                .debug_struct("DaemonRequest::RevealSecret")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("secret_id", secret_id)
                .field("version_num", version_num)
                .finish(),
            Self::PutSecret {
                db_path,
                vault_slug,
                write,
            } => f
                .debug_struct("DaemonRequest::PutSecret")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("write", write)
                .finish(),
            Self::DeleteSecret {
                db_path,
                vault_slug,
                secret_id,
                expected_row_version,
                purge,
            } => f
                .debug_struct("DaemonRequest::DeleteSecret")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("secret_id", secret_id)
                .field("expected_row_version", expected_row_version)
                .field("purge", purge)
                .finish(),
            Self::ComputeOtp {
                db_path,
                vault_slug,
                secret_id,
                is_hotp,
                ..
            } => f
                .debug_struct("DaemonRequest::ComputeOtp")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("secret_id", secret_id)
                .field("is_hotp", is_hotp)
                .finish(),
            Self::ClipboardSet { ttl_secs, .. } => f
                .debug_struct("DaemonRequest::ClipboardSet")
                .field("secret", &"[redacted]")
                .field("ttl_secs", ttl_secs)
                .finish(),
            Self::ClipboardClear => f.write_str("DaemonRequest::ClipboardClear"),
            Self::PolicyList {
                db_path,
                vault_slug,
                include_revoked,
            } => f
                .debug_struct("DaemonRequest::PolicyList")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("include_revoked", include_revoked)
                .finish(),
            Self::PolicyUpsert {
                db_path,
                vault_slug,
                policy,
            } => f
                .debug_struct("DaemonRequest::PolicyUpsert")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("policy_name", &policy.name)
                .finish(),
            Self::PolicyRevoke {
                db_path,
                vault_slug,
                policy_id,
                expected_row_version,
            } => f
                .debug_struct("DaemonRequest::PolicyRevoke")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("policy_id", policy_id)
                .field("expected_row_version", expected_row_version)
                .finish(),
            Self::IssueAgentToken {
                db_path,
                vault_slug,
                label,
                ..
            } => f
                .debug_struct("DaemonRequest::IssueAgentToken")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("label", label)
                .finish(),
            Self::AgentExec {
                db_path,
                vault_slug,
                bindings,
                program,
                timeout_secs,
                require_fips,
                ..
            } => f
                .debug_struct("DaemonRequest::AgentExec")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("token", &"[redacted]")
                .field("bindings_len", &bindings.len())
                .field("program", program)
                .field("timeout_secs", timeout_secs)
                .field("require_fips", require_fips)
                .finish(),
            Self::AgentReadMeta {
                db_path,
                vault_slug,
                vg_uri,
                ..
            } => f
                .debug_struct("DaemonRequest::AgentReadMeta")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("token", &"[redacted]")
                .field("vg_uri", vg_uri)
                .finish(),
            Self::AgentReveal {
                db_path,
                vault_slug,
                vg_uri,
                ..
            } => f
                .debug_struct("DaemonRequest::AgentReveal")
                .field("db_path", db_path)
                .field("vault_slug", vault_slug)
                .field("token", &"[redacted]")
                .field("vg_uri", vg_uri)
                .finish(),
            Self::SshAgentStatus => f.write_str("DaemonRequest::SshAgentStatus"),
            Self::SshAgentAttachRemote {
                vault_id,
                lease_ttl_secs,
                ..
            } => f
                .debug_struct("DaemonRequest::SshAgentAttachRemote")
                .field("base_url", &"[redacted]")
                .field("vault_id", vault_id)
                .field("api_key", &"[redacted]")
                .field("lease_ttl_secs", lease_ttl_secs)
                .finish(),
            Self::SshAgentDetachRemote { vault_id } => f
                .debug_struct("DaemonRequest::SshAgentDetachRemote")
                .field("vault_id", vault_id)
                .finish(),
            Self::SshAgentSetLease {
                db_path,
                lease_ttl_secs,
            } => f
                .debug_struct("DaemonRequest::SshAgentSetLease")
                .field("db_path", db_path)
                .field("lease_ttl_secs", lease_ttl_secs)
                .finish(),
        }
    }
}

/// Non-secret metadata describing an unlocked `.vgdb` held by `vaelguard-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockedDbDto {
    /// Canonical `.vgdb` path.
    pub path: PathBuf,
    /// Whether this database enforces strict `FIPS_MODE`.
    pub fips_mode: bool,
    /// Whether this database uses the `VGDB1` whole-file encrypted container.
    pub is_vgdb1: bool,
}

/// Non-secret status summary returned by `Ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingStatus {
    /// Currently unlocked `.vgdb` paths.
    pub unlocked_dbs: Vec<PathBuf>,
    /// Whether an active clipboard clear lease is armed.
    pub clipboard_armed: bool,
    /// Per-DB container/FIPS metadata for unlocked `.vgdb` sessions.
    #[serde(default)]
    pub dbs: Vec<UnlockedDbDto>,
    /// Whether the daemon itself is running in strict `--fips` (`require_fips`) mode.
    #[serde(default)]
    pub fips_only: bool,
}

/// One attached remote server session advertised by [`SshAgentStatus`]
/// (never carries credentials).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAgentRemoteSessionDto {
    /// Remote vault UUID.
    pub vault_id: Id,
    /// Remote server base URL.
    pub base_url: String,
    /// Lease expiry as Unix seconds.
    pub expires_at_unix_secs: u64,
}

impl fmt::Debug for SshAgentRemoteSessionDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshAgentRemoteSessionDto")
            .field("vault_id", &self.vault_id)
            .field("base_url", &"[redacted]")
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .finish()
    }
}

/// Status of the dedicated OpenSSH `ssh-agent` listener and its leases.
///
/// Returned by `DaemonRequest::SshAgentStatus` over `human.sock` only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAgentStatus {
    /// Configured canonical ssh-agent socket path (`ssh-agent.sock` in the
    /// runtime dir). This is the configured path; the listener is bound
    /// only when `enabled == true` on Unix.
    pub socket_path: PathBuf,
    /// Whether the ssh-agent listener is enabled.
    pub enabled: bool,
    /// Number of identities from leased local `.vgdb` databases.
    pub local_identities: usize,
    /// Attached, non-expired remote sessions.
    pub remote_sessions: Vec<SshAgentRemoteSessionDto>,
}

/// Non-secret hardware/keyring discovery metadata for a single factor in an unlock slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorHintDto {
    /// Zero-based factor index in the slot's manifest.
    pub factor_idx: u8,
    /// Factor kind.
    pub kind: LocalFactorKind,
    /// `YubiKey` slot (`1` or `2`) when `kind == YubiKeyChallenge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yubikey_slot: Option<u8>,
    /// Domain-bound 32-byte `YubiKey` challenge when `kind == YubiKeyChallenge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yubikey_domain_challenge: Option<[u8; 32]>,
    /// Optional `YubiKey` serial hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yubikey_serial: Option<u32>,
    /// FIDO2 `hmac-secret` 32-byte salt when `kind == Fido2HmacSecret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido2_salt: Option<[u8; 32]>,
    /// FIDO2 `rp_id` hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido2_rp_id: Option<String>,
    /// FIDO2 `credential_id` bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido2_credential_id: Option<Vec<u8>>,
}

/// Non-secret discovery response for `DiscoverUnlockSlots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverSlotDto {
    /// Database ID hex.
    pub db_id_hex: String,
    /// Slot UUID.
    pub slot_id: Id,
    /// Slot label.
    pub slot_label: String,
    /// Ordered factor kinds required by this slot.
    pub factor_kinds: Vec<LocalFactorKind>,
    /// Per-factor non-secret hardware/keyring discovery hints.
    #[serde(default)]
    pub factors: Vec<FactorHintDto>,
}

/// Non-secret `VaultAgentPolicy` wire projection for `PolicyList`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AgentPolicyDto {
    /// Owning `vault_scope.id`.
    pub scope_id: Id,
    /// Owning vault identifier.
    pub vault_id: Id,
    /// Policy ID.
    pub id: Id,
    /// Policy name.
    pub name: String,
    /// Optional policy description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Effect (`allow` / `deny`).
    pub effect: GrantEffect,
    /// Optional group scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Id>,
    /// Whether descendant groups are also matched.
    #[serde(default)]
    pub include_subgroups: bool,
    /// Optional specific secret scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Id>,
    /// Optional path pattern.
    pub path_pattern: Option<String>,
    /// Optional tag key scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_key: Option<String>,
    /// Optional tag value scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_value: Option<String>,
    /// Capabilities.
    pub can_use: bool,
    /// Metadata read capability.
    pub can_read_meta: bool,
    /// Reveal capability.
    pub can_reveal: bool,
    /// Write capability.
    pub can_write: bool,
    /// Allowed commands.
    pub allowed_commands: Vec<String>,
    /// Allowed fields.
    pub allowed_fields: Vec<String>,
    /// Priority hint.
    #[serde(default)]
    pub priority: i64,
    /// Administrative disable flag.
    #[serde(default)]
    pub disabled: bool,
    /// Creation timestamp (RFC3339).
    #[serde(default)]
    pub created_at: String,
    /// Last update timestamp (RFC3339).
    #[serde(default)]
    pub updated_at: String,
    /// Optimistic row version.
    pub row_version: u64,
    /// Revoked timestamp if revoked.
    pub revoked_at: Option<String>,
}

impl AgentPolicyDto {
    /// Convert from [`VaultAgentPolicy`].
    ///
    /// # Errors
    /// Returns [`DaemonError`] on timestamp formatting failure.
    pub fn from_policy(p: &VaultAgentPolicy) -> Result<Self, DaemonError> {
        Ok(Self {
            scope_id: p.scope_id,
            vault_id: p.vault_id,
            id: p.id,
            name: p.name.clone(),
            description: p.description.clone(),
            effect: p.effect,
            group_id: p.group_id,
            include_subgroups: p.include_subgroups,
            secret_id: p.secret_id,
            path_pattern: p.path_pattern.clone(),
            tag_key: p.tag_key.clone(),
            tag_value: p.tag_value.clone(),
            can_use: p.can_use,
            can_read_meta: p.can_read_meta,
            can_reveal: p.can_reveal,
            can_write: p.can_write,
            allowed_commands: p.allowed_commands.clone(),
            allowed_fields: p.allowed_fields.clone(),
            priority: p.priority,
            disabled: p.disabled,
            created_at: format_rfc3339_micros(p.created_at)?,
            updated_at: format_rfc3339_micros(p.updated_at)?,
            row_version: p.row_version,
            revoked_at: p.revoked_at.map(format_rfc3339_micros).transpose()?,
        })
    }
}

/// Output captured from a hardened `AgentExec` child process (combined stdout+stderr bounded
/// under `MAX_FRAME_PAYLOAD_BYTES - 64`, stored in zeroizing buffers).
#[derive(Clone, PartialEq, Eq)]
pub struct AgentExecOutput {
    /// Process exit code (`None` if terminated by signal).
    pub exit_code: Option<i32>,
    /// Captured stdout bytes (zeroizing, combined cap `<= MAX_EXEC_COMBINED_OUTPUT_BYTES`).
    pub stdout: Zeroizing<Vec<u8>>,
    /// Captured stderr bytes (zeroizing, combined cap `<= MAX_EXEC_COMBINED_OUTPUT_BYTES`).
    pub stderr: Zeroizing<Vec<u8>>,
    /// Whether stdout or stderr was truncated at the combined output cap.
    pub truncated: bool,
}

impl fmt::Debug for AgentExecOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentExecOutput")
            .field("exit_code", &self.exit_code)
            .field("stdout_len", &self.stdout.len())
            .field("stdout", &"[redacted]")
            .field("stderr_len", &self.stderr.len())
            .field("stderr", &"[redacted]")
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Error payload returned in `Opcode::ResponseErr` frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Sanitized HTTP-style status code.
    pub code: u16,
    /// Sanitized static message (never echoes secrets or paths).
    pub message: String,
}

/// Typed response returned by `DaemonClient` calls and `DaemonServer` handlers.
#[allow(clippy::large_enum_variant)]
pub enum DaemonResponse {
    /// Empty acknowledgment (`LockDb`, `LockAll`, `Shutdown`, `DeleteSecret`, `ClipboardSet`, `ClipboardClear`, `PolicyRevoke`, `PolicyUpsert`).
    Ack,
    /// `Ping` status.
    Ping(PingStatus),
    /// `DiscoverUnlockSlots` result.
    Slots(Vec<DiscoverSlotDto>),
    /// `UnlockDb` result (`db_id_hex`).
    Unlocked {
        /// Stable 16-byte database ID hex.
        db_id_hex: String,
    },
    /// `ListVaults` result.
    Vaults(Vec<VaultDto>),
    /// `ListSecrets` result.
    SecretsList(Vec<SecretSummaryDto>),
    /// `GetSecret` / `AgentReadMeta` result.
    SecretDetail(SecretDetailDto),
    /// `RevealSecret` result (Mark 2 revealed value, notes, and fields).
    RevealedSecret(RevealedLocalSecret),
    /// `PutSecret` result.
    PutSecretResult(SecretSummaryDto),
    /// `ComputeOtp` result (`SecretText`).
    Otp {
        /// 6- or 8-digit OTP code (`SecretText`).
        code: SecretText,
        /// Remaining seconds for TOTP (`None` for HOTP).
        remaining_secs: Option<u16>,
        /// Period seconds for TOTP (`None` for HOTP).
        period_secs: Option<u16>,
    },
    /// `PolicyList` result.
    Policies(Vec<AgentPolicyDto>),
    /// `IssueAgentToken` result (raw `vgc_*` token returned ONCE in `SecretText`).
    IssuedToken {
        /// Token UUID.
        token_id: Id,
        /// Public 16-char `vgc_*` lookup prefix.
        token_prefix: String,
        /// Raw `vgc_*` secret token (`SecretText`).
        raw_token: SecretText,
    },
    /// `AgentExec` child process output.
    ExecOutput(AgentExecOutput),
    /// `AgentReveal` extracted secret field bytes (`SecretBytes`).
    AgentSecret(SecretBytes),
    /// `SshAgentStatus` result.
    SshAgentStatus(SshAgentStatus),
}

impl fmt::Debug for DaemonResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ack => f.write_str("DaemonResponse::Ack"),
            Self::Ping(st) => f.debug_tuple("DaemonResponse::Ping").field(st).finish(),
            Self::Slots(s) => f.debug_tuple("DaemonResponse::Slots").field(s).finish(),
            Self::Unlocked { db_id_hex } => f
                .debug_struct("DaemonResponse::Unlocked")
                .field("db_id_hex", db_id_hex)
                .finish(),
            Self::Vaults(v) => f
                .debug_struct("DaemonResponse::Vaults")
                .field("count", &v.len())
                .finish(),
            Self::SecretsList(i) => f
                .debug_struct("DaemonResponse::SecretsList")
                .field("count", &i.len())
                .finish(),
            Self::SecretDetail(d) => f
                .debug_struct("DaemonResponse::SecretDetail")
                .field("secret_id", &d.secret.id)
                .finish(),
            Self::RevealedSecret(r) => f
                .debug_struct("DaemonResponse::RevealedSecret")
                .field("secret_id", &r.secret_id)
                .field("row_version", &r.row_version)
                .field("value", &"[redacted]")
                .finish(),
            Self::PutSecretResult(s) => f
                .debug_struct("DaemonResponse::PutSecretResult")
                .field("secret_id", &s.id)
                .finish(),
            Self::Otp {
                remaining_secs,
                period_secs,
                ..
            } => f
                .debug_struct("DaemonResponse::Otp")
                .field("code", &"[redacted]")
                .field("remaining_secs", remaining_secs)
                .field("period_secs", period_secs)
                .finish(),
            Self::Policies(p) => f
                .debug_struct("DaemonResponse::Policies")
                .field("count", &p.len())
                .finish(),
            Self::IssuedToken {
                token_id,
                token_prefix,
                ..
            } => f
                .debug_struct("DaemonResponse::IssuedToken")
                .field("token_id", token_id)
                .field("token_prefix", token_prefix)
                .field("raw_token", &"[redacted]")
                .finish(),
            Self::ExecOutput(eo) => f
                .debug_tuple("DaemonResponse::ExecOutput")
                .field(eo)
                .finish(),
            Self::AgentSecret(_) => f
                .debug_tuple("DaemonResponse::AgentSecret")
                .field(&"[redacted]")
                .finish(),
            Self::SshAgentStatus(status) => f
                .debug_struct("DaemonResponse::SshAgentStatus")
                .field("socket_path", &status.socket_path)
                .field("enabled", &status.enabled)
                .field("local_identities", &status.local_identities)
                .field("remote_sessions_len", &status.remote_sessions.len())
                .finish(),
        }
    }
}

// ============================================================================
// Request Encoding / Decoding (Zero bare Strings for secrets!)
// ============================================================================

/// Bounded [`std::io::Write`] target for secret-bearing JSON encoding.
///
/// Preallocates the full `MAX_FRAME_PAYLOAD_BYTES` (256 KiB) capacity up
/// front, so serialization never reallocates: a [`Zeroizing`] buffer that
/// cannot grow can never leave an unzeroized heap fragment behind. Writes
/// that would exceed the frame bound are rejected instead of growing.
struct BoundedZeroizingWriter {
    inner: Zeroizing<Vec<u8>>,
}

impl BoundedZeroizingWriter {
    fn new() -> Self {
        Self {
            inner: Zeroizing::new(Vec::with_capacity(MAX_FRAME_PAYLOAD_BYTES)),
        }
    }
}

impl std::io::Write for BoundedZeroizingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self
            .inner
            .len()
            .checked_add(buf.len())
            .is_none_or(|n| n > MAX_FRAME_PAYLOAD_BYTES)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "body exceeds 256 KiB frame bound",
            ));
        }
        self.inner.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl DaemonRequest {
    /// Wire [`Opcode`] for this request.
    #[must_use]
    pub const fn opcode(&self) -> Opcode {
        match self {
            Self::Ping => Opcode::Ping,
            Self::DiscoverUnlockSlots { .. } => Opcode::DiscoverUnlockSlots,
            Self::UnlockDb { .. } => Opcode::UnlockDb,
            Self::LockDb { .. } => Opcode::LockDb,
            Self::LockAll => Opcode::LockAll,
            Self::Shutdown => Opcode::Shutdown,
            Self::ListVaults { .. } => Opcode::ListVaults,
            Self::ListSecrets { .. } => Opcode::ListSecrets,
            Self::GetSecret { .. } => Opcode::GetSecret,
            Self::RevealSecret { .. } => Opcode::RevealSecret,
            Self::PutSecret { .. } => Opcode::PutSecret,
            Self::DeleteSecret { .. } => Opcode::DeleteSecret,
            Self::ComputeOtp { .. } => Opcode::ComputeOtp,
            Self::ClipboardSet { .. } => Opcode::ClipboardSet,
            Self::ClipboardClear => Opcode::ClipboardClear,
            Self::PolicyList { .. } => Opcode::PolicyList,
            Self::PolicyUpsert { .. } => Opcode::PolicyUpsert,
            Self::PolicyRevoke { .. } => Opcode::PolicyRevoke,
            Self::IssueAgentToken { .. } => Opcode::IssueAgentToken,
            Self::AgentExec { .. } => Opcode::AgentExec,
            Self::AgentReadMeta { .. } => Opcode::AgentReadMeta,
            Self::AgentReveal { .. } => Opcode::AgentReveal,
            Self::SshAgentStatus => Opcode::SshAgentStatus,
            Self::SshAgentAttachRemote { .. } => Opcode::SshAgentAttachRemote,
            Self::SshAgentDetachRemote { .. } => Opcode::SshAgentDetachRemote,
            Self::SshAgentSetLease { .. } => Opcode::SshAgentSetLease,
        }
    }

    /// Encode request body into a single exact-sized zeroizing buffer (no bare `String` and zero
    /// heap reallocations after writing secrets).
    ///
    /// # Errors
    /// Returns [`DaemonError::Protocol`] if fields exceed frame bounds or encoding fails.
    #[allow(clippy::too_many_lines)]
    pub fn encode_body(&self) -> Result<Zeroizing<Vec<u8>>, DaemonError> {
        let check_u16 = |len: usize| -> Result<usize, DaemonError> {
            u16::try_from(len)
                .map(|_| len)
                .map_err(|_| DaemonError::Protocol("field exceeds u16"))
        };
        let check_u32 = |len: usize| -> Result<usize, DaemonError> {
            u32::try_from(len)
                .map(|_| len)
                .map_err(|_| DaemonError::Protocol("field exceeds u32"))
        };
        let checked_total = |len: usize| -> Result<usize, DaemonError> {
            if len > MAX_FRAME_PAYLOAD_BYTES {
                return Err(DaemonError::Protocol("body exceeds 256 KiB"));
            }
            Ok(len)
        };

        match self {
            Self::Ping
            | Self::LockAll
            | Self::Shutdown
            | Self::ClipboardClear
            | Self::SshAgentStatus => Ok(Zeroizing::new(Vec::new())),
            Self::DiscoverUnlockSlots {
                db_path,
                litestream,
            } => {
                let json = serde_json::to_vec(&(db_path, litestream))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::UnlockDb {
                db_path,
                slot_id,
                idle_ttl_secs,
                litestream,
                require_fips,
                factors,
            } => {
                let p_str = db_path
                    .to_str()
                    .ok_or(DaemonError::InvalidInput("db_path must be UTF-8"))?;
                let cnt = u8::try_from(factors.len())
                    .map_err(|_| DaemonError::InvalidInput("too many factors"))?;
                let mut total = 2usize
                    + check_u16(p_str.len())?
                    + if slot_id.is_some() { 17 } else { 1 }
                    + if idle_ttl_secs.is_some() { 9 } else { 1 }
                    + 1
                    + 1
                    + 1;
                for f in factors {
                    let f_len = match f {
                        WireFactorInput::Password(s) => 1 + 4 + check_u32(s.expose().len())?,
                        WireFactorInput::KeyFilePath(p) => {
                            let s = p
                                .to_str()
                                .ok_or(DaemonError::InvalidInput("keyfile path must be UTF-8"))?;
                            1 + 1 + 4 + check_u32(s.len())?
                        }
                        WireFactorInput::KeyFileBytes(b) => {
                            1 + 1 + 4 + check_u32(b.expose().len())?
                        }
                        WireFactorInput::Fido2HmacSecret(_)
                        | WireFactorInput::OsKeyring(_)
                        | WireFactorInput::Recovery(_) => 1 + 32,
                        WireFactorInput::YubiKeyResponse(_) => 1 + 20,
                    };
                    total = total
                        .checked_add(f_len)
                        .ok_or(DaemonError::Protocol("frame size overflow"))?;
                }
                let total = checked_total(total)?;

                let mut out = Zeroizing::new(Vec::with_capacity(total));
                push_u16_bytes(&mut out, p_str.as_bytes())?;
                push_opt_id(&mut out, *slot_id);
                push_opt_u64(&mut out, *idle_ttl_secs);
                out.push(u8::from(*litestream));
                out.push(u8::from(*require_fips));
                out.push(cnt);
                for f in factors {
                    match f {
                        WireFactorInput::Password(s) => {
                            out.push(LocalFactorKind::Password.to_byte());
                            push_u32_bytes(&mut out, s.expose())?;
                        }
                        WireFactorInput::KeyFilePath(p) => {
                            out.push(LocalFactorKind::KeyFile.to_byte());
                            out.push(0);
                            let s = p
                                .to_str()
                                .ok_or(DaemonError::InvalidInput("keyfile path must be UTF-8"))?;
                            push_u32_bytes(&mut out, s.as_bytes())?;
                        }
                        WireFactorInput::KeyFileBytes(b) => {
                            out.push(LocalFactorKind::KeyFile.to_byte());
                            out.push(1);
                            push_u32_bytes(&mut out, b.expose())?;
                        }
                        WireFactorInput::Fido2HmacSecret(k) => {
                            out.push(LocalFactorKind::Fido2HmacSecret.to_byte());
                            out.extend_from_slice(k.expose());
                        }
                        WireFactorInput::OsKeyring(k) => {
                            out.push(LocalFactorKind::OsKeyring.to_byte());
                            out.extend_from_slice(k.expose());
                        }
                        WireFactorInput::Recovery(k) => {
                            out.push(LocalFactorKind::Recovery.to_byte());
                            out.extend_from_slice(k.expose());
                        }
                        WireFactorInput::YubiKeyResponse(r) => {
                            out.push(LocalFactorKind::YubiKeyChallenge.to_byte());
                            out.extend_from_slice(r.expose());
                        }
                    }
                }
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::LockDb { db_path } | Self::ListVaults { db_path } => {
                let json = serde_json::to_vec(&db_path)
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::ListSecrets {
                db_path,
                vault_slug,
                secret_type,
                include_deleted,
                query,
            } => {
                let json =
                    serde_json::to_vec(&(db_path, vault_slug, secret_type, include_deleted, query))
                        .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::GetSecret {
                db_path,
                vault_slug,
                secret_id,
            } => {
                let json = serde_json::to_vec(&(db_path, vault_slug, secret_id))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::RevealSecret {
                db_path,
                vault_slug,
                secret_id,
                version_num,
            } => {
                let json = serde_json::to_vec(&(db_path, vault_slug, secret_id, version_num))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::PutSecret {
                db_path,
                vault_slug,
                write,
            } => {
                // Mark 2 DTOs carry secret values in redacted wire wrappers
                // (`WireSecretBytes`/`WireSecretText`); serialize directly
                // into a preallocated, bounded zeroizing buffer so the
                // JSON body (which embeds secret values) never passes
                // through a bare, reallocating `Vec<u8>`.
                let mut writer = BoundedZeroizingWriter::new();
                {
                    let mut serializer = serde_json::Serializer::new(&mut writer);
                    (db_path, vault_slug, write)
                        .serialize(&mut serializer)
                        .map_err(|_| DaemonError::Protocol("encode failed"))?;
                }
                let _ = checked_total(writer.inner.len())?;
                Ok(writer.inner)
            }
            Self::DeleteSecret {
                db_path,
                vault_slug,
                secret_id,
                expected_row_version,
                purge,
            } => {
                let json = serde_json::to_vec(&(
                    db_path,
                    vault_slug,
                    secret_id,
                    expected_row_version,
                    purge,
                ))
                .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::ComputeOtp {
                db_path,
                vault_slug,
                secret_id,
                is_hotp,
                unix_secs,
            } => {
                let json =
                    serde_json::to_vec(&(db_path, vault_slug, secret_id, is_hotp, unix_secs))
                        .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::ClipboardSet { secret, ttl_secs } => {
                let sec_len = check_u32(secret.as_bytes().len())?;
                let total = checked_total(
                    if ttl_secs.is_some() { 9usize } else { 1usize }
                        .checked_add(4)
                        .and_then(|n| n.checked_add(sec_len))
                        .ok_or(DaemonError::Protocol("frame size overflow"))?,
                )?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                push_opt_u64(&mut out, *ttl_secs);
                push_u32_bytes(&mut out, secret.as_bytes())?;
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::PolicyList {
                db_path,
                vault_slug,
                include_revoked,
            } => {
                let json = serde_json::to_vec(&(db_path, vault_slug, include_revoked))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::PolicyUpsert {
                db_path,
                vault_slug,
                policy,
            } => {
                let json = serde_json::to_vec(&(db_path, vault_slug, policy))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::PolicyRevoke {
                db_path,
                vault_slug,
                policy_id,
                expected_row_version,
            } => {
                let json =
                    serde_json::to_vec(&(db_path, vault_slug, policy_id, expected_row_version))
                        .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::IssueAgentToken {
                db_path,
                vault_slug,
                label,
                policy_ids,
                expires_at,
                max_uses,
            } => {
                let exp = expires_at.map(format_rfc3339_micros).transpose()?;
                let json =
                    serde_json::to_vec(&(db_path, vault_slug, label, policy_ids, exp, max_uses))
                        .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::AgentExec {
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
                let meta: Vec<(&str, &str)> = bindings
                    .iter()
                    .map(|b| (b.env_var.as_str(), b.vg_uri.as_str()))
                    .collect();
                let json = serde_json::to_vec(&(
                    db_path,
                    vault_slug,
                    meta,
                    program,
                    args,
                    extra_env,
                    cwd,
                    timeout_secs,
                    require_fips,
                ))
                .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let tok_len = check_u16(token.as_bytes().len())?;
                let json_len = check_u32(json.len())?;
                let total = checked_total(
                    2usize
                        .checked_add(tok_len)
                        .and_then(|n| n.checked_add(4))
                        .and_then(|n| n.checked_add(json_len))
                        .ok_or(DaemonError::Protocol("frame size overflow"))?,
                )?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                push_u16_bytes(&mut out, token.as_bytes())?;
                push_u32_bytes(&mut out, &json)?;
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::AgentReadMeta {
                db_path,
                vault_slug,
                token,
                vg_uri,
            }
            | Self::AgentReveal {
                db_path,
                vault_slug,
                token,
                vg_uri,
            } => {
                let json = serde_json::to_vec(&(db_path, vault_slug, vg_uri))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let tok_len = check_u16(token.as_bytes().len())?;
                let json_len = check_u32(json.len())?;
                let total = checked_total(
                    2usize
                        .checked_add(tok_len)
                        .and_then(|n| n.checked_add(4))
                        .and_then(|n| n.checked_add(json_len))
                        .ok_or(DaemonError::Protocol("frame size overflow"))?,
                )?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                push_u16_bytes(&mut out, token.as_bytes())?;
                push_u32_bytes(&mut out, &json)?;
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::SshAgentAttachRemote {
                base_url,
                vault_id,
                api_key,
                lease_ttl_secs,
            } => {
                // Binary layout: api_key flag (+ u16 secret) || u32 json len || json meta.
                // The API key never travels as a bare JSON string.
                let json = serde_json::to_vec(&(base_url, vault_id, lease_ttl_secs))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let key_len = api_key
                    .as_ref()
                    .map(|k| check_u16(k.as_bytes().len()))
                    .transpose()?;
                let total = checked_total(
                    1usize
                        .checked_add(key_len.map_or(0, |n| 2 + n))
                        .and_then(|n| n.checked_add(4))
                        .and_then(|n| n.checked_add(json.len()))
                        .ok_or(DaemonError::Protocol("frame size overflow"))?,
                )?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                match api_key {
                    Some(key) => {
                        out.push(1);
                        push_u16_bytes(&mut out, key.as_bytes())?;
                    }
                    None => out.push(0),
                }
                push_u32_bytes(&mut out, &json)?;
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::SshAgentDetachRemote { vault_id } => {
                let json = serde_json::to_vec(vault_id)
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
            Self::SshAgentSetLease {
                db_path,
                lease_ttl_secs,
            } => {
                let json = serde_json::to_vec(&(db_path, lease_ttl_secs))
                    .map_err(|_| DaemonError::Protocol("encode failed"))?;
                let _ = checked_total(json.len())?;
                Ok(Zeroizing::new(json))
            }
        }
    }
}

/// Pure, bounded request body decoder exposed for `daemon_ipc_frame` fuzzing and server dispatch.
///
/// # Errors
/// Returns [`DaemonError::Protocol`] if `opcode` is unknown/response-only or `body` is malformed.
#[allow(clippy::too_many_lines)]
pub fn decode_request(opcode: u16, body: &[u8]) -> Result<DaemonRequest, DaemonError> {
    if body.len() > MAX_FRAME_PAYLOAD_BYTES {
        return Err(DaemonError::Protocol("body exceeds 256 KiB"));
    }
    let op = Opcode::from_u16(opcode).ok_or(DaemonError::Protocol("unknown opcode"))?;
    match op {
        Opcode::Ping => {
            if !body.is_empty() {
                return Err(DaemonError::Protocol("trailing bytes in Ping"));
            }
            Ok(DaemonRequest::Ping)
        }
        Opcode::LockAll => {
            if !body.is_empty() {
                return Err(DaemonError::Protocol("trailing bytes in LockAll"));
            }
            Ok(DaemonRequest::LockAll)
        }
        Opcode::Shutdown => {
            if !body.is_empty() {
                return Err(DaemonError::Protocol("trailing bytes in Shutdown"));
            }
            Ok(DaemonRequest::Shutdown)
        }
        Opcode::ClipboardClear => {
            if !body.is_empty() {
                return Err(DaemonError::Protocol("trailing bytes in ClipboardClear"));
            }
            Ok(DaemonRequest::ClipboardClear)
        }
        Opcode::DiscoverUnlockSlots => {
            let (db_path, litestream): (PathBuf, bool) =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::DiscoverUnlockSlots {
                db_path,
                litestream,
            })
        }
        Opcode::UnlockDb => {
            let mut r = BinReader::new(body);
            let db_path_str = r.read_u16_str(1, 4096)?;
            let slot_id = r.read_opt_id()?;
            let idle_ttl_secs = r.read_opt_u64()?;
            let litestream = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(DaemonError::Protocol("invalid bool")),
            };
            let require_fips = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(DaemonError::Protocol("invalid bool")),
            };
            let count = usize::from(r.read_u8()?);
            if !(1..=8).contains(&count) {
                return Err(DaemonError::Protocol("factor count outside 1..=8"));
            }
            let mut factors = Vec::with_capacity(count);
            for _ in 0..count {
                let kind = LocalFactorKind::from_byte(r.read_u8()?)
                    .ok_or(DaemonError::Protocol("unknown factor kind"))?;
                let f = match kind {
                    LocalFactorKind::Password => {
                        WireFactorInput::Password(r.read_u32_secret_bytes(4096)?)
                    }
                    LocalFactorKind::KeyFile => match r.read_u8()? {
                        0 => {
                            let len = usize::try_from(r.read_u32()?)
                                .map_err(|_| DaemonError::Protocol("bad length"))?;
                            if len == 0 || len > 4096 {
                                return Err(DaemonError::Protocol("invalid keyfile path len"));
                            }
                            let s = std::str::from_utf8(r.take(len)?)
                                .map_err(|_| DaemonError::Protocol("invalid utf8"))?;
                            WireFactorInput::KeyFilePath(PathBuf::from(s))
                        }
                        1 => WireFactorInput::KeyFileBytes(
                            r.read_u32_secret_bytes(MAX_FRAME_PAYLOAD_BYTES)?,
                        ),
                        _ => return Err(DaemonError::Protocol("invalid keyfile variant")),
                    },
                    LocalFactorKind::Fido2HmacSecret => {
                        WireFactorInput::Fido2HmacSecret(r.read_key_bytes()?)
                    }
                    LocalFactorKind::OsKeyring => WireFactorInput::OsKeyring(r.read_key_bytes()?),
                    LocalFactorKind::Recovery => WireFactorInput::Recovery(r.read_key_bytes()?),
                    LocalFactorKind::YubiKeyChallenge => {
                        let resp = YubiKeyResponse::from_slice(r.take(20)?)
                            .ok_or(DaemonError::Protocol("invalid yubikey len"))?;
                        WireFactorInput::YubiKeyResponse(resp)
                    }
                };
                factors.push(f);
            }
            r.finish()?;
            Ok(DaemonRequest::UnlockDb {
                db_path: PathBuf::from(db_path_str),
                slot_id,
                idle_ttl_secs,
                litestream,
                require_fips,
                factors,
            })
        }
        Opcode::LockDb => {
            let db_path: PathBuf =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::LockDb { db_path })
        }
        Opcode::ListVaults => {
            let db_path: PathBuf =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::ListVaults { db_path })
        }
        Opcode::ListSecrets => {
            let (db_path, vault_slug, secret_type, include_deleted, query): (
                PathBuf,
                String,
                Option<String>,
                bool,
                Option<String>,
            ) = serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::ListSecrets {
                db_path,
                vault_slug,
                secret_type,
                include_deleted,
                query,
            })
        }
        Opcode::GetSecret => {
            let (db_path, vault_slug, secret_id): (PathBuf, String, Id) =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::GetSecret {
                db_path,
                vault_slug,
                secret_id,
            })
        }
        Opcode::RevealSecret => {
            let (db_path, vault_slug, secret_id, version_num): (PathBuf, String, Id, Option<u64>) =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::RevealSecret {
                db_path,
                vault_slug,
                secret_id,
                version_num,
            })
        }
        Opcode::PutSecret => {
            let (db_path, vault_slug, write): (PathBuf, String, SecretWriteInput) =
                serde_json::from_slice(body)
                    .map_err(|_| DaemonError::Protocol("invalid PutSecret JSON"))?;
            Ok(DaemonRequest::PutSecret {
                db_path,
                vault_slug,
                write,
            })
        }
        Opcode::DeleteSecret => {
            let (db_path, vault_slug, secret_id, expected_row_version, purge): (
                PathBuf,
                String,
                Id,
                u64,
                bool,
            ) = serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::DeleteSecret {
                db_path,
                vault_slug,
                secret_id,
                expected_row_version,
                purge,
            })
        }
        Opcode::ComputeOtp => {
            let (db_path, vault_slug, secret_id, is_hotp, unix_secs): (
                PathBuf,
                String,
                Id,
                bool,
                u64,
            ) = serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::ComputeOtp {
                db_path,
                vault_slug,
                secret_id,
                is_hotp,
                unix_secs,
            })
        }
        Opcode::ClipboardSet => {
            let mut r = BinReader::new(body);
            let ttl_secs = r.read_opt_u64()?;
            let secret = r.read_u32_secret_text(MAX_FRAME_PAYLOAD_BYTES)?;
            r.finish()?;
            Ok(DaemonRequest::ClipboardSet { secret, ttl_secs })
        }
        Opcode::PolicyList => {
            let (db_path, vault_slug, include_revoked): (PathBuf, String, bool) =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::PolicyList {
                db_path,
                vault_slug,
                include_revoked,
            })
        }
        Opcode::PolicyUpsert => {
            let (db_path, vault_slug, policy): (PathBuf, String, PolicyUpsertInput) =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::PolicyUpsert {
                db_path,
                vault_slug,
                policy,
            })
        }
        Opcode::PolicyRevoke => {
            let (db_path, vault_slug, policy_id, expected_row_version): (PathBuf, String, Id, u64) =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::PolicyRevoke {
                db_path,
                vault_slug,
                policy_id,
                expected_row_version,
            })
        }
        Opcode::IssueAgentToken => {
            let (db_path, vault_slug, label, policy_ids, exp_str, max_uses): (
                PathBuf,
                String,
                String,
                Vec<Id>,
                Option<String>,
                Option<u64>,
            ) = serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            let expires_at = exp_str
                .as_deref()
                .map(parse_rfc3339_micros)
                .transpose()
                .map_err(|_| DaemonError::Protocol("invalid expires_at"))?;
            Ok(DaemonRequest::IssueAgentToken {
                db_path,
                vault_slug,
                label,
                policy_ids,
                expires_at,
                max_uses,
            })
        }
        Opcode::AgentExec => {
            #[allow(clippy::type_complexity)]
            #[derive(Deserialize)]
            #[serde(untagged)]
            enum AgentExecMetaWire {
                WithFips(
                    PathBuf,
                    String,
                    Vec<(String, String)>,
                    String,
                    Vec<String>,
                    Vec<(String, String)>,
                    Option<PathBuf>,
                    u64,
                    bool,
                ),
                Legacy(
                    PathBuf,
                    String,
                    Vec<(String, String)>,
                    String,
                    Vec<String>,
                    Vec<(String, String)>,
                    Option<PathBuf>,
                    u64,
                ),
            }
            let mut r = BinReader::new(body);
            let token = r.read_u16_secret_text(1, 256)?;
            let meta_bytes = r.read_u32_slice(MAX_FRAME_PAYLOAD_BYTES)?;
            r.finish()?;
            let (
                db_path,
                vault_slug,
                raw_bindings,
                program,
                args,
                extra_env,
                cwd,
                timeout_secs,
                require_fips,
            ) = match serde_json::from_slice::<AgentExecMetaWire>(meta_bytes)
                .map_err(|_| DaemonError::Protocol("invalid AgentExec JSON"))?
            {
                AgentExecMetaWire::WithFips(
                    db_path,
                    vault_slug,
                    raw_bindings,
                    program,
                    args,
                    extra_env,
                    cwd,
                    timeout_secs,
                    require_fips,
                ) => (
                    db_path,
                    vault_slug,
                    raw_bindings,
                    program,
                    args,
                    extra_env,
                    cwd,
                    timeout_secs,
                    require_fips,
                ),
                AgentExecMetaWire::Legacy(
                    db_path,
                    vault_slug,
                    raw_bindings,
                    program,
                    args,
                    extra_env,
                    cwd,
                    timeout_secs,
                ) => (
                    db_path,
                    vault_slug,
                    raw_bindings,
                    program,
                    args,
                    extra_env,
                    cwd,
                    timeout_secs,
                    false,
                ),
            };
            if raw_bindings.len() > 32 || args.len() > 128 || extra_env.len() > 64 {
                return Err(DaemonError::Protocol("AgentExec collection limit exceeded"));
            }
            let bindings = raw_bindings
                .into_iter()
                .map(|(env_var, vg_uri)| AgentEnvBinding { env_var, vg_uri })
                .collect();
            Ok(DaemonRequest::AgentExec {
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
            })
        }
        Opcode::AgentReadMeta => {
            let mut r = BinReader::new(body);
            let token = r.read_u16_secret_text(1, 256)?;
            let meta_bytes = r.read_u32_slice(MAX_FRAME_PAYLOAD_BYTES)?;
            r.finish()?;
            let (db_path, vault_slug, vg_uri): (PathBuf, String, String) =
                serde_json::from_slice(meta_bytes)
                    .map_err(|_| DaemonError::Protocol("invalid AgentReadMeta JSON"))?;
            Ok(DaemonRequest::AgentReadMeta {
                db_path,
                vault_slug,
                token,
                vg_uri,
            })
        }
        Opcode::AgentReveal => {
            let mut r = BinReader::new(body);
            let token = r.read_u16_secret_text(1, 256)?;
            let meta_bytes = r.read_u32_slice(MAX_FRAME_PAYLOAD_BYTES)?;
            r.finish()?;
            let (db_path, vault_slug, vg_uri): (PathBuf, String, String) =
                serde_json::from_slice(meta_bytes)
                    .map_err(|_| DaemonError::Protocol("invalid AgentReveal JSON"))?;
            Ok(DaemonRequest::AgentReveal {
                db_path,
                vault_slug,
                token,
                vg_uri,
            })
        }
        Opcode::SshAgentStatus => {
            if !body.is_empty() {
                return Err(DaemonError::Protocol("trailing bytes in SshAgentStatus"));
            }
            Ok(DaemonRequest::SshAgentStatus)
        }
        Opcode::SshAgentAttachRemote => {
            let mut r = BinReader::new(body);
            let api_key = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u16_secret_text(1, 1024)?),
                _ => return Err(DaemonError::Protocol("invalid api_key flag")),
            };
            let meta_bytes = r.read_u32_slice(MAX_FRAME_PAYLOAD_BYTES)?;
            r.finish()?;
            let (base_url, vault_id, lease_ttl_secs): (String, Id, u64) =
                serde_json::from_slice(meta_bytes)
                    .map_err(|_| DaemonError::Protocol("invalid SshAgentAttachRemote JSON"))?;
            if base_url.len() > 2048 {
                return Err(DaemonError::Protocol("base_url exceeds bound"));
            }
            Ok(DaemonRequest::SshAgentAttachRemote {
                base_url,
                vault_id,
                api_key,
                lease_ttl_secs,
            })
        }
        Opcode::SshAgentDetachRemote => {
            let vault_id: Option<Id> =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::SshAgentDetachRemote { vault_id })
        }
        Opcode::SshAgentSetLease => {
            let (db_path, lease_ttl_secs): (Option<PathBuf>, u64) =
                serde_json::from_slice(body).map_err(|_| DaemonError::Protocol("invalid JSON"))?;
            Ok(DaemonRequest::SshAgentSetLease {
                db_path,
                lease_ttl_secs,
            })
        }
        Opcode::ResponseOk | Opcode::ResponseErr => Err(DaemonError::Protocol(
            "response opcode cannot be decoded as request",
        )),
    }
}

// ============================================================================
// Response Encoding / Decoding (Zero bare Strings for secrets!)
// ============================================================================

const RESP_ACK: u8 = 0x01;
const RESP_PING: u8 = 0x02;
const RESP_SLOTS: u8 = 0x03;
const RESP_UNLOCKED: u8 = 0x04;
const RESP_VAULTS: u8 = 0x05;
const RESP_ITEMS: u8 = 0x06;
const RESP_ITEM_DETAIL: u8 = 0x07;
const RESP_REVEALED_PAYLOAD: u8 = 0x08;
const RESP_PUT_ITEM: u8 = 0x09;
const RESP_OTP: u8 = 0x0A;
const RESP_POLICIES: u8 = 0x0B;
const RESP_ISSUED_TOKEN: u8 = 0x0C;
const RESP_EXEC_OUTPUT: u8 = 0x0D;
const RESP_AGENT_SECRET: u8 = 0x0E;
const RESP_SSH_AGENT_STATUS: u8 = 0x0F;

impl DaemonResponse {
    /// Encode response body into a single exact-sized zeroizing buffer (zero reallocations after
    /// writing secrets/tokens/OTPs/stdout).
    ///
    /// # Errors
    /// Returns [`DaemonError::Protocol`] on encoding failure or frame bound violation.
    #[allow(clippy::too_many_lines)]
    pub fn encode_body(&self) -> Result<Zeroizing<Vec<u8>>, DaemonError> {
        let check_u16 = |len: usize| -> Result<usize, DaemonError> {
            u16::try_from(len)
                .map(|_| len)
                .map_err(|_| DaemonError::Protocol("field exceeds u16"))
        };
        let check_u32 = |len: usize| -> Result<usize, DaemonError> {
            u32::try_from(len)
                .map(|_| len)
                .map_err(|_| DaemonError::Protocol("field exceeds u32"))
        };
        let encode_tagged_json =
            |tag: u8, json: Vec<u8>| -> Result<Zeroizing<Vec<u8>>, DaemonError> {
                let total = 1usize
                    .checked_add(json.len())
                    .filter(|&n| n <= MAX_FRAME_PAYLOAD_BYTES)
                    .ok_or(DaemonError::Protocol("response body exceeds 256 KiB"))?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                out.push(tag);
                out.extend_from_slice(&json);
                Ok(out)
            };

        match self {
            Self::Ack => Ok(Zeroizing::new(vec![RESP_ACK])),
            Self::Ping(st) => encode_tagged_json(
                RESP_PING,
                serde_json::to_vec(st).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::Slots(s) => encode_tagged_json(
                RESP_SLOTS,
                serde_json::to_vec(s).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::Unlocked { db_id_hex } => encode_tagged_json(
                RESP_UNLOCKED,
                serde_json::to_vec(db_id_hex)
                    .map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::Vaults(v) => encode_tagged_json(
                RESP_VAULTS,
                serde_json::to_vec(v).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::SecretsList(items) => encode_tagged_json(
                RESP_ITEMS,
                serde_json::to_vec(items).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::SecretDetail(d) => encode_tagged_json(
                RESP_ITEM_DETAIL,
                serde_json::to_vec(d).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::RevealedSecret(revealed) => {
                // Binary body: tag || secret_id(16) || row_version(u64le) ||
                // value(u32len+bytes) || notes_flag(u8[+u32len+bytes]) ||
                // field_count(u32le) || fields{ id, key(u16str), label(opt u16str),
                // type_hint(u16str), encrypted(u8), value(u32len+bytes) }.
                let mut total = 1usize + 16 + 8;
                total = total
                    .checked_add(4)
                    .and_then(|n| n.checked_add(revealed.value.expose().len()))
                    .ok_or(DaemonError::Protocol("frame size overflow"))?;
                total = total
                    .checked_add(1)
                    .ok_or(DaemonError::Protocol("overflow"))?;
                if let Some(notes) = &revealed.notes {
                    total = total
                        .checked_add(4)
                        .and_then(|n| n.checked_add(notes.as_bytes().len()))
                        .ok_or(DaemonError::Protocol("frame size overflow"))?;
                }
                total = total
                    .checked_add(4)
                    .ok_or(DaemonError::Protocol("overflow"))?;
                for field in &revealed.fields {
                    let mut field_len = 16
                        + 2
                        + field.field_key.len()
                        + 1
                        + 2
                        + field.type_hint.as_str().len()
                        + 1
                        + 4
                        + field.value.as_bytes().len();
                    if field.label.is_some() {
                        field_len += 2 + field.label.as_ref().map_or(0, String::len);
                    }
                    total = total
                        .checked_add(field_len)
                        .ok_or(DaemonError::Protocol("frame size overflow"))?;
                }
                let total = total
                    .checked_add(0)
                    .filter(|&n| n <= MAX_FRAME_PAYLOAD_BYTES)
                    .ok_or(DaemonError::Protocol("response body exceeds 256 KiB"))?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                out.push(RESP_REVEALED_PAYLOAD);
                out.extend_from_slice(revealed.secret_id.as_bytes());
                out.extend_from_slice(&revealed.row_version.to_le_bytes());
                push_u32_bytes(&mut out, revealed.value.expose())?;
                match &revealed.notes {
                    None => out.push(0),
                    Some(notes) => {
                        out.push(1);
                        push_u32_bytes(&mut out, notes.as_bytes())?;
                    }
                }
                let field_count = u32::try_from(revealed.fields.len())
                    .map_err(|_| DaemonError::Protocol("field count overflow"))?;
                out.extend_from_slice(&field_count.to_le_bytes());
                for field in &revealed.fields {
                    out.extend_from_slice(field.field_id.as_bytes());
                    push_u16_bytes(&mut out, field.field_key.as_bytes())?;
                    match &field.label {
                        None => out.push(0),
                        Some(label) => {
                            out.push(1);
                            push_u16_bytes(&mut out, label.as_bytes())?;
                        }
                    }
                    push_u16_bytes(&mut out, field.type_hint.as_str().as_bytes())?;
                    out.push(u8::from(field.encrypted));
                    push_u32_bytes(&mut out, field.value.as_bytes())?;
                }
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::PutSecretResult(s) => encode_tagged_json(
                RESP_PUT_ITEM,
                serde_json::to_vec(s).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::Otp {
                code,
                remaining_secs,
                period_secs,
            } => {
                let total = 1usize
                    + 2
                    + check_u16(code.as_bytes().len())?
                    + if remaining_secs.is_some() { 9 } else { 1 }
                    + if period_secs.is_some() { 9 } else { 1 };
                if total > MAX_FRAME_PAYLOAD_BYTES {
                    return Err(DaemonError::Protocol("response body exceeds 256 KiB"));
                }
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                out.push(RESP_OTP);
                push_u16_bytes(&mut out, code.as_bytes())?;
                push_opt_u64(&mut out, remaining_secs.map(u64::from));
                push_opt_u64(&mut out, period_secs.map(u64::from));
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::Policies(p) => encode_tagged_json(
                RESP_POLICIES,
                serde_json::to_vec(p).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::IssuedToken {
                token_id,
                token_prefix,
                raw_token,
            } => {
                let total = 1usize
                    + 16
                    + 2
                    + check_u16(token_prefix.len())?
                    + 2
                    + check_u16(raw_token.as_bytes().len())?;
                if total > MAX_FRAME_PAYLOAD_BYTES {
                    return Err(DaemonError::Protocol("response body exceeds 256 KiB"));
                }
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                out.push(RESP_ISSUED_TOKEN);
                out.extend_from_slice(token_id.as_bytes());
                push_u16_bytes(&mut out, token_prefix.as_bytes())?;
                push_u16_bytes(&mut out, raw_token.as_bytes())?;
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::ExecOutput(eo) => {
                let combined = eo
                    .stdout
                    .len()
                    .checked_add(eo.stderr.len())
                    .ok_or(DaemonError::Protocol("exec output overflow"))?;
                if combined > MAX_EXEC_COMBINED_OUTPUT_BYTES {
                    return Err(DaemonError::Protocol("exec output exceeds frame bound"));
                }
                let total = 1usize
                    + 1
                    + 4
                    + 1
                    + 4
                    + check_u32(eo.stdout.len())?
                    + 4
                    + check_u32(eo.stderr.len())?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                out.push(RESP_EXEC_OUTPUT);
                if let Some(code) = eo.exit_code {
                    out.push(1);
                    out.extend_from_slice(&code.to_le_bytes());
                } else {
                    out.push(0);
                    out.extend_from_slice(&0i32.to_le_bytes());
                }
                out.push(u8::from(eo.truncated));
                push_u32_bytes(&mut out, &eo.stdout)?;
                push_u32_bytes(&mut out, &eo.stderr)?;
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
            Self::SshAgentStatus(status) => encode_tagged_json(
                RESP_SSH_AGENT_STATUS,
                serde_json::to_vec(status).map_err(|_| DaemonError::Protocol("encode failed"))?,
            ),
            Self::AgentSecret(sec) => {
                let sec_len = check_u32(sec.expose().len())?;
                let total = 1usize
                    .checked_add(4)
                    .and_then(|n| n.checked_add(sec_len))
                    .filter(|&n| n <= MAX_FRAME_PAYLOAD_BYTES)
                    .ok_or(DaemonError::Protocol("response body exceeds 256 KiB"))?;
                let mut out = Zeroizing::new(Vec::with_capacity(total));
                out.push(RESP_AGENT_SECRET);
                push_u32_bytes(&mut out, sec.expose())?;
                debug_assert_eq!(out.len(), total);
                Ok(out)
            }
        }
    }

    /// Decode a `ResponseOk` body.
    ///
    /// # Errors
    /// Returns [`DaemonError::Protocol`] if malformed.
    #[allow(clippy::too_many_lines)]
    pub fn decode_body(body: &[u8]) -> Result<Self, DaemonError> {
        if body.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(DaemonError::Protocol("response body exceeds 256 KiB"));
        }
        let (&tag, rest) = body
            .split_first()
            .ok_or(DaemonError::Protocol("empty response body"))?;
        match tag {
            RESP_ACK => {
                if !rest.is_empty() {
                    return Err(DaemonError::Protocol("trailing bytes in Ack"));
                }
                Ok(Self::Ack)
            }
            RESP_PING => Ok(Self::Ping(
                serde_json::from_slice(rest).map_err(|_| DaemonError::Protocol("bad Ping"))?,
            )),
            RESP_SLOTS => Ok(Self::Slots(
                serde_json::from_slice(rest).map_err(|_| DaemonError::Protocol("bad Slots"))?,
            )),
            RESP_UNLOCKED => Ok(Self::Unlocked {
                db_id_hex: serde_json::from_slice(rest)
                    .map_err(|_| DaemonError::Protocol("bad Unlocked"))?,
            }),
            RESP_VAULTS => Ok(Self::Vaults(
                serde_json::from_slice(rest).map_err(|_| DaemonError::Protocol("bad Vaults"))?,
            )),
            RESP_ITEMS => Ok(Self::SecretsList(
                serde_json::from_slice(rest)
                    .map_err(|_| DaemonError::Protocol("bad SecretsList"))?,
            )),
            RESP_ITEM_DETAIL => Ok(Self::SecretDetail(
                serde_json::from_slice(rest)
                    .map_err(|_| DaemonError::Protocol("bad SecretDetail"))?,
            )),
            RESP_REVEALED_PAYLOAD => {
                let mut r = BinReader::new(rest);
                let secret_id = r.read_id()?;
                let row_version = r.read_u64()?;
                let value = r.read_u32_secret_bytes(MAX_FRAME_PAYLOAD_BYTES)?;
                let notes = match r.read_u8()? {
                    0 => None,
                    1 => Some(r.read_u32_secret_text(MAX_FRAME_PAYLOAD_BYTES)?),
                    _ => return Err(DaemonError::Protocol("invalid notes flag")),
                };
                let field_count = usize::try_from(r.read_u32()?)
                    .map_err(|_| DaemonError::Protocol("field count overflow"))?;
                if field_count > 1024 {
                    return Err(DaemonError::Protocol("field count exceeds bound"));
                }
                let mut fields = Vec::with_capacity(field_count);
                for _ in 0..field_count {
                    let field_id = r.read_id()?;
                    let field_key = r.read_u16_str(1, 1024)?;
                    let label = match r.read_u8()? {
                        0 => None,
                        1 => Some(r.read_u16_str(0, 4096)?),
                        _ => return Err(DaemonError::Protocol("invalid label flag")),
                    };
                    let type_hint_raw = r.read_u16_str(1, 64)?;
                    let type_hint = FieldTypeHint::parse(&type_hint_raw)
                        .map_err(|_| DaemonError::Protocol("invalid field type_hint"))?;
                    let encrypted = match r.read_u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(DaemonError::Protocol("invalid encrypted flag")),
                    };
                    let value = r.read_u32_secret_text(MAX_FRAME_PAYLOAD_BYTES)?;
                    fields.push(vaelguard_client::RevealedLocalField {
                        field_id,
                        field_key,
                        label,
                        type_hint,
                        encrypted,
                        value,
                    });
                }
                r.finish()?;
                Ok(Self::RevealedSecret(RevealedLocalSecret {
                    secret_id,
                    row_version,
                    value,
                    notes,
                    fields,
                }))
            }
            RESP_PUT_ITEM => Ok(Self::PutSecretResult(
                serde_json::from_slice(rest)
                    .map_err(|_| DaemonError::Protocol("bad PutSecretResult"))?,
            )),
            RESP_OTP => {
                let mut r = BinReader::new(rest);
                let code = r.read_u16_secret_text(6, 16)?;
                let remaining_secs = r
                    .read_opt_u64()?
                    .map(|v| u16::try_from(v).map_err(|_| DaemonError::Protocol("bad ttl")))
                    .transpose()?;
                let period_secs = r
                    .read_opt_u64()?
                    .map(|v| u16::try_from(v).map_err(|_| DaemonError::Protocol("bad period")))
                    .transpose()?;
                r.finish()?;
                Ok(Self::Otp {
                    code,
                    remaining_secs,
                    period_secs,
                })
            }
            RESP_POLICIES => Ok(Self::Policies(
                serde_json::from_slice(rest).map_err(|_| DaemonError::Protocol("bad Policies"))?,
            )),
            RESP_ISSUED_TOKEN => {
                let mut r = BinReader::new(rest);
                let token_id = r.read_id()?;
                let token_prefix = r.read_u16_str(16, 16)?;
                let raw_token = r.read_u16_secret_text(18, 256)?;
                r.finish()?;
                Ok(Self::IssuedToken {
                    token_id,
                    token_prefix,
                    raw_token,
                })
            }
            RESP_EXEC_OUTPUT => {
                let mut r = BinReader::new(rest);
                let has_exit = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DaemonError::Protocol("invalid exit_code flag")),
                };
                let code_raw = r.read_i32()?;
                let exit_code = has_exit.then_some(code_raw);
                let truncated = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DaemonError::Protocol("invalid truncated flag")),
                };
                let stdout = r.read_u32_zeroizing_bytes(MAX_EXEC_COMBINED_OUTPUT_BYTES)?;
                let stderr = r.read_u32_zeroizing_bytes(MAX_EXEC_COMBINED_OUTPUT_BYTES)?;
                r.finish()?;
                if stdout.len().saturating_add(stderr.len()) > MAX_EXEC_COMBINED_OUTPUT_BYTES {
                    return Err(DaemonError::Protocol("exec output exceeds combined bound"));
                }
                Ok(Self::ExecOutput(AgentExecOutput {
                    exit_code,
                    stdout,
                    stderr,
                    truncated,
                }))
            }
            RESP_AGENT_SECRET => {
                let mut r = BinReader::new(rest);
                let sec = r.read_u32_secret_bytes(MAX_FRAME_PAYLOAD_BYTES)?;
                r.finish()?;
                Ok(Self::AgentSecret(sec))
            }
            RESP_SSH_AGENT_STATUS => Ok(Self::SshAgentStatus(
                serde_json::from_slice(rest)
                    .map_err(|_| DaemonError::Protocol("bad SshAgentStatus"))?,
            )),
            _ => Err(DaemonError::Protocol("unknown response tag")),
        }
    }
}

/// Helper to build a [`VaultAgentPolicy`] from [`PolicyUpsertInput`].
///
/// # Errors
/// Returns [`DaemonError`] on timestamp failure.
pub fn policy_from_upsert_input(
    scope_id: Id,
    vault_id: Id,
    input: PolicyUpsertInput,
) -> Result<VaultAgentPolicy, DaemonError> {
    let now = floor_micros(Timestamp::now_utc())?;
    Ok(VaultAgentPolicy {
        id: input.id.unwrap_or_else(Id::now_v7),
        scope_id,
        vault_id,
        name: input.name,
        description: input.description,
        effect: input.effect,
        group_id: input.group_id,
        include_subgroups: input.include_subgroups,
        secret_id: input.secret_id,
        path_pattern: input.path_pattern,
        tag_key: input.tag_key,
        tag_value: input.tag_value,
        allowed_fields: input.allowed_fields,
        can_use: input.can_use,
        can_read_meta: input.can_read_meta,
        can_reveal: input.can_reveal,
        can_write: input.can_write,
        allowed_commands: input.allowed_commands,
        priority: input.priority,
        disabled: input.disabled,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 1,
    })
}

/// Helper converting [`Timestamp`] to unix microseconds safely.
#[allow(dead_code)]
fn _ts_helper(ts: Timestamp) -> Result<i64, DaemonError> {
    Ok(timestamp_to_unix_micros(ts)?)
}

fn push_u16_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), DaemonError> {
    let len = u16::try_from(b.len()).map_err(|_| DaemonError::Protocol("field exceeds u16"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn push_u32_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), DaemonError> {
    let len = u32::try_from(b.len()).map_err(|_| DaemonError::Protocol("field exceeds u32"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn push_opt_id(out: &mut Vec<u8>, id: Option<Id>) {
    match id {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(v.as_bytes());
        }
        None => out.push(0),
    }
}

fn push_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(n) => {
            out.push(1);
            out.extend_from_slice(&n.to_le_bytes());
        }
        None => out.push(0),
    }
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DaemonError> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(DaemonError::Protocol("truncated frame body"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, DaemonError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, DaemonError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| DaemonError::Protocol("truncated u16"))?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, DaemonError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DaemonError::Protocol("truncated u32"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_i32(&mut self) -> Result<i32, DaemonError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DaemonError::Protocol("truncated i32"))?;
        Ok(i32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, DaemonError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| DaemonError::Protocol("truncated u64"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_id(&mut self) -> Result<Id, DaemonError> {
        let b: [u8; 16] = self
            .take(16)?
            .try_into()
            .map_err(|_| DaemonError::Protocol("truncated UUID"))?;
        Ok(Id::from_bytes(b))
    }

    fn read_opt_id(&mut self) -> Result<Option<Id>, DaemonError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_id()?)),
            _ => Err(DaemonError::Protocol("invalid opt UUID flag")),
        }
    }

    fn read_opt_u64(&mut self) -> Result<Option<u64>, DaemonError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u64()?)),
            _ => Err(DaemonError::Protocol("invalid opt u64 flag")),
        }
    }

    fn read_key_bytes(&mut self) -> Result<KeyBytes, DaemonError> {
        KeyBytes::from_slice(self.take(32)?).ok_or(DaemonError::Protocol("bad key bytes"))
    }

    fn read_u16_str(&mut self, min: usize, max: usize) -> Result<String, DaemonError> {
        let len = usize::from(self.read_u16()?);
        if len < min || len > max {
            return Err(DaemonError::Protocol("string length out of bounds"));
        }
        let s = std::str::from_utf8(self.take(len)?)
            .map_err(|_| DaemonError::Protocol("invalid utf8"))?;
        Ok(s.to_owned())
    }

    fn read_u16_secret_text(&mut self, min: usize, max: usize) -> Result<SecretText, DaemonError> {
        let len = usize::from(self.read_u16()?);
        if len < min || len > max {
            return Err(DaemonError::Protocol("secret text length out of bounds"));
        }
        SecretText::from_utf8(self.take(len)?).map_err(|_| DaemonError::Protocol("invalid utf8"))
    }

    fn read_u32_slice(&mut self, max: usize) -> Result<&'a [u8], DaemonError> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| DaemonError::Protocol("slice len overflow"))?;
        if len > max {
            return Err(DaemonError::Protocol("slice exceeds bound"));
        }
        self.take(len)
    }

    fn read_u32_secret_bytes(&mut self, max: usize) -> Result<SecretBytes, DaemonError> {
        let slice = self.read_u32_slice(max)?;
        Ok(SecretBytes::from_slice(slice))
    }

    fn read_u32_zeroizing_bytes(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>, DaemonError> {
        let slice = self.read_u32_slice(max)?;
        let mut out = Zeroizing::new(Vec::with_capacity(slice.len()));
        out.extend_from_slice(slice);
        Ok(out)
    }

    fn read_u32_secret_text(&mut self, max: usize) -> Result<SecretText, DaemonError> {
        let slice = self.read_u32_slice(max)?;
        SecretText::from_utf8(slice).map_err(|_| DaemonError::Protocol("invalid utf8"))
    }

    fn finish(self) -> Result<(), DaemonError> {
        if self.pos != self.buf.len() {
            return Err(DaemonError::Protocol("trailing bytes in frame body"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelguard_client::RevealedLocalField;
    use vaelguard_core::api::WireSecretBytes;

    #[test]
    fn revealed_secret_roundtrip_and_redacted_debug() {
        let secret_id = Id::now_v7();
        let resp = DaemonResponse::RevealedSecret(RevealedLocalSecret {
            secret_id,
            row_version: 7,
            value: SecretBytes::from_slice(b"pw-value"),
            notes: Some(SecretText::new("a note")),
            fields: vec![
                RevealedLocalField {
                    field_id: Id::now_v7(),
                    field_key: "host".to_owned(),
                    label: Some("Host".to_owned()),
                    type_hint: FieldTypeHint::Text,
                    encrypted: false,
                    value: SecretText::new("db.internal"),
                },
                RevealedLocalField {
                    field_id: Id::now_v7(),
                    field_key: "token".to_owned(),
                    label: None,
                    type_hint: FieldTypeHint::Secret,
                    encrypted: true,
                    value: SecretText::new("tok-123"),
                },
            ],
        });
        assert!(format!("{resp:?}").contains("[redacted]"));
        let body = resp.encode_body().expect("encode revealed");
        let decoded = DaemonResponse::decode_body(&body).expect("decode revealed");
        let DaemonResponse::RevealedSecret(r) = decoded else {
            panic!("expected RevealedSecret");
        };
        assert_eq!(r.secret_id, secret_id);
        assert_eq!(r.row_version, 7);
        assert_eq!(r.value.expose(), b"pw-value");
        assert_eq!(r.notes.as_ref().map(SecretText::as_str), Some("a note"));
        assert_eq!(r.fields.len(), 2);
        assert_eq!(r.fields[0].field_key, "host");
        assert_eq!(r.fields[0].label.as_deref(), Some("Host"));
        assert_eq!(r.fields[0].value.as_str(), "db.internal");
        assert_eq!(r.fields[1].field_key, "token");
        assert_eq!(r.fields[1].label, None);
        assert_eq!(r.fields[1].type_hint, FieldTypeHint::Secret);
        assert!(r.fields[1].encrypted);
        assert_eq!(r.fields[1].value.as_str(), "tok-123");
    }

    #[test]
    fn put_secret_create_roundtrip_and_redacted_debug() {
        let req = DaemonRequest::PutSecret {
            db_path: PathBuf::from("/tmp/test.vgdb"),
            vault_slug: "default".to_owned(),
            write: SecretWriteInput::Create(CreateSecretDto {
                key: Some("app/db".to_owned()),
                create_missing_groups: true,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t"))),
                ..CreateSecretDto::default()
            }),
        };
        assert!(format!("{req:?}").contains("[redacted]"));
        let body = req.encode_body().expect("encode put");
        let decoded = decode_request(Opcode::PutSecret as u16, &body).expect("decode put");
        assert_eq!(decoded.opcode(), Opcode::PutSecret);
        let DaemonRequest::PutSecret { write, .. } = decoded else {
            panic!("expected PutSecret");
        };
        let SecretWriteInput::Create(dto) = write else {
            panic!("expected Create");
        };
        assert_eq!(dto.key.as_deref(), Some("app/db"));
        assert_eq!(
            dto.value.as_ref().map(|v| v.as_secret().expose().to_vec()),
            Some(b"s3cr3t".to_vec())
        );
    }
}
