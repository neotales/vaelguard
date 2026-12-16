//! Unlock factor providers (`YubiKeyProvider`, `Fido2PrfProvider`, `OsKeyringProvider`) and
//! two-phase hardware/keyring discovery + unlock orchestration.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt};
use vaelguard_core::{
    Id, KeyBytes, KeyStatus, LocalFactorKind, SecretBytes, StoreFormat, VaultStore,
    validate_local_factor_hint_json,
};
use vaelguard_seal::{
    FactorManifest, LocalFactorDescriptor, LocalFactorInput, OpenLimits, Vgdb1FactorHint,
    Vgdb1Header, Vgdb1KdfPolicy, YubiKeyResponse, unlock_local_mk, yubikey_domain_challenge,
};
use vaelguard_store::sqlite::{OpenOptions, SqliteVaultStore, VaultSqlitePool, open_with_options};
use zeroize::Zeroizing;

use crate::error::ClientError;
use crate::local::{LocalVaultClient, MAX_UNPINNED_KDF_TRIALS, ensure_existing_regular_vgdb};
use crate::vgdb1_io::{
    DetectedContainer, read_vgdb1_bytes_locked, read_vgdb1_header_unverified,
    sniff_container_format,
};

const HARDWARE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CLI_STDOUT_BYTES: usize = 256;
#[cfg(unix)]
const PINNED_CLI_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

#[cfg(unix)]
const TRUSTED_YKMAN_PATHS: &[&str] = &[
    "/usr/bin/ykman",
    "/usr/local/bin/ykman",
    "/opt/homebrew/bin/ykman",
];
#[cfg(windows)]
const TRUSTED_YKMAN_PATHS: &[&str] = &[r"C:\Program Files\Yubico\YubiKey Manager\ykman.exe"];

#[cfg(unix)]
const TRUSTED_FIDO2_TOKEN_PATHS: &[&str] = &[
    "/usr/bin/fido2-token",
    "/usr/local/bin/fido2-token",
    "/opt/homebrew/bin/fido2-token",
];
#[cfg(windows)]
const TRUSTED_FIDO2_TOKEN_PATHS: &[&str] = &[r"C:\Program Files\libfido2\bin\fido2-token.exe"];

/// Trait for `YubiKey` HMAC-SHA1 challenge-response providers (`slot` in `{1, 2}`).
#[async_trait]
pub trait YubiKeyProvider: Send + Sync {
    /// Compute the 20-byte HMAC-SHA1 response for `slot` (`1` or `2`) and 32-byte `challenge`.
    async fn challenge_response(
        &self,
        slot: u8,
        challenge: &[u8; 32],
    ) -> Result<YubiKeyResponse, ClientError>;
}

/// Deterministic software `YubiKey` HMAC-SHA1 provider for tests and headless verification.
pub struct SoftwareYubiKeyProvider {
    secret: KeyBytes,
}

impl SoftwareYubiKeyProvider {
    /// Construct a deterministic HMAC-SHA1 challenge-response simulator from a 32-byte key.
    #[must_use]
    pub const fn new(secret: KeyBytes) -> Self {
        Self { secret }
    }
}

impl fmt::Debug for SoftwareYubiKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareYubiKeyProvider")
            .field("secret", &"[redacted]")
            .finish()
    }
}

#[async_trait]
impl YubiKeyProvider for SoftwareYubiKeyProvider {
    async fn challenge_response(
        &self,
        slot: u8,
        challenge: &[u8; 32],
    ) -> Result<YubiKeyResponse, ClientError> {
        if !matches!(slot, 1 | 2) || bool::from(challenge.ct_eq(&[0u8; 32])) {
            return Err(ClientError::InvalidInput(
                "invalid yubikey slot or challenge",
            ));
        }
        let mut mac = Hmac::<Sha1>::new_from_slice(self.secret.expose())
            .map_err(|_| ClientError::InvalidInput("hmac key error"))?;
        mac.update(&[slot]);
        mac.update(challenge);
        let digest = mac.finalize().into_bytes();
        let mut out = YubiKeyResponse::zeroed();
        out.expose_mut().copy_from_slice(&digest);
        Ok(out)
    }
}

/// Fixed-path `ykman` CLI `YubiKey` challenge-response provider (never resolves via `$PATH`).
#[derive(Debug, Default)]
pub struct YkmanCliProvider {
    binary_override: Option<std::path::PathBuf>,
}

impl YkmanCliProvider {
    /// Construct a provider locating `ykman` strictly from fixed trusted OS paths.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            binary_override: None,
        }
    }

    /// Construct with an explicit absolute binary path (must exist and not be a symlink).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] if `path` is relative or unsafe.
    pub fn with_fixed_path(path: impl Into<std::path::PathBuf>) -> Result<Self, ClientError> {
        let p = path.into();
        if !p.is_absolute() {
            return Err(ClientError::InvalidInput("ykman path must be absolute"));
        }
        Ok(Self {
            binary_override: Some(p),
        })
    }

    fn resolve_binary(&self) -> Result<&Path, ClientError> {
        if let Some(ref p) = self.binary_override {
            if is_safe_executable(p) {
                return Ok(p.as_path());
            }
            return Err(ClientError::Unavailable(
                "configured ykman binary not found",
            ));
        }
        for cand in TRUSTED_YKMAN_PATHS {
            let p = Path::new(cand);
            if is_safe_executable(p) {
                return Ok(p);
            }
        }
        Err(ClientError::Unavailable(
            "ykman binary not found in trusted OS directories",
        ))
    }
}

#[async_trait]
impl YubiKeyProvider for YkmanCliProvider {
    async fn challenge_response(
        &self,
        slot: u8,
        challenge: &[u8; 32],
    ) -> Result<YubiKeyResponse, ClientError> {
        if !matches!(slot, 1 | 2) || bool::from(challenge.ct_eq(&[0u8; 32])) {
            return Err(ClientError::InvalidInput(
                "invalid yubikey slot or challenge",
            ));
        }
        let bin = self.resolve_binary()?;
        let mut hex_chal = String::with_capacity(64);
        for b in challenge {
            use std::fmt::Write as _;
            let _ = write!(&mut hex_chal, "{b:02x}");
        }
        let slot_arg = if slot == 1 { "1" } else { "2" };

        let mut cmd = tokio::process::Command::new(bin);
        cmd.env_clear();
        #[cfg(unix)]
        cmd.env("PATH", PINNED_CLI_PATH);
        cmd.args(["otp", "calculate", slot_arg, &hex_chal])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|_| ClientError::Unavailable("failed spawning ykman"))?;
        drop(cmd);
        let out_res = tokio::time::timeout(HARDWARE_TIMEOUT, async {
            let mut stdout = child
                .stdout
                .take()
                .ok_or(ClientError::Io("missing ykman stdout"))?;
            let mut buf = Zeroizing::new(Vec::with_capacity(MAX_CLI_STDOUT_BYTES));
            let mut chunk = [0u8; 64];
            loop {
                let n = stdout
                    .read(&mut chunk)
                    .await
                    .map_err(|_| ClientError::Io("failed reading ykman stdout"))?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > MAX_CLI_STDOUT_BYTES {
                    return Err(ClientError::Decode);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let status = child
                .wait()
                .await
                .map_err(|_| ClientError::Io("failed waiting for ykman"))?;
            if !status.success() {
                return Err(ClientError::AuthFailed);
            }
            Ok(buf)
        })
        .await;

        let buf = match out_res {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(ClientError::Timeout("ykman touch timed out"));
            }
        };

        parse_hex_20_response(&buf)
    }
}

/// Parse a 40-hex-character `YubiKey` HMAC-SHA1 response into [`YubiKeyResponse`].
///
/// # Errors
/// Returns [`ClientError::Decode`] if the input is not 40 valid ASCII hex digits.
#[doc(hidden)]
pub fn parse_hex_20_response(raw: &[u8]) -> Result<YubiKeyResponse, ClientError> {
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| ClientError::Decode)?
        .trim();
    if trimmed.len() != 40 {
        return Err(ClientError::Decode);
    }
    let bytes = trimmed.as_bytes();
    let mut out = YubiKeyResponse::zeroed();
    for i in 0..20 {
        let hi = decode_hex_nibble(bytes[i * 2]).ok_or(ClientError::Decode)?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1]).ok_or(ClientError::Decode)?;
        out.expose_mut()[i] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Trait for FIDO2 `hmac-secret` PRF providers.
#[async_trait]
pub trait Fido2PrfProvider: Send + Sync {
    /// Evaluate the FIDO2 `hmac-secret` extension for `credential_id` and 32-byte `salt`.
    async fn evaluate_prf(
        &self,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<KeyBytes, ClientError>;
}

/// Deterministic software FIDO2 `hmac-secret` PRF provider for tests.
pub struct SoftwareFido2Provider {
    secret: KeyBytes,
}

impl SoftwareFido2Provider {
    /// Construct a deterministic PRF simulator backed by a 32-byte key.
    #[must_use]
    pub const fn new(secret: KeyBytes) -> Self {
        Self { secret }
    }
}

impl fmt::Debug for SoftwareFido2Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareFido2Provider")
            .field("secret", &"[redacted]")
            .finish()
    }
}

#[async_trait]
impl Fido2PrfProvider for SoftwareFido2Provider {
    async fn evaluate_prf(
        &self,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<KeyBytes, ClientError> {
        if credential_id.is_empty()
            || credential_id.len() > 1024
            || bool::from(salt.ct_eq(&[0u8; 32]))
        {
            return Err(ClientError::InvalidInput(
                "invalid fido2 credential_id or salt",
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"vaelguard-sw-fido2-prf-v1\0");
        hasher.update(self.secret.expose());
        let cred_len = u32::try_from(credential_id.len())
            .map_err(|_| ClientError::InvalidInput("invalid fido2 credential_id length"))?;
        hasher.update(cred_len.to_le_bytes());
        hasher.update(credential_id);
        hasher.update(salt);
        Ok(KeyBytes::new(hasher.finalize().into()))
    }
}

/// Fixed-path `fido2-token` CLI provider (never uses `$PATH`, rejects control chars / leading `-`).
#[derive(Debug)]
pub struct Fido2TokenCliProvider {
    rp_id: String,
    device_path: String,
    binary_override: Option<std::path::PathBuf>,
}

impl Fido2TokenCliProvider {
    /// Construct a `fido2-token` CLI adapter for `rp_id` and `device_path` (e.g. `"/dev/hidraw0"`).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] if `rp_id` or `device_path` contains control chars,
    /// newlines, NUL, or starts with `-` (CLI flag injection guard).
    pub fn new(rp_id: &str, device_path: &str) -> Result<Self, ClientError> {
        validate_cli_safe_arg(rp_id)?;
        validate_cli_safe_arg(device_path)?;
        Ok(Self {
            rp_id: rp_id.to_owned(),
            device_path: device_path.to_owned(),
            binary_override: None,
        })
    }

    /// Override the `fido2-token` binary with an explicit absolute path (must exist and pass safety checks).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] if `path` is relative.
    pub fn with_fixed_path(
        mut self,
        path: impl Into<std::path::PathBuf>,
    ) -> Result<Self, ClientError> {
        let p = path.into();
        if !p.is_absolute() {
            return Err(ClientError::InvalidInput(
                "fido2-token path must be absolute",
            ));
        }
        self.binary_override = Some(p);
        Ok(self)
    }

    fn resolve_binary(&self) -> Result<&Path, ClientError> {
        if let Some(ref p) = self.binary_override {
            if is_safe_executable(p) {
                return Ok(p.as_path());
            }
            return Err(ClientError::Unavailable(
                "configured fido2-token binary not found",
            ));
        }
        for cand in TRUSTED_FIDO2_TOKEN_PATHS {
            let p = Path::new(cand);
            if is_safe_executable(p) {
                return Ok(p);
            }
        }
        Err(ClientError::Unavailable(
            "fido2-token binary not found in trusted OS directories",
        ))
    }
}

fn validate_cli_safe_arg(val: &str) -> Result<(), ClientError> {
    if val.is_empty()
        || val.len() > 512
        || val.starts_with('-')
        || val.bytes().any(|b| b < 0x20 || b == 0x7F)
        || val.chars().any(char::is_control)
    {
        return Err(ClientError::InvalidInput(
            "unsafe hardware provider hint value",
        ));
    }
    Ok(())
}

#[async_trait]
impl Fido2PrfProvider for Fido2TokenCliProvider {
    async fn evaluate_prf(
        &self,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<KeyBytes, ClientError> {
        if credential_id.is_empty()
            || credential_id.len() > 1024
            || bool::from(salt.ct_eq(&[0u8; 32]))
        {
            return Err(ClientError::InvalidInput(
                "invalid fido2 credential_id or salt",
            ));
        }
        let cred_b64 = STANDARD.encode(credential_id);
        validate_cli_safe_arg(&cred_b64)?;
        let bin = self.resolve_binary()?;

        // `fido2-token -G -h <device>` reads clientDataHash, rp_id, cred_id, hmac_salt lines on stdin.
        let cdh_b64 = STANDARD.encode([0u8; 32]);
        let salt_b64 = STANDARD.encode(salt);
        let stdin_payload = Zeroizing::new(format!(
            "{cdh_b64}\n{}\n{cred_b64}\n{salt_b64}\n",
            self.rp_id
        ));

        let mut cmd = tokio::process::Command::new(bin);
        cmd.env_clear();
        #[cfg(unix)]
        cmd.env("PATH", PINNED_CLI_PATH);
        cmd.args(["-G", "-h", &self.device_path])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|_| ClientError::Unavailable("failed spawning fido2-token"))?;
        drop(cmd);

        let res = tokio::time::timeout(HARDWARE_TIMEOUT, async {
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(stdin_payload.as_bytes())
                    .await
                    .map_err(|_| ClientError::Io("failed writing fido2-token stdin"))?;
                let _ = stdin.flush().await;
            }
            let mut stdout = child
                .stdout
                .take()
                .ok_or(ClientError::Io("missing fido2-token stdout"))?;
            let mut buf = Zeroizing::new(Vec::with_capacity(MAX_CLI_STDOUT_BYTES));
            let mut chunk = [0u8; 64];
            loop {
                let n = stdout
                    .read(&mut chunk)
                    .await
                    .map_err(|_| ClientError::Io("failed reading fido2-token stdout"))?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > MAX_CLI_STDOUT_BYTES {
                    return Err(ClientError::Decode);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let status = child
                .wait()
                .await
                .map_err(|_| ClientError::Io("failed waiting for fido2-token"))?;
            if !status.success() {
                return Err(ClientError::AuthFailed);
            }
            Ok(buf)
        })
        .await;

        let buf = match res {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(ClientError::Timeout("fido2-token touch timed out"));
            }
        };

        let text = std::str::from_utf8(&buf)
            .map_err(|_| ClientError::Decode)?
            .trim();
        let last_line = text.lines().last().ok_or(ClientError::Decode)?;
        let mut decoded = Zeroizing::new(Vec::new());
        STANDARD
            .decode_vec(last_line, &mut decoded)
            .map_err(|_| ClientError::Decode)?;
        KeyBytes::from_slice(&decoded).ok_or(ClientError::Decode)
    }
}

fn is_safe_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let Ok(uid) = crate::config::current_uid() else {
            return false;
        };
        let mode = meta.permissions().mode();
        (meta.uid() == 0 || meta.uid() == uid) && (mode & 0o022) == 0 && (mode & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Purpose namespace for OS keyring storage, strictly keyed by `(db_id, slot_id, purpose)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyringPurpose {
    /// 32-byte `OsKeyring` composite unlock factor (`service = "vaelguard.factor"`).
    Factor,
    /// Opt-in unlock password cache (`service = "vaelguard.unlock"`).
    UnlockPassword,
}

impl KeyringPurpose {
    /// Canonical service identifier for OS keyring lookups.
    #[must_use]
    pub const fn service_name(self) -> &'static str {
        match self {
            Self::Factor => "vaelguard.factor",
            Self::UnlockPassword => "vaelguard.unlock",
        }
    }
}

/// Format canonical `(db_id, slot_id)` keyring account key.
#[must_use]
pub fn canonical_keyring_account(db_id: &[u8; 16], slot_id: Id) -> String {
    let mut db_hex = String::with_capacity(32);
    for b in db_id {
        use std::fmt::Write as _;
        let _ = write!(&mut db_hex, "{b:02x}");
    }
    format!("{db_hex}:{}", slot_id.hyphenated())
}

/// OS Keyring / Secret Service trait strictly keyed by `(db_id, slot_id, purpose)`.
#[async_trait]
pub trait OsKeyringProvider: Send + Sync {
    /// Returns `true` if the OS keyring is reachable without hanging.
    fn is_available(&self) -> bool;

    /// Store `secret` in the OS keyring under `(db_id, slot_id, purpose)`.
    async fn store_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
        secret: &SecretBytes,
    ) -> Result<(), ClientError>;

    /// Load a secret from the OS keyring for `(db_id, slot_id, purpose)`.
    async fn load_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
    ) -> Result<Option<SecretBytes>, ClientError>;

    /// Delete a secret from the OS keyring for `(db_id, slot_id, purpose)`.
    async fn delete_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
    ) -> Result<(), ClientError>;
}

type InMemoryKeyringMap = BTreeMap<([u8; 16], Id, KeyringPurpose), Zeroizing<Vec<u8>>>;

/// Deterministic in-memory [`OsKeyringProvider`] for headless tests.
#[derive(Default)]
pub struct InMemoryKeyringProvider {
    entries: Mutex<InMemoryKeyringMap>,
}

impl InMemoryKeyringProvider {
    /// Create a new empty in-memory keyring store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for InMemoryKeyringProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryKeyringProvider")
            .field("entries", &"[redacted]")
            .finish()
    }
}

#[async_trait]
impl OsKeyringProvider for InMemoryKeyringProvider {
    fn is_available(&self) -> bool {
        true
    }

    async fn store_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
        secret: &SecretBytes,
    ) -> Result<(), ClientError> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| ClientError::Io("keyring lock poisoned"))?;
        map.insert(
            (db_id, slot_id, purpose),
            Zeroizing::new(secret.expose().to_vec()),
        );
        Ok(())
    }

    async fn load_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
    ) -> Result<Option<SecretBytes>, ClientError> {
        let map = self
            .entries
            .lock()
            .map_err(|_| ClientError::Io("keyring lock poisoned"))?;
        Ok(map
            .get(&(db_id, slot_id, purpose))
            .map(|v| SecretBytes::from_slice(v)))
    }

    async fn delete_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
    ) -> Result<(), ClientError> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| ClientError::Io("keyring lock poisoned"))?;
        map.remove(&(db_id, slot_id, purpose));
        Ok(())
    }
}

/// Platform OS Keyring provider:
/// - Linux: `org.freedesktop.secrets` via `zbus` (strictly requires `DBUS_SESSION_BUS_ADDRESS` starting with `unix:`, bounded 3s timeout, clean [`ClientError::Unavailable`] in headless environments).
/// - macOS: Keychain (`security-framework`).
#[derive(Debug, Default)]
pub struct SystemKeyringProvider;

impl SystemKeyringProvider {
    /// Construct a system keyring provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// Validate a Linux `DBUS_SESSION_BUS_ADDRESS` string, rejecting multi-address lists (`;`),
/// network transports (`tcp:`, `nonce-tcp:`), abstract sockets (`abstract=`), and control chars,
/// requiring a single `unix:path=`, `unix:dir=`, or `unix:runtime=` address.
#[doc(hidden)]
#[must_use]
pub fn is_safe_dbus_unix_address(addr: &str) -> bool {
    if addr.is_empty()
        || addr.len() > 4096
        || addr.contains(';')
        || addr.contains("tcp:")
        || addr.contains("nonce-tcp:")
        || addr.contains("abstract=")
        || addr.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || addr.chars().any(char::is_control)
    {
        return false;
    }
    let Some(rest) = addr
        .strip_prefix("unix:path=")
        .or_else(|| addr.strip_prefix("unix:dir="))
        .or_else(|| addr.strip_prefix("unix:runtime="))
    else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with(',')
}

#[cfg(target_os = "linux")]
fn linux_dbus_unix_available() -> bool {
    std::env::var("DBUS_SESSION_BUS_ADDRESS").is_ok_and(|addr| is_safe_dbus_unix_address(&addr))
}

#[async_trait]
impl OsKeyringProvider for SystemKeyringProvider {
    fn is_available(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            linux_dbus_unix_available()
        }
        #[cfg(target_os = "macos")]
        {
            true
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            false
        }
    }

    async fn store_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
        secret: &SecretBytes,
    ) -> Result<(), ClientError> {
        #[cfg(target_os = "linux")]
        {
            if !linux_dbus_unix_available() {
                return Err(ClientError::Unavailable(
                    "D-Bus Secret Service requires unix: DBUS_SESSION_BUS_ADDRESS",
                ));
            }
            linux_secret_service_store(db_id, slot_id, purpose, secret).await
        }
        #[cfg(target_os = "macos")]
        {
            let service = purpose.service_name().to_owned();
            let account = canonical_keyring_account(&db_id, slot_id);
            let bytes = Zeroizing::new(secret.expose().to_vec());
            tokio::task::spawn_blocking(move || {
                security_framework::passwords::set_generic_password(&service, &account, &bytes)
                    .map_err(|_| ClientError::Unavailable("macOS keychain store failed"))
            })
            .await
            .map_err(|_| ClientError::Io("keychain task panicked"))?
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (db_id, slot_id, purpose, secret);
            Err(ClientError::Unavailable(
                "system keyring unsupported on this platform without unsafe FFI",
            ))
        }
    }

    async fn load_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
    ) -> Result<Option<SecretBytes>, ClientError> {
        #[cfg(target_os = "linux")]
        {
            if !linux_dbus_unix_available() {
                return Err(ClientError::Unavailable(
                    "D-Bus Secret Service requires unix: DBUS_SESSION_BUS_ADDRESS",
                ));
            }
            linux_secret_service_load(db_id, slot_id, purpose).await
        }
        #[cfg(target_os = "macos")]
        {
            let service = purpose.service_name().to_owned();
            let account = canonical_keyring_account(&db_id, slot_id);
            tokio::task::spawn_blocking(move || {
                match security_framework::passwords::get_generic_password(&service, &account) {
                    Ok(v) => Ok(Some(SecretBytes::from_zeroizing(Zeroizing::new(v)))),
                    Err(_) => Ok(None),
                }
            })
            .await
            .map_err(|_| ClientError::Io("keychain task panicked"))?
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (db_id, slot_id, purpose);
            Err(ClientError::Unavailable(
                "system keyring unsupported on this platform without unsafe FFI",
            ))
        }
    }

    async fn delete_secret(
        &self,
        db_id: [u8; 16],
        slot_id: Id,
        purpose: KeyringPurpose,
    ) -> Result<(), ClientError> {
        #[cfg(target_os = "linux")]
        {
            if !linux_dbus_unix_available() {
                return Err(ClientError::Unavailable(
                    "D-Bus Secret Service requires unix: DBUS_SESSION_BUS_ADDRESS",
                ));
            }
            linux_secret_service_delete(db_id, slot_id, purpose).await
        }
        #[cfg(target_os = "macos")]
        {
            let service = purpose.service_name().to_owned();
            let account = canonical_keyring_account(&db_id, slot_id);
            tokio::task::spawn_blocking(move || {
                let _ = security_framework::passwords::delete_generic_password(&service, &account);
                Ok(())
            })
            .await
            .map_err(|_| ClientError::Io("keychain task panicked"))?
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (db_id, slot_id, purpose);
            Err(ClientError::Unavailable(
                "system keyring unsupported on this platform without unsafe FFI",
            ))
        }
    }
}

#[cfg(target_os = "linux")]
const DBUS_TIMEOUT: Duration = Duration::from_secs(3);

#[cfg(target_os = "linux")]
async fn open_dbus_secret_session(
    conn: &zbus::Connection,
) -> Result<zbus::OwnedObjectPath, ClientError> {
    let (_output, session_path): (zbus::OwnedVariant, zbus::OwnedObjectPath) =
        tokio::time::timeout(
            DBUS_TIMEOUT,
            conn.call_method(
                Some("org.freedesktop.secrets"),
                "/org/freedesktop/secrets",
                Some("org.freedesktop.Secret.Service"),
                "OpenSession",
                &("plain", zbus::Variant::from("")),
            ),
        )
        .await
        .map_err(|_| ClientError::Timeout("D-Bus Secret Service OpenSession timed out"))?
        .map_err(|_| ClientError::Unavailable("D-Bus Secret Service unavailable"))?
        .body()
        .deserialize()
        .map_err(|_| ClientError::Decode)?;
    Ok(session_path)
}

#[cfg(target_os = "linux")]
async fn close_dbus_secret_session(conn: &zbus::Connection, session_path: &zbus::OwnedObjectPath) {
    let _ = tokio::time::timeout(
        DBUS_TIMEOUT,
        conn.call_method(
            Some("org.freedesktop.secrets"),
            session_path.as_ref(),
            Some("org.freedesktop.Secret.Session"),
            "Close",
            &(),
        ),
    )
    .await;
}

#[cfg(target_os = "linux")]
async fn linux_secret_service_store(
    db_id: [u8; 16],
    slot_id: Id,
    purpose: KeyringPurpose,
    secret: &SecretBytes,
) -> Result<(), ClientError> {
    use std::collections::HashMap;
    use zbus::{ObjectPath, Variant};

    let conn = tokio::time::timeout(DBUS_TIMEOUT, zbus::Connection::session())
        .await
        .map_err(|_| ClientError::Timeout("D-Bus session connect timed out"))?
        .map_err(|_| ClientError::Unavailable("D-Bus session unavailable"))?;
    let session_path = open_dbus_secret_session(&conn).await?;

    let account = canonical_keyring_account(&db_id, slot_id);
    let mut attrs: HashMap<&str, &str> = HashMap::new();
    attrs.insert("service", purpose.service_name());
    attrs.insert("account", &account);

    let mut props: HashMap<&str, Variant<'_>> = HashMap::new();
    let label = format!("{}:{}", purpose.service_name(), account);
    props.insert(
        "org.freedesktop.Secret.Item.Label",
        Variant::from(label.as_str()),
    );
    props.insert(
        "org.freedesktop.Secret.Item.Attributes",
        Variant::from(attrs),
    );

    let secret_struct: (ObjectPath<'_>, &[u8], &[u8], &str) = (
        session_path.as_ref(),
        &[],
        secret.expose(),
        "application/octet-stream",
    );

    let call_res = tokio::time::timeout(
        DBUS_TIMEOUT,
        conn.call_method(
            Some("org.freedesktop.secrets"),
            "/org/freedesktop/secrets/aliases/default",
            Some("org.freedesktop.Secret.Collection"),
            "CreateItem",
            &(props, secret_struct, true),
        ),
    )
    .await;

    close_dbus_secret_session(&conn, &session_path).await;

    let (_item_path, prompt_path): (zbus::OwnedObjectPath, zbus::OwnedObjectPath) = call_res
        .map_err(|_| ClientError::Timeout("D-Bus CreateItem timed out"))?
        .map_err(|_| ClientError::Unavailable("D-Bus CreateItem failed"))?
        .body()
        .deserialize()
        .map_err(|_| ClientError::Decode)?;
    if prompt_path.as_str() != "/" {
        return Err(ClientError::Unavailable(
            "D-Bus Secret Service requires interactive prompt",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn linux_secret_service_search(
    conn: &zbus::Connection,
    db_id: [u8; 16],
    slot_id: Id,
    purpose: KeyringPurpose,
) -> Result<Option<zbus::OwnedObjectPath>, ClientError> {
    use std::collections::HashMap;
    let account = canonical_keyring_account(&db_id, slot_id);
    let mut attrs: HashMap<&str, &str> = HashMap::new();
    attrs.insert("service", purpose.service_name());
    attrs.insert("account", &account);

    let (unlocked, _locked): (Vec<zbus::OwnedObjectPath>, Vec<zbus::OwnedObjectPath>) =
        tokio::time::timeout(
            DBUS_TIMEOUT,
            conn.call_method(
                Some("org.freedesktop.secrets"),
                "/org/freedesktop/secrets",
                Some("org.freedesktop.Secret.Service"),
                "SearchItems",
                &(attrs,),
            ),
        )
        .await
        .map_err(|_| ClientError::Timeout("D-Bus SearchItems timed out"))?
        .map_err(|_| ClientError::Unavailable("D-Bus SearchItems failed"))?
        .body()
        .deserialize()
        .map_err(|_| ClientError::Decode)?;
    Ok(unlocked.into_iter().next())
}

#[cfg(target_os = "linux")]
async fn linux_secret_service_load(
    db_id: [u8; 16],
    slot_id: Id,
    purpose: KeyringPurpose,
) -> Result<Option<SecretBytes>, ClientError> {
    let conn = tokio::time::timeout(DBUS_TIMEOUT, zbus::Connection::session())
        .await
        .map_err(|_| ClientError::Timeout("D-Bus session connect timed out"))?
        .map_err(|_| ClientError::Unavailable("D-Bus session unavailable"))?;
    let Some(item_path) = linux_secret_service_search(&conn, db_id, slot_id, purpose).await? else {
        return Ok(None);
    };
    let session_path = open_dbus_secret_session(&conn).await?;
    let call_res = tokio::time::timeout(
        DBUS_TIMEOUT,
        conn.call_method(
            Some("org.freedesktop.secrets"),
            item_path.as_ref(),
            Some("org.freedesktop.Secret.Item"),
            "GetSecret",
            &(session_path.as_ref(),),
        ),
    )
    .await;

    close_dbus_secret_session(&conn, &session_path).await;

    let (_session, _params, val, _ct): (zbus::OwnedObjectPath, Vec<u8>, Vec<u8>, String) = call_res
        .map_err(|_| ClientError::Timeout("D-Bus GetSecret timed out"))?
        .map_err(|_| ClientError::Unavailable("D-Bus GetSecret failed"))?
        .body()
        .deserialize()
        .map_err(|_| ClientError::Decode)?;
    Ok(Some(SecretBytes::from_zeroizing(Zeroizing::new(val))))
}

#[cfg(target_os = "linux")]
async fn linux_secret_service_delete(
    db_id: [u8; 16],
    slot_id: Id,
    purpose: KeyringPurpose,
) -> Result<(), ClientError> {
    let conn = tokio::time::timeout(DBUS_TIMEOUT, zbus::Connection::session())
        .await
        .map_err(|_| ClientError::Timeout("D-Bus session connect timed out"))?
        .map_err(|_| ClientError::Unavailable("D-Bus session unavailable"))?;
    let Some(item_path) = linux_secret_service_search(&conn, db_id, slot_id, purpose).await? else {
        return Ok(());
    };
    let prompt_path: zbus::OwnedObjectPath = tokio::time::timeout(
        DBUS_TIMEOUT,
        conn.call_method(
            Some("org.freedesktop.secrets"),
            item_path.as_ref(),
            Some("org.freedesktop.Secret.Item"),
            "Delete",
            &(),
        ),
    )
    .await
    .map_err(|_| ClientError::Timeout("D-Bus Delete timed out"))?
    .map_err(|_| ClientError::Unavailable("D-Bus Delete failed"))?
    .body()
    .deserialize()
    .map_err(|_| ClientError::Decode)?;
    if prompt_path.as_str() != "/" {
        return Err(ClientError::Unavailable(
            "D-Bus Secret Service requires interactive prompt",
        ));
    }
    Ok(())
}

/// Enforce the anti-collapse invariant: **refuse** caching an unlock password in the OS keyring
/// if the target unlock slot already includes an [`LocalFactorKind::OsKeyring`] factor (which
/// would collapse 2FA `Password + OsKeyring` into a single keyring read).
///
/// # Errors
/// Returns [`ClientError::Forbidden`] if the slot already includes `OsKeyring`, or
/// [`ClientError`] if slot lookup or keyring storage fails.
pub async fn store_unlock_password_in_keyring(
    client: &LocalVaultClient,
    slot_id: Id,
    keyring: &dyn OsKeyringProvider,
    password: &SecretBytes,
) -> Result<(), ClientError> {
    let slot = client.store().get_local_unlock_slot(slot_id).await?;
    let manifest = FactorManifest::decode(&slot.factor_manifest, &client.open_limits())?;
    if manifest
        .descriptors
        .iter()
        .any(|d| d.kind() == LocalFactorKind::OsKeyring)
    {
        return Err(ClientError::Forbidden);
    }
    keyring
        .store_secret(
            *client.db_id(),
            slot_id,
            KeyringPurpose::UnlockPassword,
            password,
        )
        .await
}

/// Non-secret discovery metadata for a single factor in an active unlock slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactorHintInfo {
    /// Zero-based factor index in the slot's [`FactorManifest`].
    pub factor_idx: u8,
    /// Factor kind.
    pub kind: LocalFactorKind,
    /// `YubiKey` slot (`1` or `2`) when `kind == YubiKeyChallenge`.
    pub yubikey_slot: Option<u8>,
    /// Domain-bound 32-byte `YubiKey` challenge derived via [`yubikey_domain_challenge`].
    pub yubikey_domain_challenge: Option<[u8; 32]>,
    /// Optional `YubiKey` serial hint from `vault_local_factor_hint`.
    pub yubikey_serial: Option<u32>,
    /// FIDO2 `hmac-secret` 32-byte salt when `kind == Fido2HmacSecret`.
    pub fido2_salt: Option<[u8; 32]>,
    /// FIDO2 `rp_id` hint from `vault_local_factor_hint`.
    pub fido2_rp_id: Option<String>,
    /// FIDO2 `credential_id` bytes decoded from `vault_local_factor_hint`.
    pub fido2_credential_id: Option<Vec<u8>>,
}

/// Non-secret discovery descriptor for an active local unlock slot (`list_unlock_slot_hints`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockSlotHint {
    /// Stable 16-byte database identifier.
    pub db_id: [u8; 16],
    /// Candidate slot UUID.
    pub slot_id: Id,
    /// Slot label (`1..=128` chars).
    pub slot_label: String,
    /// Ordered non-secret factor descriptors and hardware challenges/hints.
    pub factors: Vec<FactorHintInfo>,
}

/// Phase-1 discovery: inspect active unlock slots and hardware/keyring hints in `path` without
/// deriving `local_mk` (supports both `VGDB1` headers and legacy plaintext SQLite databases).
///
/// # Errors
/// Returns [`ClientError`] on database open/read errors or corrupt slot manifests.
pub async fn list_unlock_slot_hints(
    path: impl AsRef<Path>,
    litestream_managed: bool,
) -> Result<Vec<UnlockSlotHint>, ClientError> {
    list_unlock_slot_hints_with_options(path, litestream_managed, false).await
}

/// Phase-1 discovery with optional strict `require_fips` policy enforcement.
///
/// # Errors
/// Returns [`ClientError::FipsDisallowed`] when `require_fips == true` on a plaintext SQLite or
/// non-FIPS `VGDB1` container, or [`ClientError`] on read/decode errors.
pub async fn list_unlock_slot_hints_with_options(
    path: impl AsRef<Path>,
    litestream_managed: bool,
    require_fips: bool,
) -> Result<Vec<UnlockSlotHint>, ClientError> {
    let path_ref = path.as_ref();
    if path_ref == Path::new(":memory:") {
        if require_fips {
            return Err(ClientError::FipsDisallowed(
                "in-memory plaintext SQLite is disallowed in FIPS mode",
            ));
        }
        return list_unlock_slot_hints_plain(path_ref, litestream_managed).await;
    }
    ensure_existing_regular_vgdb(path_ref)?;
    match sniff_container_format(path_ref)? {
        DetectedContainer::PlainSqlite => {
            if require_fips {
                return Err(ClientError::FipsDisallowed(
                    "plaintext SQLite vault is disallowed in FIPS mode",
                ));
            }
            list_unlock_slot_hints_plain(path_ref, litestream_managed).await
        }
        DetectedContainer::Vgdb1 => {
            let owned = path_ref.to_path_buf();
            let header = tokio::task::spawn_blocking(move || read_vgdb1_header_unverified(&owned))
                .await
                .map_err(|_| ClientError::Io("VGDB1 header read task failed"))??;
            if require_fips && !header.fips_mode() {
                return Err(ClientError::FipsDisallowed(
                    "non-FIPS VGDB1 container refused under --fips",
                ));
            }
            list_unlock_slot_hints_from_vgdb1_header(&header)
        }
    }
}

async fn list_unlock_slot_hints_plain(
    path_ref: &Path,
    litestream_managed: bool,
) -> Result<Vec<UnlockSlotHint>, ClientError> {
    let file_store = open_with_options(
        path_ref,
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            litestream_managed,
            ..OpenOptions::default()
        },
    )
    .await?;
    let store = SqliteVaultStore::with_options(
        VaultSqlitePool::File(file_store.provider().clone()),
        StoreFormat::LocalSqlite,
        path_ref != Path::new(":memory:"),
        litestream_managed,
    );
    let slots = store.list_local_unlock_slots().await?;
    list_unlock_slot_hints_from_store(&store, &slots).await
}

fn list_unlock_slot_hints_from_vgdb1_header(
    header: &Vgdb1Header,
) -> Result<Vec<UnlockSlotHint>, ClientError> {
    let limits = if header.fips_mode() || header.kdf_policy == Vgdb1KdfPolicy::Fips {
        OpenLimits::fips()
    } else {
        OpenLimits::standard()
    };
    let mut out = Vec::with_capacity(header.unlock_slots.len());
    for slot in &header.unlock_slots {
        let manifest = FactorManifest::decode(&slot.factor_manifest, &limits)?;
        let mut factors = Vec::with_capacity(manifest.descriptors.len());
        for (idx, desc) in manifest.descriptors.iter().enumerate() {
            let idx_u8 = u8::try_from(idx).map_err(|_| ClientError::Decode)?;
            let hint_json = slot
                .factor_hints
                .iter()
                .find(|h| h.factor_idx == idx_u8)
                .map(|h| h.hint_json.as_str());
            factors.push(build_factor_hint_info(
                &header.db_id,
                slot.slot_id,
                idx,
                idx_u8,
                desc,
                hint_json,
            )?);
        }
        out.push(UnlockSlotHint {
            db_id: header.db_id,
            slot_id: slot.slot_id,
            slot_label: slot.slot_label.clone(),
            factors,
        });
    }
    Ok(out)
}

fn build_factor_hint_info(
    db_id: &[u8; 16],
    slot_id: Id,
    idx: usize,
    idx_u8: u8,
    desc: &LocalFactorDescriptor,
    hint_json: Option<&str>,
) -> Result<FactorHintInfo, ClientError> {
    let mut info = FactorHintInfo {
        factor_idx: idx_u8,
        kind: desc.kind(),
        yubikey_slot: None,
        yubikey_domain_challenge: None,
        yubikey_serial: None,
        fido2_salt: None,
        fido2_rp_id: None,
        fido2_credential_id: None,
    };
    match desc {
        LocalFactorDescriptor::YubiKeyChallenge {
            slot: yk_slot,
            challenge,
        } => {
            info.yubikey_slot = Some(*yk_slot);
            info.yubikey_domain_challenge =
                Some(yubikey_domain_challenge(db_id, slot_id, idx, challenge)?);
            if let Some(hj) = hint_json {
                validate_local_factor_hint_json(LocalFactorKind::YubiKeyChallenge, hj)?;
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(hj)
                    && let Some(serial) = v.get("serial").and_then(serde_json::Value::as_u64)
                {
                    info.yubikey_serial = u32::try_from(serial).ok();
                }
            }
        }
        LocalFactorDescriptor::Fido2HmacSecret { salt } => {
            info.fido2_salt = Some(*salt);
            if let Some(hj) = hint_json {
                validate_local_factor_hint_json(LocalFactorKind::Fido2HmacSecret, hj)?;
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(hj) {
                    info.fido2_rp_id = v.get("rp_id").and_then(|s| s.as_str()).map(str::to_owned);
                    if let Some(cred_hex) = v.get("credential_id").and_then(|s| s.as_str()) {
                        info.fido2_credential_id = decode_hex_bytes(cred_hex);
                    }
                }
            }
        }
        _ => {}
    }
    Ok(info)
}

#[allow(clippy::unused_async)]
async fn list_unlock_slot_hints_from_store(
    _store: &SqliteVaultStore<VaultSqlitePool>,
    slots: &[vaelguard_core::VaultLocalUnlockSlot],
) -> Result<Vec<UnlockSlotHint>, ClientError> {
    let root_slot = slots
        .iter()
        .min_by_key(|s| (s.created_at, s.id))
        .ok_or(ClientError::NotFound)?;
    let db_id = *root_slot.id.as_bytes();
    let limits = OpenLimits::default();

    let mut out = Vec::new();
    for slot in slots {
        if slot.status != KeyStatus::Active {
            continue;
        }
        let manifest = FactorManifest::decode(&slot.factor_manifest, &limits)?;
        // Mark 2: factor hints live only in `VGDB1` headers, never in SQLite tables,
        // so a plaintext store carries no persisted hint JSON.
        let hints: Vec<Vgdb1FactorHint> = Vec::new();
        let mut factors = Vec::with_capacity(manifest.descriptors.len());

        for (idx, desc) in manifest.descriptors.iter().enumerate() {
            let idx_u8 = u8::try_from(idx).map_err(|_| ClientError::Decode)?;
            let hint_json = hints
                .iter()
                .find(|h| h.factor_idx == idx_u8)
                .map(|h| h.hint_json.as_str());
            factors.push(build_factor_hint_info(
                &db_id, slot.id, idx, idx_u8, desc, hint_json,
            )?);
        }

        out.push(UnlockSlotHint {
            db_id,
            slot_id: slot.id,
            slot_label: slot.slot_label.clone(),
            factors,
        });
    }
    Ok(out)
}

/// Decode an even-length ASCII hex string into raw bytes.
#[doc(hidden)]
#[must_use]
pub fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = decode_hex_nibble(bytes[i])?;
        let lo = decode_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Caller-supplied inputs and hardware/keyring providers for [`unlock_with_providers`].
#[derive(Default)]
pub struct ProviderUnlockInputs<'a> {
    /// Optional password bytes.
    pub password: Option<&'a SecretBytes>,
    /// Optional keyfile path.
    pub keyfile_path: Option<&'a Path>,
    /// Optional in-memory keyfile bytes.
    pub keyfile_bytes: Option<&'a SecretBytes>,
    /// Optional 32-byte recovery key.
    pub recovery: Option<&'a KeyBytes>,
    /// Optional `YubiKey` challenge-response provider.
    pub yubikey: Option<&'a dyn YubiKeyProvider>,
    /// Optional FIDO2 `hmac-secret` PRF provider.
    pub fido2: Option<&'a dyn Fido2PrfProvider>,
    /// Optional OS keyring provider (used for `OsKeyring` factors and opt-in password fallback).
    pub keyring: Option<&'a dyn OsKeyringProvider>,
    /// Optional override FIDO2 `credential_id` bytes if no hint row is persisted.
    pub fido2_credential_id_override: Option<&'a [u8]>,
}

enum OwnedFactorMaterial {
    Password(SecretBytes),
    KeyFilePath(std::path::PathBuf),
    KeyFileBytes(SecretBytes),
    Fido2(KeyBytes),
    OsKeyring(KeyBytes),
    Recovery(KeyBytes),
    YubiKey(YubiKeyResponse),
}

impl OwnedFactorMaterial {
    fn as_input(&self) -> LocalFactorInput<'_> {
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

/// Phase-2 unlock: resolve per-slot hardware challenges, FIDO2 PRF salts, and OS keyring secrets
/// using the supplied providers, then unwrap `local_mk`.
///
/// If explicit `keyfile_path`/`keyfile_bytes` or `recovery` inputs are supplied while `slot_id` is
/// `None`, candidate slots are filtered so unpinned unlock never silently falls back to a
/// weaker slot missing that factor.
///
/// # Errors
/// Returns [`ClientError::AuthFailed`] if no candidate slot unlocks, or [`ClientError`] on
/// missing provider / DB error.
pub async fn unlock_with_providers(
    path: impl AsRef<Path>,
    slot_id: Option<Id>,
    inputs: &ProviderUnlockInputs<'_>,
    litestream_managed: bool,
) -> Result<LocalVaultClient, ClientError> {
    unlock_with_required_providers_with_options(
        path,
        slot_id,
        inputs,
        &[],
        litestream_managed,
        false,
    )
    .await
}

/// Phase-2 unlock enforcing that candidate slots include every factor kind in `required_factors`
/// (preventing silent downgrade to a 1FA password-only slot when explicit hardware/keyfile flags
/// are requested).
///
/// # Errors
/// Returns [`ClientError::AuthFailed`] if no matching slot unlocks, or [`ClientError`] on
/// missing file / provider / DB error.
pub async fn unlock_with_required_providers(
    path: impl AsRef<Path>,
    slot_id: Option<Id>,
    inputs: &ProviderUnlockInputs<'_>,
    required_factors: &[LocalFactorKind],
    litestream_managed: bool,
) -> Result<LocalVaultClient, ClientError> {
    unlock_with_required_providers_with_options(
        path,
        slot_id,
        inputs,
        required_factors,
        litestream_managed,
        false,
    )
    .await
}

/// Phase-2 unlock supporting both `VGDB1` and legacy plaintext SQLite with optional strict
/// `require_fips` policy enforcement, unpinned multi-hardware prompt protection, and an `8`-trial
/// unpinned KDF cap.
///
/// # Errors
/// Returns [`ClientError::FipsDisallowed`], [`ClientError::InvalidInput`],
/// [`ClientError::AuthFailed`], or [`ClientError`] on missing file / provider / DB error.
#[allow(clippy::too_many_lines)]
pub async fn unlock_with_required_providers_with_options(
    path: impl AsRef<Path>,
    slot_id: Option<Id>,
    inputs: &ProviderUnlockInputs<'_>,
    required_factors: &[LocalFactorKind],
    litestream_managed: bool,
    require_fips: bool,
) -> Result<LocalVaultClient, ClientError> {
    if require_fips && required_factors.contains(&LocalFactorKind::YubiKeyChallenge) {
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
        return unlock_plain_with_providers(
            path_ref,
            slot_id,
            inputs,
            required_factors,
            litestream_managed,
        )
        .await;
    }

    ensure_existing_regular_vgdb(path_ref)?;
    match sniff_container_format(path_ref)? {
        DetectedContainer::PlainSqlite => {
            if require_fips {
                return Err(ClientError::FipsDisallowed(
                    "plaintext SQLite vault is disallowed in FIPS mode",
                ));
            }
            unlock_plain_with_providers(
                path_ref,
                slot_id,
                inputs,
                required_factors,
                litestream_managed,
            )
            .await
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

            let hints = list_unlock_slot_hints_from_vgdb1_header(&header)?;
            let limits = if header.fips_mode() || header.kdf_policy == Vgdb1KdfPolicy::Fips {
                OpenLimits::fips()
            } else {
                OpenLimits::standard()
            };

            let candidates: Vec<SlotCandidate<'_>> = header
                .unlock_slots
                .iter()
                .map(|s| SlotCandidate {
                    slot_id: s.slot_id,
                    mk_epoch: s.mk_epoch,
                    factor_manifest: &s.factor_manifest,
                    wrapped_local_mk: &s.wrapped_local_mk,
                })
                .collect();

            let (matched_slot_id, mk) = resolve_matching_slot_mk(
                &hints,
                &candidates,
                slot_id,
                inputs,
                required_factors,
                limits,
            )
            .await?;

            LocalVaultClient::open_unlocked_vgdb1(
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

struct SlotCandidate<'a> {
    slot_id: Id,
    mk_epoch: u32,
    factor_manifest: &'a [u8],
    wrapped_local_mk: &'a [u8],
}

async fn unlock_plain_with_providers(
    path_ref: &Path,
    slot_id: Option<Id>,
    inputs: &ProviderUnlockInputs<'_>,
    required_factors: &[LocalFactorKind],
    litestream_managed: bool,
) -> Result<LocalVaultClient, ClientError> {
    let file_store = open_with_options(
        path_ref,
        OpenOptions {
            store_format: StoreFormat::LocalSqlite,
            litestream_managed,
            ..OpenOptions::default()
        },
    )
    .await?;
    let is_disk = path_ref != Path::new(":memory:");
    let store = SqliteVaultStore::with_options(
        VaultSqlitePool::File(file_store.provider().clone()),
        StoreFormat::LocalSqlite,
        is_disk,
        litestream_managed,
    );
    let slots = store.list_local_unlock_slots().await?;
    let hints = list_unlock_slot_hints_from_store(&store, &slots).await?;
    let candidates: Vec<SlotCandidate<'_>> = slots
        .iter()
        .filter(|s| s.status == KeyStatus::Active)
        .filter_map(|s| {
            s.wrapped_local_mk.as_deref().map(|wrapped| SlotCandidate {
                slot_id: s.id,
                mk_epoch: 1,
                factor_manifest: &s.factor_manifest,
                wrapped_local_mk: wrapped,
            })
        })
        .collect();

    let (matched_slot_id, mk) = resolve_matching_slot_mk(
        &hints,
        &candidates,
        slot_id,
        inputs,
        required_factors,
        OpenLimits::default(),
    )
    .await?;

    let db_id = hints
        .iter()
        .find(|h| h.slot_id == matched_slot_id)
        .ok_or(ClientError::NotFound)?
        .db_id;

    let (scope_id, vault_id) = LocalVaultClient::scope_and_vault_of(&store).await?;
    Ok(LocalVaultClient::from_parts(
        store,
        scope_id,
        vault_id,
        db_id,
        matched_slot_id,
        mk,
        false,
        crate::local::VgdbContainerMode::PlainSqlite,
        None,
        path_ref.to_path_buf(),
        None,
    ))
}

#[allow(clippy::too_many_lines)]
async fn resolve_matching_slot_mk(
    hints: &[UnlockSlotHint],
    candidates: &[SlotCandidate<'_>],
    slot_id: Option<Id>,
    inputs: &ProviderUnlockInputs<'_>,
    required_factors: &[LocalFactorKind],
    limits: OpenLimits,
) -> Result<(Id, KeyBytes), ClientError> {
    let require_keyfile = inputs.keyfile_path.is_some()
        || inputs.keyfile_bytes.is_some()
        || required_factors.contains(&LocalFactorKind::KeyFile);
    let require_recovery =
        inputs.recovery.is_some() || required_factors.contains(&LocalFactorKind::Recovery);
    let require_yubikey = required_factors.contains(&LocalFactorKind::YubiKeyChallenge);
    let require_fido2 = required_factors.contains(&LocalFactorKind::Fido2HmacSecret);
    let require_keyring = required_factors.contains(&LocalFactorKind::OsKeyring);

    let matches_filters = |slot_hint: &UnlockSlotHint| -> bool {
        let has_kind = |k: LocalFactorKind| slot_hint.factors.iter().any(|f| f.kind == k);
        (!require_keyfile || has_kind(LocalFactorKind::KeyFile))
            && (!require_recovery || has_kind(LocalFactorKind::Recovery))
            && (!require_yubikey || has_kind(LocalFactorKind::YubiKeyChallenge))
            && (!require_fido2 || has_kind(LocalFactorKind::Fido2HmacSecret))
            && (!require_keyring || has_kind(LocalFactorKind::OsKeyring))
            && required_factors.iter().all(|&req| has_kind(req))
    };

    if slot_id.is_none() {
        let promptable_hw_slots = hints
            .iter()
            .filter(|h| matches_filters(h))
            .filter(|h| {
                h.factors.iter().any(|f| {
                    (f.kind == LocalFactorKind::YubiKeyChallenge && inputs.yubikey.is_some())
                        || (f.kind == LocalFactorKind::Fido2HmacSecret && inputs.fido2.is_some())
                })
            })
            .count();
        if promptable_hw_slots > 1 {
            return Err(ClientError::InvalidInput(
                "multiple hardware unlock slots present; pass --slot-id",
            ));
        }
    }

    let mut kdf_trials = 0usize;
    for slot_hint in hints {
        if let Some(target) = slot_id
            && slot_hint.slot_id != target
        {
            continue;
        }
        if slot_id.is_none() && !matches_filters(slot_hint) {
            continue;
        }
        let Some(slot) = candidates.iter().find(|s| s.slot_id == slot_hint.slot_id) else {
            continue;
        };
        let slot_has_os_keyring = slot_hint
            .factors
            .iter()
            .any(|f| f.kind == LocalFactorKind::OsKeyring);

        let mut owned = Vec::with_capacity(slot_hint.factors.len());
        let mut build_ok = true;

        for f in &slot_hint.factors {
            let mat = match f.kind {
                LocalFactorKind::Password => {
                    if let Some(pw) = inputs.password {
                        OwnedFactorMaterial::Password(SecretBytes::from_slice(pw.expose()))
                    } else if !slot_has_os_keyring
                        && let Some(kr) = inputs.keyring
                        && kr.is_available()
                        && let Ok(Some(cached_pw)) = kr
                            .load_secret(
                                slot_hint.db_id,
                                slot_hint.slot_id,
                                KeyringPurpose::UnlockPassword,
                            )
                            .await
                    {
                        OwnedFactorMaterial::Password(cached_pw)
                    } else {
                        build_ok = false;
                        break;
                    }
                }
                LocalFactorKind::KeyFile => {
                    if let Some(p) = inputs.keyfile_path {
                        OwnedFactorMaterial::KeyFilePath(p.to_path_buf())
                    } else if let Some(b) = inputs.keyfile_bytes {
                        OwnedFactorMaterial::KeyFileBytes(SecretBytes::from_slice(b.expose()))
                    } else {
                        build_ok = false;
                        break;
                    }
                }
                LocalFactorKind::Recovery => {
                    if let Some(rec) = inputs.recovery {
                        OwnedFactorMaterial::Recovery(KeyBytes::new(*rec.expose()))
                    } else {
                        build_ok = false;
                        break;
                    }
                }
                LocalFactorKind::OsKeyring => {
                    let Some(kr) = inputs.keyring else {
                        build_ok = false;
                        break;
                    };
                    let Ok(Some(sec)) = kr
                        .load_secret(slot_hint.db_id, slot_hint.slot_id, KeyringPurpose::Factor)
                        .await
                    else {
                        build_ok = false;
                        break;
                    };
                    let Some(kb) = KeyBytes::from_slice(sec.expose()) else {
                        build_ok = false;
                        break;
                    };
                    OwnedFactorMaterial::OsKeyring(kb)
                }
                LocalFactorKind::YubiKeyChallenge => {
                    let (Some(yk), Some(yk_slot), Some(chal)) =
                        (inputs.yubikey, f.yubikey_slot, f.yubikey_domain_challenge)
                    else {
                        build_ok = false;
                        break;
                    };
                    match yk.challenge_response(yk_slot, &chal).await {
                        Ok(resp) => OwnedFactorMaterial::YubiKey(resp),
                        Err(e) if slot_id.is_some() || require_yubikey => return Err(e),
                        Err(_) => {
                            build_ok = false;
                            break;
                        }
                    }
                }
                LocalFactorKind::Fido2HmacSecret => {
                    let (Some(fido), Some(salt)) = (inputs.fido2, f.fido2_salt) else {
                        build_ok = false;
                        break;
                    };
                    let cred_id = f
                        .fido2_credential_id
                        .as_deref()
                        .or(inputs.fido2_credential_id_override);
                    let Some(cid) = cred_id else {
                        build_ok = false;
                        break;
                    };
                    match fido.evaluate_prf(cid, &salt).await {
                        Ok(prf) => OwnedFactorMaterial::Fido2(prf),
                        Err(e) if slot_id.is_some() || require_fido2 => return Err(e),
                        Err(_) => {
                            build_ok = false;
                            break;
                        }
                    }
                }
            };
            owned.push(mat);
        }

        if !build_ok {
            if slot_id.is_some() {
                return Err(ClientError::AuthFailed);
            }
            continue;
        }

        if slot_id.is_none() {
            kdf_trials += 1;
            if kdf_trials > MAX_UNPINNED_KDF_TRIALS {
                break;
            }
        }

        let db_id = slot_hint.db_id;
        let target_slot_id = slot.slot_id;
        let mk_epoch = slot.mk_epoch;
        let manifest_bytes = slot.factor_manifest.to_vec();
        let wrapped_mk = slot.wrapped_local_mk.to_vec();
        let unlock_res = tokio::task::spawn_blocking(move || {
            let borrowed: Vec<LocalFactorInput<'_>> =
                owned.iter().map(OwnedFactorMaterial::as_input).collect();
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
        .map_err(|_| ClientError::Io("local mk unlock task failed"))?;

        match unlock_res {
            Ok(mk) => return Ok((target_slot_id, mk)),
            Err(vaelguard_seal::SealError::FipsDisallowed(msg)) => {
                return Err(ClientError::FipsDisallowed(msg));
            }
            Err(_) if slot_id.is_some() => return Err(ClientError::AuthFailed),
            Err(_) => {}
        }
    }

    Err(ClientError::AuthFailed)
}

/// Persist a non-secret discovery hint for an enrolled slot factor.
///
/// Mark 2 factor hints live only inside the `VGDB1` container header, so this
/// registers the hint with the container persister (it is written on the next
/// persisted snapshot). Plain-SQLite containers have no header to carry hints
/// and fail closed with [`ClientError::Unsupported`].
///
/// # Errors
/// Returns [`ClientError`] if hint validation fails or the container cannot
/// carry header hints.
pub async fn upsert_slot_factor_hint(
    client: &LocalVaultClient,
    slot_id: Id,
    factor_idx: u8,
    factor_kind: LocalFactorKind,
    hint_json: &str,
) -> Result<(), ClientError> {
    validate_local_factor_hint_json(factor_kind, hint_json)
        .map_err(|_| ClientError::InvalidInput("invalid factor hint"))?;
    let persister = client.vgdb1_persister().ok_or(ClientError::Unsupported(
        "factor hints require a VGDB1 container (Mark 2 header-only hints)",
    ))?;
    persister.upsert_hint(
        slot_id,
        Vgdb1FactorHint {
            factor_idx,
            factor_kind,
            hint_json: hint_json.to_owned(),
        },
    )
}
