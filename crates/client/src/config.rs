//! Non-secret XDG configuration (`config.json`) and multi-`.vgdb` profile management.
//!
//! Never persists passphrases, keyfiles, recovery keys, `local_mk`, DEKs, or `vgc_*` tokens.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaelsguard_core::VaultSlug;

use crate::error::ClientError;

/// Maximum permitted size of `config.json` (`64 KiB`).
pub const MAX_CONFIG_BYTES: usize = 65_536;
/// Minimum clipboard auto-clear TTL in seconds (`5`).
pub const MIN_CLIPBOARD_TTL_SECS: u64 = 5;
/// Default clipboard auto-clear TTL in seconds (`30`).
pub const DEFAULT_CLIPBOARD_TTL_SECS: u64 = 30;
/// Maximum clipboard auto-clear TTL in seconds (`300`).
pub const MAX_CLIPBOARD_TTL_SECS: u64 = 300;
/// Minimum daemon idle auto-lock timeout in seconds (`30`).
pub const MIN_IDLE_LOCK_SECS: u64 = 30;
/// Default daemon idle auto-lock timeout in seconds (`900`).
pub const DEFAULT_IDLE_LOCK_SECS: u64 = 900;
/// Maximum daemon idle auto-lock timeout in seconds (`86_400`).
pub const MAX_IDLE_LOCK_SECS: u64 = 86_400;
/// Maximum number of configured `.vgdb` profiles (`256`).
pub const MAX_DB_PROFILES: usize = 256;
/// Maximum UTF-8 byte length of a configured filesystem path (`4096`).
const MAX_CONFIG_PATH_BYTES: usize = 4096;

const fn default_clipboard_ttl_secs() -> u64 {
    DEFAULT_CLIPBOARD_TTL_SECS
}

const fn default_idle_lock_secs() -> u64 {
    DEFAULT_IDLE_LOCK_SECS
}

/// Non-secret metadata for a named `.vgdb` database profile in `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbProfile {
    /// Filesystem path to the `.vgdb` SQLite database.
    pub path: PathBuf,
    /// Optional default vault slug inside this database.
    #[serde(default)]
    pub default_vault: Option<String>,
    /// Whether this database uses Litestream-compatible journal settings.
    #[serde(default)]
    pub litestream: bool,
}

/// Non-secret client & local daemon configuration (`config.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VaelsguardConfig {
    /// Named `.vgdb` profiles keyed by validated alias slug (`1..=64` `[a-z0-9-]`).
    pub databases: BTreeMap<String, DbProfile>,
    /// Currently selected database profile alias.
    pub active_db: Option<String>,
    /// Currently selected vault slug.
    pub active_vault: Option<String>,
    /// Optional override directory for daemon sockets (`daemon.sock` / `agent.sock`).
    pub daemon_socket_dir: Option<PathBuf>,
    /// Clipboard auto-clear TTL in seconds (`5..=300`, default `30`).
    #[serde(default = "default_clipboard_ttl_secs")]
    pub clipboard_ttl_secs: u64,
    /// Daemon idle auto-lock timeout in seconds (`30..=86_400`, default `900`).
    #[serde(default = "default_idle_lock_secs")]
    pub idle_lock_secs: u64,
}

impl Default for VaelsguardConfig {
    fn default() -> Self {
        Self {
            databases: BTreeMap::new(),
            active_db: None,
            active_vault: None,
            daemon_socket_dir: None,
            clipboard_ttl_secs: DEFAULT_CLIPBOARD_TTL_SECS,
            idle_lock_secs: DEFAULT_IDLE_LOCK_SECS,
        }
    }
}

/// Validate a non-secret filesystem path stored in `config.json`.
///
/// Rejects empty paths, NUL bytes, control characters, `file:` URIs, and paths exceeding `4096` bytes.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if validation fails.
pub fn validate_config_path(path: &Path) -> Result<(), ClientError> {
    let raw = path
        .to_str()
        .ok_or(ClientError::InvalidInput("config path must be valid UTF-8"))?;
    if raw.is_empty()
        || raw.len() > MAX_CONFIG_PATH_BYTES
        || raw.bytes().any(|b| b < 0x20 || b == 0x7F)
        || raw.chars().any(char::is_control)
        || raw
            .as_bytes()
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
    {
        return Err(ClientError::InvalidInput("invalid config path"));
    }
    Ok(())
}

/// Validate all structural and safety bounds of a [`VaelsguardConfig`].
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if any alias, vault slug, path, or timeout bound is invalid.
pub fn validate_config(cfg: &VaelsguardConfig) -> Result<(), ClientError> {
    if cfg.databases.len() > MAX_DB_PROFILES {
        return Err(ClientError::InvalidInput("too many database profiles"));
    }
    if !(MIN_CLIPBOARD_TTL_SECS..=MAX_CLIPBOARD_TTL_SECS).contains(&cfg.clipboard_ttl_secs) {
        return Err(ClientError::InvalidInput(
            "clipboard_ttl_secs must be within 5..=300",
        ));
    }
    if !(MIN_IDLE_LOCK_SECS..=MAX_IDLE_LOCK_SECS).contains(&cfg.idle_lock_secs) {
        return Err(ClientError::InvalidInput(
            "idle_lock_secs must be within 30..=86400",
        ));
    }
    for (alias, profile) in &cfg.databases {
        VaultSlug::parse(alias)?;
        validate_config_path(&profile.path)?;
        if let Some(dv) = &profile.default_vault {
            VaultSlug::parse(dv)?;
        }
    }
    if let Some(active) = &cfg.active_db {
        VaultSlug::parse(active)?;
    }
    if let Some(active_vault) = &cfg.active_vault {
        VaultSlug::parse(active_vault)?;
    }
    if let Some(sock_dir) = &cfg.daemon_socket_dir {
        validate_config_path(sock_dir)?;
    }
    Ok(())
}

/// Pure, bounded parser for `config.json` bytes (`<= 64 KiB`).
///
/// Rejects oversized payloads, NUL bytes, unexpected ASCII control characters, unknown JSON fields,
/// invalid alias/vault slugs, invalid paths, and out-of-range TTLs.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] or [`ClientError::Decode`] on malformed or unsafe input.
pub fn parse_config_json(bytes: &[u8]) -> Result<VaelsguardConfig, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_CONFIG_BYTES {
        return Err(ClientError::InvalidInput(
            "config payload empty or oversized",
        ));
    }
    if bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
    {
        return Err(ClientError::InvalidInput(
            "config contains disallowed control or NUL byte",
        ));
    }
    let cfg: VaelsguardConfig = serde_json::from_slice(bytes).map_err(|_| ClientError::Decode)?;
    validate_config(&cfg)?;
    Ok(cfg)
}

/// Resolve the default Vaelsguard configuration file path:
/// `$VAELSGUARD_CONFIG_DIR/config.json` if `VAELSGUARD_CONFIG_DIR` is set and non-empty,
/// otherwise `<XDG_CONFIG_HOME>/vaelsguard/config.json`.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if the directory cannot be resolved or fails path safety checks.
pub fn default_config_path() -> Result<PathBuf, ClientError> {
    if let Some(override_dir) = std::env::var_os("VAELSGUARD_CONFIG_DIR")
        && !override_dir.is_empty()
    {
        let dir = PathBuf::from(override_dir);
        validate_config_path(&dir)?;
        return Ok(dir.join("config.json"));
    }
    let dirs = directories::BaseDirs::new().ok_or(ClientError::Unavailable(
        "cannot resolve user config directory",
    ))?;
    let path = dirs.config_dir().join("vaelsguard").join("config.json");
    validate_config_path(&path)?;
    Ok(path)
}

/// Resolve the default Vaelsguard `.vgdb` database file path:
/// `$VAELSGUARD_DATA_DIR/default.vgdb` if `VAELSGUARD_DATA_DIR` is set and non-empty,
/// otherwise `<XDG_DATA_HOME>/vaelsguard/default.vgdb`.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if the directory cannot be resolved or fails path safety checks.
pub fn default_vgdb_path() -> Result<PathBuf, ClientError> {
    if let Some(override_dir) = std::env::var_os("VAELSGUARD_DATA_DIR")
        && !override_dir.is_empty()
    {
        let dir = PathBuf::from(override_dir);
        validate_config_path(&dir)?;
        return Ok(dir.join("default.vgdb"));
    }
    let dirs = directories::BaseDirs::new().ok_or(ClientError::Unavailable(
        "cannot resolve user data directory",
    ))?;
    let path = dirs
        .data_local_dir()
        .join("vaelsguard")
        .join("default.vgdb");
    validate_config_path(&path)?;
    Ok(path)
}

/// Load and validate `config.json` from `path` (returning [`VaelsguardConfig::default()`] if the
/// file does not exist).
///
/// Enforces symlink rejection, owner/regular-file checks on Unix, and the `64 KiB` ceiling.
///
/// # Errors
/// Returns [`ClientError`] on invalid path, symlink, I/O error, or malformed config JSON.
pub fn load_config(path: &Path) -> Result<VaelsguardConfig, ClientError> {
    validate_config_path(path)?;
    match open_regular_nofollow_readonly(path) {
        Ok(mut file) => {
            let meta = file
                .metadata()
                .map_err(|_| ClientError::Io("failed stating config file"))?;
            if meta.len() > MAX_CONFIG_BYTES as u64 {
                return Err(ClientError::InvalidInput("config file exceeds 64 KiB"));
            }
            let mut buf = Vec::with_capacity(MAX_CONFIG_BYTES + 1);
            std::io::Read::by_ref(&mut file)
                .take((MAX_CONFIG_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|_| ClientError::Io("failed reading config file"))?;
            if buf.len() > MAX_CONFIG_BYTES {
                return Err(ClientError::InvalidInput("config file exceeds 64 KiB"));
            }
            parse_config_json(&buf)
        }
        Err(ClientError::NotFound) => Ok(VaelsguardConfig::default()),
        Err(e) => Err(e),
    }
}

/// Atomically persist `cfg` to `path` with `0700` parent directory and `0600` file permissions.
///
/// # Errors
/// Returns [`ClientError`] on validation failure, symlinked parent/target, or I/O error.
pub fn save_config(path: &Path, cfg: &VaelsguardConfig) -> Result<(), ClientError> {
    validate_config_path(path)?;
    validate_config(cfg)?;
    let encoded = serde_json::to_vec_pretty(cfg)
        .map_err(|_| ClientError::InvalidInput("config serialize failed"))?;
    if encoded.len() > MAX_CONFIG_BYTES {
        return Err(ClientError::InvalidInput("encoded config exceeds 64 KiB"));
    }
    let parent =
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(ClientError::InvalidInput(
                "config path has no parent directory",
            ))?;
    ensure_secure_dir_0700(parent)?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| ClientError::Io("rng failure"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ClientError::InvalidInput("invalid config file name"))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix}"));

    let write_res = (|| -> Result<(), ClientError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|_| ClientError::Io("failed creating temp config file"))?;
        f.write_all(&encoded)
            .map_err(|_| ClientError::Io("failed writing temp config file"))?;
        f.sync_all()
            .map_err(|_| ClientError::Io("failed syncing temp config file"))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::MetadataExt;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.uid() != current_uid()?
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::InvalidInput(
                "refusing symlinked or unowned config target",
            ));
        }
    }
    #[cfg(not(unix))]
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::InvalidInput(
            "refusing symlinked or non-regular config target",
        ));
    }

    if std::fs::rename(&tmp_path, path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::Io("failed renaming temp config file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Create or verify a directory with `0700` permissions (rejecting symlinks and foreign owners on Unix).
///
/// # Errors
/// Returns [`ClientError`] on symlink, ownership mismatch, or I/O error.
pub fn ensure_secure_dir_0700(dir: &Path) -> Result<(), ClientError> {
    #[cfg(unix)]
    {
        ensure_secure_dir_unix(dir)
    }
    #[cfg(not(unix))]
    {
        ensure_secure_dir_non_unix(dir)
    }
}

#[cfg(unix)]
fn ensure_secure_dir_unix(dir: &Path) -> Result<(), ClientError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let uid = current_uid()?;

    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() {
        match std::fs::symlink_metadata(cur) {
            Ok(meta) => {
                if cur == dir && (meta.file_type().is_symlink() || !meta.file_type().is_dir()) {
                    return Err(ClientError::InvalidInput("config dir is not a real dir"));
                }
                if meta.uid() != 0 && meta.uid() != uid {
                    return Err(ClientError::InvalidInput("untrusted ancestor owner"));
                }
                if cur != dir && !meta.file_type().is_symlink() && !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "ancestor path is not a directory",
                    ));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                let Some(next) = cur.parent() else {
                    break;
                };
                cur = next;
            }
            Err(_) => return Err(ClientError::Io("failed inspecting config dir")),
        }
    }
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(pmeta) = std::fs::symlink_metadata(parent)
    {
        if pmeta.uid() != 0 && pmeta.uid() != uid {
            return Err(ClientError::InvalidInput("untrusted parent dir owner"));
        }
        if !pmeta.file_type().is_symlink() && !pmeta.file_type().is_dir() {
            return Err(ClientError::InvalidInput("parent path is not a directory"));
        }
    }
    for d in missing.into_iter().rev() {
        match std::fs::DirBuilder::new().mode(0o700).create(&d) {
            Ok(()) => {
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                    .map_err(|_| ClientError::Io("failed setting 0700 permissions"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(ClientError::Io("failed creating config dir")),
        }
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|_| ClientError::Io("failed verifying config dir"))?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_dir()
        || meta.uid() != uid
        || (meta.mode() & 0o777) != 0o700
    {
        return Err(ClientError::InvalidInput(
            "config dir ownership, type, or 0700 mode invalid",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_secure_dir_non_unix(dir: &Path) -> Result<(), ClientError> {
    let mut cur = dir.parent();
    while let Some(ancestor) = cur {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "config dir ancestor is symlinked or not a directory",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(ClientError::Io("failed inspecting config dir ancestor")),
        }
        cur = ancestor.parent();
    }
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ClientError::InvalidInput("config dir is not a real dir"));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)
                .map_err(|_| ClientError::Io("failed creating config dir"))?;
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|_| ClientError::Io("failed verifying config dir"))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ClientError::InvalidInput("config dir is not a real dir"));
            }
            Ok(())
        }
        Err(_) => Err(ClientError::Io("failed inspecting config dir")),
    }
}

pub(crate) fn open_regular_nofollow_readonly(path: &Path) -> Result<File, ClientError> {
    #[cfg(not(unix))]
    {
        let sym_meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => ClientError::NotFound,
            _ => ClientError::Io("failed stating config file"),
        })?;
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            return Err(ClientError::InvalidInput(
                "config path is not a regular file",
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
    let file = opts.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ClientError::NotFound,
        _ => ClientError::Io("failed opening config file"),
    })?;
    let meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating config file"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "config path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_uid()? {
            return Err(ClientError::InvalidInput("config file owner mismatch"));
        }
    }
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn current_uid() -> Result<u32, ClientError> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let _guard = handle.enter();
        let (a, _b) = tokio::net::UnixStream::pair()
            .map_err(|_| ClientError::Io("failed creating unix socket pair for uid check"))?;
        let cred = a
            .peer_cred()
            .map_err(|_| ClientError::Io("failed reading peer_cred for uid check"))?;
        return Ok(cred.uid());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(|_| ClientError::Io("failed creating runtime for uid check"))?;
    rt.block_on(async {
        let (a, _b) = tokio::net::UnixStream::pair()
            .map_err(|_| ClientError::Io("failed creating unix socket pair for uid check"))?;
        let cred = a
            .peer_cred()
            .map_err(|_| ClientError::Io("failed reading peer_cred for uid check"))?;
        Ok(cred.uid())
    })
}
