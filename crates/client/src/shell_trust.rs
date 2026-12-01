//! Directory-scoped `.vaelsguard.toml` parser, dedicated `shell_trust.json` store (`0o600`,
//! `<= 64 KiB`, `<= 128` entries), and unified `validate_shell_env_var` blocklist enforcement.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaelsguard_core::{Timestamp, VaultSlug, VgUri, format_rfc3339_micros, parse_rfc3339_micros};

use crate::config::{default_config_path, ensure_secure_dir_0700, validate_config_path};
use crate::dotenv::MAX_DOTENV_VALUE_BYTES;
use crate::error::ClientError;

/// Maximum permitted `.vaelsguard.toml` size (`64 KiB`).
pub const MAX_SHELL_CONFIG_BYTES: usize = 65_536;
/// Maximum permitted `shell_trust.json` size (`64 KiB`).
pub const MAX_SHELL_TRUST_BYTES: usize = 65_536;
/// Maximum number of trusted directories persisted in `shell_trust.json` (`128`).
pub const MAX_SHELL_TRUST_ENTRIES: usize = 128;
/// Maximum byte length of `__VAELSGUARD_EXPORTED` (`16 KiB`).
pub const MAX_EXPORTED_VARS_BYTES: usize = 16_384;
/// Maximum number of tracked exported variable names (`256`).
pub const MAX_EXPORTED_VARS_COUNT: usize = 256;
/// Maximum upward directory traversal depth when discovering `.vaelsguard.toml` (`64`).
pub const MAX_SHELL_DISCOVERY_DEPTH: usize = 64;
/// Directory configuration file name (`.vaelsguard.toml`).
pub const SHELL_CONFIG_FILENAME: &str = ".vaelsguard.toml";
/// Dedicated shell trust store file name (`shell_trust.json`).
pub const SHELL_TRUST_FILENAME: &str = "shell_trust.json";

const BLOCKED_SHELL_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "NODE_",
    "PERL",
    "RUBY",
    "PHP_",
    "LUA_",
    "GIT_",
    "VAELSGUARD_",
    "VG_",
    "VGC_",
    "AWS_",
    "NPM_CONFIG_",
    "__VAELSGUARD_",
    "LC_",
    "NU_",
    "BASH_FUNC_",
];

const BLOCKED_SHELL_ENV_EXACT: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "GLOBIGNORE",
    "IFS",
    "SHELLOPTS",
    "BASHOPTS",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PROMPT_COMMAND",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "PSQLRC",
    "PGPASSFILE",
    "CURL_HOME",
    "WGETRC",
    "SSLKEYLOGFILE",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "NLSPATH",
    "RES_OPTIONS",
    "GLIBC_TUNABLES",
    "MALLOC_CHECK_",
    "ZDOTDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "DOCKER_CONFIG",
    "KUBECONFIG",
    "SSH_ASKPASS",
    "CARGO_HOME",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "DENO_DIR",
    "BUN_INSTALL",
    "GOPATH",
    "GOENV",
    "FPATH",
    "DOTNET_STARTUP_HOOKS",
    "COR_PROFILER",
    "CORECLR_PROFILER",
    "SHELL",
    "PWD",
    "OLDPWD",
    "SHLVL",
    "TERM",
    "USER",
    "LOGNAME",
    "UID",
    "EUID",
    "PPID",
    "RANDOM",
    "LINENO",
    "SECONDS",
    "SSH_AUTH_SOCK",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "HISTFILE",
    "HISTSIZE",
    "HISTFILESIZE",
    "TMOUT",
    "LANG",
    "TZ",
    "COMSPEC",
    "PATHEXT",
    "PSMODULEPATH",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "ENV_CONVERSIONS",
];

/// Validate a shell-exported environment variable name (`^[A-Za-z_][A-Za-z0-9_]*$`, `1..=128` bytes)
/// against the complete shell, OS, desktop, loader, interpreter, and vault blocklist.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] on invalid syntax/length or [`ClientError::Forbidden`] if
/// the variable name matches any blocked prefix or exact name (case-insensitively).
pub fn validate_shell_env_var(name: &str) -> Result<(), ClientError> {
    if name.is_empty() || name.len() > 128 {
        return Err(ClientError::InvalidInput("invalid shell env var length"));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(ClientError::InvalidInput(
            "invalid shell env var characters",
        ));
    }
    let upper = name.to_ascii_uppercase();
    if BLOCKED_SHELL_ENV_EXACT.contains(&upper.as_str())
        || BLOCKED_SHELL_ENV_PREFIXES
            .iter()
            .any(|pfx| upper.starts_with(pfx))
    {
        return Err(ClientError::Forbidden);
    }
    Ok(())
}

/// Parse and validate `__VAELSGUARD_EXPORTED` (`<= 16_384` bytes, `<= 256` comma-separated names,
/// every name validated via [`validate_shell_env_var`]).
///
/// # Errors
/// Returns [`ClientError`] on oversized payload, count overflow, or invalid/blocked variable name.
pub fn parse_exported_env_names(raw: &str) -> Result<Vec<String>, ClientError> {
    if raw.len() > MAX_EXPORTED_VARS_BYTES {
        return Err(ClientError::InvalidInput(
            "__VAELSGUARD_EXPORTED exceeds 16 KiB",
        ));
    }
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        let name = part.trim();
        if name.is_empty() {
            continue;
        }
        if out.len() >= MAX_EXPORTED_VARS_COUNT {
            return Err(ClientError::InvalidInput(
                "__VAELSGUARD_EXPORTED exceeds 256 keys",
            ));
        }
        validate_shell_env_var(name)?;
        if !out.iter().any(|existing| existing == name) {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

/// Directory-scoped `.vaelsguard.toml` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellDirConfig {
    /// Optional profile alias or `.vgdb` filesystem path.
    #[serde(default)]
    pub db: Option<String>,
    /// Optional default vault slug.
    #[serde(default)]
    pub vault: Option<String>,
    /// Environment variable bindings (`vg://...` secret URI or literal non-secret string).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Parse and validate `.vaelsguard.toml` bytes (`<= 64 KiB`, `deny_unknown_fields`, NUL/control
/// checks, [`validate_shell_env_var`] on all `[env]` keys, and [`VgUri::parse`] on `vg://` values).
///
/// # Errors
/// Returns [`ClientError`] on oversized input, disallowed control/NUL bytes, TOML syntax or
/// unknown-field error, invalid `vault` slug / `db` path, or invalid/blocked env var names/values.
pub fn parse_shell_config_toml(bytes: &[u8]) -> Result<ShellDirConfig, ClientError> {
    if bytes.len() > MAX_SHELL_CONFIG_BYTES {
        return Err(ClientError::InvalidInput(
            ".vaelsguard.toml exceeds 64 KiB limit",
        ));
    }
    if bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
    {
        return Err(ClientError::InvalidInput(
            ".vaelsguard.toml contains disallowed control or NUL byte",
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ClientError::InvalidInput(".vaelsguard.toml must be valid UTF-8"))?;
    let cfg: ShellDirConfig = toml::from_str(text).map_err(|_| ClientError::Decode)?;

    if let Some(ref db) = cfg.db {
        validate_config_path(Path::new(db))?;
    }
    if let Some(ref v) = cfg.vault {
        VaultSlug::parse(v)?;
    }
    if cfg.env.len() > MAX_EXPORTED_VARS_COUNT {
        return Err(ClientError::InvalidInput(
            ".vaelsguard.toml [env] exceeds 256 entries",
        ));
    }
    for (k, v) in &cfg.env {
        validate_shell_env_var(k)?;
        if v.as_bytes().contains(&0) || v.len() > MAX_DOTENV_VALUE_BYTES {
            return Err(ClientError::InvalidInput(
                ".vaelsguard.toml [env] value contains NUL or exceeds 64 KiB",
            ));
        }
        if v.starts_with("vg://") {
            let _ = VgUri::parse(v)?;
        }
    }
    Ok(cfg)
}

/// Trust record persisted in `shell_trust.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedShellDir {
    /// Canonical path to the trusted `.vaelsguard.toml` file.
    pub config_path: PathBuf,
    /// Lowercase SHA-256 hex digest (`64` hex chars) of the exact trusted `.vaelsguard.toml` bytes.
    pub sha256_hex: String,
    /// RFC3339 microsecond timestamp when trusted.
    pub trusted_at: String,
}

/// Trust check outcome for a discovered `.vaelsguard.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellTrustStatus {
    /// Exact SHA-256 match against `shell_trust.json`.
    Trusted,
    /// Directory config exists on disk but is not recorded in `shell_trust.json`.
    Untrusted,
    /// Directory config exists in `shell_trust.json` but its SHA-256 digest changed on disk.
    Modified,
}

/// Dedicated trust store (`<config_dir>/shell_trust.json`, `0o600`, `<= 64 KiB`, `<= 128` entries).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShellTrustStore {
    /// Trusted `.vaelsguard.toml` entries (`<= 128`).
    pub entries: Vec<TrustedShellDir>,
}

impl ShellTrustStore {
    /// Verify `raw_bytes` against `canonical_config_path` in constant time (`subtle::ConstantTimeEq`).
    #[must_use]
    pub fn check_bytes(&self, canonical_config_path: &Path, raw_bytes: &[u8]) -> ShellTrustStatus {
        let Some(entry) = self
            .entries
            .iter()
            .find(|e| e.config_path == canonical_config_path)
        else {
            return ShellTrustStatus::Untrusted;
        };
        let actual_hex = sha256_hex_lower(raw_bytes);
        if bool::from(actual_hex.as_bytes().ct_eq(entry.sha256_hex.as_bytes())) {
            ShellTrustStatus::Trusted
        } else {
            ShellTrustStatus::Modified
        }
    }

    /// Trust a `.vaelsguard.toml` file after verifying ancestor symlinks, canonicalizing the
    /// containing directory, opening with `O_NOFOLLOW | O_NONBLOCK` + `(dev, ino)` verification,
    /// parsing, and hashing that exact in-memory buffer (zero TOCTOU).
    ///
    /// # Errors
    /// Returns [`ClientError`] on symlinked path/ancestors, I/O error, parse failure, or `> 128` entries.
    pub fn trust_file(
        &mut self,
        config_or_dir_path: &Path,
        now: Timestamp,
    ) -> Result<(TrustedShellDir, ShellDirConfig), ClientError> {
        let dir_path = if config_or_dir_path.file_name().and_then(|n| n.to_str())
            == Some(SHELL_CONFIG_FILENAME)
        {
            config_or_dir_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
        } else {
            config_or_dir_path
        };

        ensure_no_symlinks_to_dir(dir_path)?;
        let canon_dir = std::fs::canonicalize(dir_path).map_err(|_| ClientError::NotFound)?;
        let canon_cfg = canon_dir.join(SHELL_CONFIG_FILENAME);
        validate_config_path(&canon_cfg)?;

        let raw_bytes = read_bounded_shell_config_bytes(&canon_cfg)?;
        let parsed_cfg = parse_shell_config_toml(&raw_bytes)?;
        let sha256_hex = sha256_hex_lower(&raw_bytes);
        let trusted_at = format_rfc3339_micros(now)?;

        let record = TrustedShellDir {
            config_path: canon_cfg.clone(),
            sha256_hex,
            trusted_at,
        };
        if let Some(existing) = self.entries.iter_mut().find(|e| e.config_path == canon_cfg) {
            *existing = record.clone();
        } else {
            if self.entries.len() >= MAX_SHELL_TRUST_ENTRIES {
                return Err(ClientError::InvalidInput(
                    "shell_trust.json exceeds 128 trusted directories",
                ));
            }
            self.entries.push(record.clone());
        }
        Ok((record, parsed_cfg))
    }

    /// Remove any entry matching `config_or_dir_path` (canonicalized if possible, including the
    /// parent directory when `.vaelsguard.toml` was already removed, or exact match).
    pub fn untrust_path(&mut self, config_or_dir_path: &Path) -> bool {
        let target_cfg = if config_or_dir_path.file_name().and_then(|n| n.to_str())
            == Some(SHELL_CONFIG_FILENAME)
        {
            config_or_dir_path.to_path_buf()
        } else {
            config_or_dir_path.join(SHELL_CONFIG_FILENAME)
        };
        let canon_target = std::fs::canonicalize(&target_cfg).ok();
        let canon_parent_cfg = target_cfg
            .parent()
            .map(|p| {
                if p.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    p
                }
            })
            .and_then(|p| std::fs::canonicalize(p).ok())
            .map(|p| p.join(SHELL_CONFIG_FILENAME));
        let before = self.entries.len();
        self.entries.retain(|e| {
            e.config_path != target_cfg
                && canon_target.as_ref().is_none_or(|c| &e.config_path != c)
                && canon_parent_cfg
                    .as_ref()
                    .is_none_or(|c| &e.config_path != c)
        });
        self.entries.len() != before
    }

    /// Remove all trusted directories.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Pure, bounded parser for `shell_trust.json` (`<= 64 KiB`, `<= 128` entries, valid 64-hex SHA-256).
///
/// # Errors
/// Returns [`ClientError`] on oversized payload, control/NUL bytes, malformed JSON, or invalid fields.
pub fn parse_shell_trust_json(bytes: &[u8]) -> Result<ShellTrustStore, ClientError> {
    if bytes.is_empty() || bytes.len() > MAX_SHELL_TRUST_BYTES {
        return Err(ClientError::InvalidInput(
            "shell_trust.json payload empty or oversized",
        ));
    }
    if bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
    {
        return Err(ClientError::InvalidInput(
            "shell_trust.json contains disallowed control or NUL byte",
        ));
    }
    let store: ShellTrustStore = serde_json::from_slice(bytes).map_err(|_| ClientError::Decode)?;
    validate_shell_trust_store(&store)?;
    Ok(store)
}

/// Validate structural bounds of a [`ShellTrustStore`].
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if entry count, paths, SHA-256 hex, or timestamps are invalid.
pub fn validate_shell_trust_store(store: &ShellTrustStore) -> Result<(), ClientError> {
    if store.entries.len() > MAX_SHELL_TRUST_ENTRIES {
        return Err(ClientError::InvalidInput(
            "shell_trust.json exceeds 128 entries",
        ));
    }
    let mut seen_paths = std::collections::BTreeSet::new();
    for e in &store.entries {
        validate_config_path(&e.config_path)?;
        if !seen_paths.insert(e.config_path.as_path()) {
            return Err(ClientError::InvalidInput(
                "duplicate config_path in shell_trust.json",
            ));
        }
        if e.sha256_hex.len() != 64
            || !e
                .sha256_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ClientError::InvalidInput(
                "invalid sha256_hex in shell_trust.json",
            ));
        }
        let _ = parse_rfc3339_micros(&e.trusted_at)?;
    }
    Ok(())
}

/// Resolve the default `shell_trust.json` path (`<config_dir>/shell_trust.json`, sibling of `config.json`).
///
/// # Errors
/// Returns [`ClientError`] if the config directory cannot be resolved or fails safety checks.
pub fn default_shell_trust_path() -> Result<PathBuf, ClientError> {
    if let Some(override_dir) = std::env::var_os("VAELSGUARD_CONFIG_DIR")
        && !override_dir.is_empty()
        && !Path::new(&override_dir).is_absolute()
    {
        return Err(ClientError::InvalidInput(
            "VAELSGUARD_CONFIG_DIR must be an absolute path",
        ));
    }
    let cfg_path = default_config_path()?;
    let dir = cfg_path
        .parent()
        .ok_or(ClientError::Unavailable("cannot resolve config directory"))?;
    if !dir.is_absolute() {
        return Err(ClientError::InvalidInput(
            "shell trust config directory must be an absolute path",
        ));
    }
    let path = dir.join(SHELL_TRUST_FILENAME);
    validate_config_path(&path)?;
    Ok(path)
}

/// Load `shell_trust.json` from `path` (returning empty [`ShellTrustStore`] if missing).
///
/// # Errors
/// Returns [`ClientError`] on symlink, ownership/permission mismatch (`mode & 0o022 != 0`), size
/// `> 64 KiB`, or malformed JSON.
pub fn load_shell_trust_store(path: &Path) -> Result<ShellTrustStore, ClientError> {
    validate_config_path(path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(pmeta) => {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                if pmeta.file_type().is_symlink()
                    || !pmeta.file_type().is_dir()
                    || pmeta.uid() != crate::config::current_uid()?
                    || (pmeta.permissions().mode() & 0o022) != 0
                {
                    return Err(ClientError::InvalidInput(
                        "shell_trust.json parent directory has unsafe type, owner, or permissions",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(ClientError::Io(
                    "failed inspecting shell_trust.json directory",
                ));
            }
        }
    }
    match crate::config::open_regular_nofollow_readonly(path) {
        Ok(mut file) => {
            let meta = file
                .metadata()
                .map_err(|_| ClientError::Io("failed stating shell_trust.json"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if (meta.permissions().mode() & 0o022) != 0 {
                    return Err(ClientError::InvalidInput(
                        "shell_trust.json must not be group- or world-writable",
                    ));
                }
            }
            if meta.len() > MAX_SHELL_TRUST_BYTES as u64 {
                return Err(ClientError::InvalidInput("shell_trust.json exceeds 64 KiB"));
            }
            let mut buf = Vec::with_capacity(MAX_SHELL_TRUST_BYTES + 1);
            std::io::Read::by_ref(&mut file)
                .take((MAX_SHELL_TRUST_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|_| ClientError::Io("failed reading shell_trust.json"))?;
            if buf.len() > MAX_SHELL_TRUST_BYTES {
                return Err(ClientError::InvalidInput("shell_trust.json exceeds 64 KiB"));
            }
            parse_shell_trust_json(&buf)
        }
        Err(ClientError::NotFound) => Ok(ShellTrustStore::default()),
        Err(e) => Err(e),
    }
}

/// Atomically persist `store` to `path` (`0o700` parent dir, `0o600` temp file with `O_NOFOLLOW`,
/// `sync_all()`, `rename`, `<= 64 KiB`).
///
/// # Errors
/// Returns [`ClientError`] on validation failure, symlinked parent/target, or I/O error.
pub fn save_shell_trust_store(path: &Path, store: &ShellTrustStore) -> Result<(), ClientError> {
    validate_config_path(path)?;
    validate_shell_trust_store(store)?;
    let encoded = serde_json::to_vec_pretty(store)
        .map_err(|_| ClientError::InvalidInput("shell_trust.json serialize failed"))?;
    if encoded.len() > MAX_SHELL_TRUST_BYTES {
        return Err(ClientError::InvalidInput(
            "encoded shell_trust.json exceeds 64 KiB",
        ));
    }
    let parent =
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(ClientError::InvalidInput(
                "shell_trust.json path has no parent directory",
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
        .ok_or(ClientError::InvalidInput("invalid shell_trust file name"))?;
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
            .map_err(|_| ClientError::Io("failed creating temp shell_trust.json"))?;
        f.write_all(&encoded)
            .map_err(|_| ClientError::Io("failed writing temp shell_trust.json"))?;
        f.sync_all()
            .map_err(|_| ClientError::Io("failed syncing temp shell_trust.json"))?;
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
            || meta.uid() != crate::config::current_uid()?
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::InvalidInput(
                "refusing symlinked or unowned shell_trust.json target",
            ));
        }
    }
    #[cfg(not(unix))]
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::InvalidInput(
            "refusing symlinked or non-regular shell_trust.json target",
        ));
    }

    if std::fs::rename(&tmp_path, path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::Io("failed renaming temp shell_trust.json"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Walk upward from `start_dir` (max `64` levels) looking for `.vaelsguard.toml`.
///
/// Rejects symlinked ancestors or a symlinked `.vaelsguard.toml`.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if any traversed directory or `.vaelsguard.toml` is a symlink.
pub fn discover_shell_config(start_dir: &Path) -> Result<Option<PathBuf>, ClientError> {
    ensure_no_symlinks_to_dir(start_dir)?;
    let mut cur = std::fs::canonicalize(start_dir).map_err(|_| ClientError::NotFound)?;
    for _ in 0..MAX_SHELL_DISCOVERY_DEPTH {
        let candidate = cur.join(SHELL_CONFIG_FILENAME);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ClientError::InvalidInput(
                        ".vaelsguard.toml must be a regular non-symlink file",
                    ));
                }
                return Ok(Some(candidate));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(ClientError::Io("failed inspecting .vaelsguard.toml"));
            }
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        let pmeta = std::fs::symlink_metadata(parent)
            .map_err(|_| ClientError::Io("failed inspecting ancestor directory"))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(ClientError::InvalidInput(
                "refusing symlinked ancestor during .vaelsguard.toml discovery",
            ));
        }
        cur = parent.to_path_buf();
    }
    Ok(None)
}

/// Safely read bounded `.vaelsguard.toml` bytes (`O_NOFOLLOW | O_NONBLOCK`, `(dev, ino)` verified,
/// `<= 64 KiB`).
///
/// # Errors
/// Returns [`ClientError`] on symlink, ownership/(dev,ino) mismatch, size > `64 KiB`, or I/O error.
pub fn read_bounded_shell_config_bytes(path: &Path) -> Result<Vec<u8>, ClientError> {
    let pre_meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ClientError::NotFound,
        _ => ClientError::Io("failed stating .vaelsguard.toml"),
    })?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            ".vaelsguard.toml must be a regular non-symlink file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ClientError::NotFound,
        _ => ClientError::Io("failed opening .vaelsguard.toml"),
    })?;
    let fd_meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating open .vaelsguard.toml"))?;
    if !fd_meta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            ".vaelsguard.toml is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.uid() != crate::config::current_uid()?
            || fd_meta.dev() != pre_meta.dev()
            || fd_meta.ino() != pre_meta.ino()
        {
            return Err(ClientError::InvalidInput(
                ".vaelsguard.toml ownership or device/inode mismatch",
            ));
        }
    }
    if fd_meta.len() > MAX_SHELL_CONFIG_BYTES as u64 {
        return Err(ClientError::InvalidInput(".vaelsguard.toml exceeds 64 KiB"));
    }
    let mut buf = Vec::with_capacity(MAX_SHELL_CONFIG_BYTES + 1);
    std::io::Read::by_ref(&mut file)
        .take((MAX_SHELL_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| ClientError::Io("failed reading .vaelsguard.toml"))?;
    if buf.len() > MAX_SHELL_CONFIG_BYTES {
        return Err(ClientError::InvalidInput(".vaelsguard.toml exceeds 64 KiB"));
    }
    Ok(buf)
}

fn ensure_no_symlinks_to_dir(dir: &Path) -> Result<(), ClientError> {
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if d.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(d) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ClientError::InvalidInput(
                        "directory path traverses a symlink or non-directory",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ClientError::NotFound);
            }
            Err(_) => {
                return Err(ClientError::Io("failed inspecting directory path"));
            }
        }
        cur = d.parent();
    }
    Ok(())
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
