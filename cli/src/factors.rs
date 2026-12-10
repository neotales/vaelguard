//! Secret input readers and composite local unlock factor construction.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use clap::parser::ValueSource;
use vaelguard::error::CliError;
use vaelguard::fs_safe::{read_bounded_reader, read_bounded_regular_file};
use vaelguard_core::{KeyBytes, SecretBytes, SecretText};
use vaelguard_seal::{LocalFactorInput, MAX_LOCAL_FACTORS};
use zeroize::{Zeroize as _, Zeroizing};

/// Maximum API key file size (`4 KiB`).
pub const MAX_API_KEY_FILE_BYTES: usize = 4096;
/// Maximum stdin password size (`16 KiB`).
pub const MAX_PASSWORD_STDIN_BYTES: usize = 16 * 1024;
/// Maximum stdin secret/note body size (`256 KiB`).
pub const MAX_SECRET_STDIN_BYTES: usize = 256 * 1024;

/// Owned representation of a single local unlock factor so [`LocalFactorInput`]
/// borrows can be built safely across async calls.
pub enum OwnedFactor {
    /// Passphrase bytes.
    Password(SecretBytes),
    /// Keyfile path on disk (streamed via BLAKE3 by `vaelguard-seal`).
    KeyFilePath(PathBuf),
    /// 32-byte OS Keyring secret.
    OsKeyring(KeyBytes),
    /// 32-byte FIDO2 `hmac-secret` PRF output.
    Fido2Prf(KeyBytes),
    /// 32-byte offline recovery key.
    Recovery(KeyBytes),
}

impl OwnedFactor {
    /// Borrow as [`LocalFactorInput`].
    #[must_use]
    pub fn as_input(&self) -> LocalFactorInput<'_> {
        match self {
            Self::Password(b) => LocalFactorInput::Password(b),
            Self::KeyFilePath(p) => LocalFactorInput::KeyFilePath(p.as_path()),
            Self::OsKeyring(k) => LocalFactorInput::OsKeyring(k),
            Self::Fido2Prf(k) => LocalFactorInput::Fido2HmacSecret(k),
            Self::Recovery(k) => LocalFactorInput::Recovery(k),
        }
    }
}

/// Source for a password input when disambiguated across subcommands.
#[derive(Debug, Clone)]
pub enum PasswordSource {
    /// Read from the named environment variable.
    Env(String),
    /// Read from standard input.
    Stdin,
}

/// How [`collect_unlock_factors`] resolves the password factor.
#[derive(Debug, Clone)]
pub enum UnlockPasswordOverride {
    /// Read unlock password from global `--password-env`/`--password-stdin` flags.
    UseGlobalFlags,
    /// Use an explicit disambiguated password source.
    Force(PasswordSource),
    /// Do not consume global `--password-*` flags (e.g. consumed by `login set`).
    SkipGlobalPassword,
}

/// Read an environment variable immediately into a redacted, zeroizing [`SecretText`].
pub fn read_env_secret_text(var_name: &str) -> Result<SecretText, CliError> {
    let raw = Zeroizing::new(std::env::var(var_name).map_err(|_| {
        CliError::EnvVar(
            "missing or invalid secret environment variable; check the variable name".into(),
        )
    })?);
    if raw.is_empty() {
        return Err(CliError::EnvVar(
            "secret environment variable must not be empty".into(),
        ));
    }
    Ok(SecretText::new(raw.as_str()))
}

/// Read an environment variable immediately into a redacted, zeroizing [`SecretBytes`].
pub fn read_env_secret_bytes(var_name: &str) -> Result<SecretBytes, CliError> {
    let raw = Zeroizing::new(std::env::var(var_name).map_err(|_| {
        CliError::EnvVar(
            "missing or invalid secret environment variable; check the variable name".into(),
        )
    })?);
    if raw.is_empty() {
        return Err(CliError::EnvVar(
            "secret environment variable must not be empty".into(),
        ));
    }
    Ok(SecretBytes::from_slice(raw.as_bytes()))
}

/// Read a 64-character hex string from `var_name` into a zeroizing 32-byte [`KeyBytes`].
pub fn read_env_hex_32(var_name: &str) -> Result<KeyBytes, CliError> {
    let raw =
        Zeroizing::new(std::env::var(var_name).map_err(|_| {
            CliError::EnvVar("missing or invalid hex-key environment variable".into())
        })?);
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(CliError::InvalidArgs(
            "key environment variable must contain exactly 64 hex characters".into(),
        ));
    }
    let decoded =
        Zeroizing::new(hex::decode(trimmed).map_err(|_| {
            CliError::InvalidArgs("key environment variable is not valid hex".into())
        })?);
    KeyBytes::from_slice(&decoded).ok_or_else(|| {
        CliError::InvalidArgs("key environment variable must decode to 32 bytes".into())
    })
}

/// Read trimmed 64-hex text from `var_name` into a [`SecretText`] after validating hex & length.
pub fn read_env_hex_32_text(var_name: &str) -> Result<SecretText, CliError> {
    let raw =
        Zeroizing::new(std::env::var(var_name).map_err(|_| {
            CliError::EnvVar("missing or invalid hex-key environment variable".into())
        })?);
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(CliError::InvalidArgs(
            "key environment variable must contain exactly 64 hex characters".into(),
        ));
    }
    let decoded =
        Zeroizing::new(hex::decode(trimmed).map_err(|_| {
            CliError::InvalidArgs("key environment variable is not valid hex".into())
        })?);
    if decoded.len() != 32 {
        return Err(CliError::InvalidArgs(
            "key environment variable must decode to 32 bytes".into(),
        ));
    }
    Ok(SecretText::new(trimmed))
}

/// Read raw bytes from `stdin` (bounded by `max_bytes`) into a zeroizing [`SecretBytes`] buffer.
///
/// When `strip_trailing_newline` is `true`, strips a single trailing `\r\n` or `\n`
/// (appropriate for line-oriented `--password-stdin`).
pub fn read_stdin_bytes(
    strip_trailing_newline: bool,
    max_bytes: usize,
) -> Result<SecretBytes, CliError> {
    let mut stdin = std::io::stdin().lock();
    let mut buf = read_bounded_reader(&mut stdin, max_bytes, "stdin input")?;
    if strip_trailing_newline {
        if buf.ends_with(b"\r\n") {
            let new_len = buf.len() - 2;
            buf[new_len..].zeroize();
            buf.truncate(new_len);
        } else if buf.ends_with(b"\n") {
            let new_len = buf.len() - 1;
            buf[new_len..].zeroize();
            buf.pop();
        }
    }
    Ok(SecretBytes::from_zeroizing(buf))
}

/// Read UTF-8 text from `stdin` (bounded by `max_bytes`) into [`SecretText`].
pub fn read_stdin_text(
    strip_trailing_newline: bool,
    max_bytes: usize,
) -> Result<SecretText, CliError> {
    let bytes = read_stdin_bytes(strip_trailing_newline, max_bytes)?;
    SecretText::from_utf8(bytes.expose())
        .map_err(|_| CliError::InvalidArgs("stdin input is not valid UTF-8".to_owned()))
}

/// Prompt interactively on a TTY for a secret string into [`SecretText`].
pub fn prompt_secret_text(prompt: &str) -> Result<SecretText, CliError> {
    if !std::io::stdin().is_terminal() {
        return Err(CliError::InvalidArgs(
            "interactive prompt requires a TTY; pass --*-env or --*-stdin".to_owned(),
        ));
    }
    let pw = Zeroizing::new(
        rpassword::prompt_password(prompt)
            .map_err(|e| CliError::Io(format!("password prompt failed: {}", e.kind())))?,
    );
    Ok(SecretText::new(pw.as_str()))
}

/// Prompt interactively on a TTY for a secret byte buffer into [`SecretBytes`].
pub fn prompt_secret_bytes(prompt: &str) -> Result<SecretBytes, CliError> {
    let text = prompt_secret_text(prompt)?;
    Ok(SecretBytes::from_slice(text.as_bytes()))
}

/// Read an API key from `--api-key`, `--api-key-file`, or `VAELGUARD_API_KEY` env var.
///
/// `VAELGUARD_API_KEY` is read directly from `std::env::var` into [`Zeroizing`] so `clap`
/// never retains the key as a bare `String`.
pub fn resolve_api_key(matches: &ArgMatches) -> Result<Option<SecretText>, CliError> {
    let api_key_cli = matches
        .value_source("api-key")
        .is_some_and(|s| s == ValueSource::CommandLine);
    let api_key_file = matches.get_one::<PathBuf>("api-key-file");

    if api_key_cli && api_key_file.is_some() {
        return Err(CliError::InvalidArgs(
            "specify either --api-key or --api-key-file, not both".to_owned(),
        ));
    }

    if let Some(path) = api_key_file {
        return Ok(Some(read_secret_file_line(path)?));
    }

    if let Some(raw) = matches.get_one::<String>("api-key") {
        return Ok(Some(read_env_secret_text(raw)?));
    }

    match std::env::var("VAELGUARD_API_KEY") {
        Ok(val) => {
            let wrapped = Zeroizing::new(val);
            if wrapped.is_empty() {
                return Err(CliError::EnvVar(
                    "env var VAELGUARD_API_KEY must not be empty".to_owned(),
                ));
            }
            Ok(Some(SecretText::new(wrapped.as_str())))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(CliError::EnvVar(
            "env var VAELGUARD_API_KEY is not valid Unicode".to_owned(),
        )),
    }
}

/// Resolve an external Bearer token without retaining it in clap's argument storage.
pub fn resolve_access_token(matches: &ArgMatches) -> Result<Option<SecretText>, CliError> {
    if let Some(name) = matches.get_one::<String>("access-token-env") {
        return read_env_secret_text(name).map(Some);
    }
    match std::env::var("VAELGUARD_ACCESS_TOKEN") {
        Ok(value) => {
            let value = Zeroizing::new(value);
            if value.is_empty() {
                return Err(CliError::EnvVar(
                    "VAELGUARD_ACCESS_TOKEN must not be empty".into(),
                ));
            }
            Ok(Some(SecretText::new(value.as_str())))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(CliError::EnvVar(
            "VAELGUARD_ACCESS_TOKEN must be Unicode".into(),
        )),
    }
}

fn read_secret_file_line(path: &Path) -> Result<SecretText, CliError> {
    let raw = read_bounded_regular_file(path, MAX_API_KEY_FILE_BYTES, "API key file")?;
    let text = std::str::from_utf8(&raw).map_err(|_| {
        CliError::InvalidArgs(format!(
            "API key file {} must be valid UTF-8",
            path.display()
        ))
    })?;
    let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Err(CliError::InvalidArgs(format!(
            "API key file {} is empty",
            path.display()
        )));
    }
    Ok(SecretText::new(trimmed))
}

/// Returns `true` if any global local unlock factor flag was passed on `matches`.
#[must_use]
pub fn has_any_unlock_factor_flags(matches: &ArgMatches) -> bool {
    matches.contains_id("password-env")
        || matches
            .get_one::<u8>("password-stdin")
            .copied()
            .unwrap_or(0)
            > 0
        || matches.contains_id("unlock-password-env")
        || matches.get_flag("unlock-password-stdin")
        || matches.contains_id("keyfile")
        || matches.contains_id("keyring-key-env")
        || matches.contains_id("fido2-prf-env")
        || matches.contains_id("recovery-key-env")
}

/// Collect `1..=8` local unlock factors from global flags (with optional TTY fallback).
#[allow(clippy::too_many_lines)]
pub fn collect_unlock_factors(
    matches: &ArgMatches,
    allow_tty_prompt: bool,
    confirm_on_prompt: bool,
    password_override: &UnlockPasswordOverride,
) -> Result<Vec<OwnedFactor>, CliError> {
    let mut factors = Vec::new();

    let unlock_pw_env = matches.get_one::<String>("unlock-password-env");
    let unlock_pw_stdin = matches.get_flag("unlock-password-stdin");
    if unlock_pw_env.is_some() && unlock_pw_stdin {
        return Err(CliError::InvalidArgs(
            "cannot combine --unlock-password-env and --unlock-password-stdin".to_owned(),
        ));
    }

    match password_override {
        UnlockPasswordOverride::Force(PasswordSource::Env(var)) => {
            factors.push(OwnedFactor::Password(read_env_secret_bytes(var)?));
        }
        UnlockPasswordOverride::Force(PasswordSource::Stdin) => {
            factors.push(OwnedFactor::Password(read_stdin_bytes(
                true,
                MAX_PASSWORD_STDIN_BYTES,
            )?));
        }
        UnlockPasswordOverride::SkipGlobalPassword => {}
        UnlockPasswordOverride::UseGlobalFlags => {
            let has_pw_env = matches.contains_id("password-env");
            let has_pw_stdin = matches
                .get_one::<u8>("password-stdin")
                .copied()
                .unwrap_or(0)
                > 0;
            if (unlock_pw_env.is_some() || unlock_pw_stdin) && (has_pw_env || has_pw_stdin) {
                return Err(CliError::InvalidArgs(
                    "cannot combine --unlock-password-* with --password-* here".to_owned(),
                ));
            }
            if let Some(var) = unlock_pw_env {
                factors.push(OwnedFactor::Password(read_env_secret_bytes(var)?));
            } else if unlock_pw_stdin {
                factors.push(OwnedFactor::Password(read_stdin_bytes(
                    true,
                    MAX_PASSWORD_STDIN_BYTES,
                )?));
            } else if let Some(vars) = matches.get_many::<String>("password-env") {
                let list: Vec<&String> = vars.collect();
                if list.len() > 1 {
                    return Err(CliError::InvalidArgs(
                        "at most one unlock --password-env is allowed".to_owned(),
                    ));
                }
                if has_pw_stdin {
                    return Err(CliError::InvalidArgs(
                        "cannot combine --password-env and --password-stdin for unlock".to_owned(),
                    ));
                }
                factors.push(OwnedFactor::Password(read_env_secret_bytes(list[0])?));
            } else if has_pw_stdin {
                factors.push(OwnedFactor::Password(read_stdin_bytes(
                    true,
                    MAX_PASSWORD_STDIN_BYTES,
                )?));
            }
        }
    }

    if let Some(keyfiles) = matches.get_many::<PathBuf>("keyfile") {
        for path in keyfiles {
            factors.push(OwnedFactor::KeyFilePath(path.clone()));
        }
    }
    if let Some(vars) = matches.get_many::<String>("keyring-key-env") {
        for var in vars {
            factors.push(OwnedFactor::OsKeyring(read_env_hex_32(var)?));
        }
    }
    if let Some(vars) = matches.get_many::<String>("fido2-prf-env") {
        for var in vars {
            factors.push(OwnedFactor::Fido2Prf(read_env_hex_32(var)?));
        }
    }
    if let Some(vars) = matches.get_many::<String>("recovery-key-env") {
        for var in vars {
            factors.push(OwnedFactor::Recovery(read_env_hex_32(var)?));
        }
    }

    if factors.is_empty() {
        if allow_tty_prompt && std::io::stdin().is_terminal() {
            let pw = prompt_secret_bytes("Vault password: ")?;
            if confirm_on_prompt {
                let confirm = prompt_secret_bytes("Confirm vault password: ")?;
                if pw != confirm {
                    return Err(CliError::InvalidArgs("passwords do not match".to_owned()));
                }
            }
            factors.push(OwnedFactor::Password(pw));
        } else {
            return Err(CliError::InvalidArgs(
                "at least one local unlock factor is required (--password-env, --password-stdin, --keyfile, --keyring-key-env, --fido2-prf-env, or --recovery-key-env)".to_owned(),
            ));
        }
    }

    if factors.len() > MAX_LOCAL_FACTORS {
        return Err(CliError::InvalidArgs(format!(
            "at most {MAX_LOCAL_FACTORS} AND-combined unlock factors are supported"
        )));
    }

    Ok(factors)
}

/// Collect `1..=8` new-slot factors for `local add-slot`.
pub fn collect_new_slot_factors(sub: &ArgMatches) -> Result<Vec<OwnedFactor>, CliError> {
    let mut factors = Vec::new();

    let pw_env = sub.get_one::<String>("new-password-env");
    let pw_stdin = sub.get_flag("new-password-stdin");
    if pw_env.is_some() && pw_stdin {
        return Err(CliError::InvalidArgs(
            "cannot combine --new-password-env and --new-password-stdin".to_owned(),
        ));
    }
    if let Some(var) = pw_env {
        factors.push(OwnedFactor::Password(read_env_secret_bytes(var)?));
    } else if pw_stdin {
        factors.push(OwnedFactor::Password(read_stdin_bytes(
            true,
            MAX_PASSWORD_STDIN_BYTES,
        )?));
    }

    if let Some(keyfiles) = sub.get_many::<PathBuf>("new-keyfile") {
        for path in keyfiles {
            factors.push(OwnedFactor::KeyFilePath(path.clone()));
        }
    }
    if let Some(vars) = sub.get_many::<String>("new-keyring-key-env") {
        for var in vars {
            factors.push(OwnedFactor::OsKeyring(read_env_hex_32(var)?));
        }
    }
    if let Some(vars) = sub.get_many::<String>("new-fido2-prf-env") {
        for var in vars {
            factors.push(OwnedFactor::Fido2Prf(read_env_hex_32(var)?));
        }
    }
    if let Some(vars) = sub.get_many::<String>("new-recovery-key-env") {
        for var in vars {
            factors.push(OwnedFactor::Recovery(read_env_hex_32(var)?));
        }
    }

    if factors.is_empty() {
        if std::io::stdin().is_terminal() {
            let pw = prompt_secret_bytes("New slot password: ")?;
            let confirm = prompt_secret_bytes("Confirm new slot password: ")?;
            if pw != confirm {
                return Err(CliError::InvalidArgs("passwords do not match".to_owned()));
            }
            factors.push(OwnedFactor::Password(pw));
        } else {
            return Err(CliError::InvalidArgs(
                "at least one --new-* factor is required for local add-slot".to_owned(),
            ));
        }
    }

    if factors.len() > MAX_LOCAL_FACTORS {
        return Err(CliError::InvalidArgs(format!(
            "at most {MAX_LOCAL_FACTORS} AND-combined factors are supported"
        )));
    }

    Ok(factors)
}
