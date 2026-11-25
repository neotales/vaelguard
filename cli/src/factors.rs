//! Secret input readers and composite local unlock factor construction.

use std::io::{IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use vaelsguard_core::{KeyBytes, SecretBytes, SecretText};
use vaelsguard_seal::{LocalFactorInput, MAX_LOCAL_FACTORS};
use zeroize::Zeroizing;

use crate::error::CliError;

/// Owned representation of a single local unlock factor so [`LocalFactorInput`]
/// borrows can be built safely across async calls.
pub enum OwnedFactor {
    /// Passphrase bytes.
    Password(SecretBytes),
    /// Keyfile path on disk (streamed via BLAKE3 by `vaelsguard-seal`).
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
    let raw = Zeroizing::new(
        std::env::var(var_name)
            .map_err(|_| CliError::EnvVar(format!("missing or invalid env var {var_name}")))?,
    );
    if raw.is_empty() {
        return Err(CliError::EnvVar(format!(
            "env var {var_name} must not be empty"
        )));
    }
    Ok(SecretText::new(raw.as_str()))
}

/// Read an environment variable immediately into a redacted, zeroizing [`SecretBytes`].
pub fn read_env_secret_bytes(var_name: &str) -> Result<SecretBytes, CliError> {
    let raw = Zeroizing::new(
        std::env::var(var_name)
            .map_err(|_| CliError::EnvVar(format!("missing or invalid env var {var_name}")))?,
    );
    if raw.is_empty() {
        return Err(CliError::EnvVar(format!(
            "env var {var_name} must not be empty"
        )));
    }
    Ok(SecretBytes::from_slice(raw.as_bytes()))
}

/// Read a 64-character hex string from `var_name` into a zeroizing 32-byte [`KeyBytes`].
pub fn read_env_hex_32(var_name: &str) -> Result<KeyBytes, CliError> {
    let raw = Zeroizing::new(
        std::env::var(var_name)
            .map_err(|_| CliError::EnvVar(format!("missing or invalid env var {var_name}")))?,
    );
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(CliError::InvalidArgs(format!(
            "{var_name} must contain exactly 64 hex characters"
        )));
    }
    let decoded = Zeroizing::new(
        hex::decode(trimmed)
            .map_err(|_| CliError::InvalidArgs(format!("{var_name} is not valid hex")))?,
    );
    KeyBytes::from_slice(&decoded)
        .ok_or_else(|| CliError::InvalidArgs(format!("{var_name} must decode to 32 bytes")))
}

/// Read raw bytes from `stdin` into a zeroizing [`SecretBytes`] buffer.
///
/// When `strip_trailing_newline` is `true`, strips a single trailing `\r\n` or `\n`
/// (appropriate for line-oriented `--password-stdin`).
pub fn read_stdin_bytes(strip_trailing_newline: bool) -> Result<SecretBytes, CliError> {
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| CliError::Io(format!("failed reading stdin: {}", e.kind())))?;
    if strip_trailing_newline {
        if buf.ends_with(b"\r\n") {
            let new_len = buf.len() - 2;
            buf.truncate(new_len);
        } else if buf.ends_with(b"\n") {
            buf.pop();
        }
    }
    Ok(SecretBytes::from_zeroizing(buf))
}

/// Read UTF-8 text from `stdin` into [`SecretText`].
pub fn read_stdin_text(strip_trailing_newline: bool) -> Result<SecretText, CliError> {
    let bytes = read_stdin_bytes(strip_trailing_newline)?;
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

/// Read an API key from `--api-key` (or `VAELSGUARD_API_KEY`) or `--api-key-file`.
pub fn resolve_api_key(matches: &ArgMatches) -> Result<Option<SecretText>, CliError> {
    let api_key_arg = matches.get_one::<String>("api-key");
    let api_key_file = matches.get_one::<PathBuf>("api-key-file");

    if let Some(path) = api_key_file {
        if matches!(
            matches.value_source("api-key"),
            Some(clap::parser::ValueSource::CommandLine)
        ) {
            return Err(CliError::InvalidArgs(
                "specify either --api-key or --api-key-file, not both".to_owned(),
            ));
        }
        return Ok(Some(read_secret_file_line(path)?));
    }

    if let Some(raw) = api_key_arg {
        if raw.is_empty() {
            return Err(CliError::InvalidArgs(
                "--api-key / VAELSGUARD_API_KEY must not be empty".to_owned(),
            ));
        }
        return Ok(Some(SecretText::new(raw.as_str())));
    }

    Ok(None)
}

fn read_secret_file_line(path: &Path) -> Result<SecretText, CliError> {
    let raw =
        Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            CliError::Io(format!("failed reading {}: {}", path.display(), e.kind()))
        })?);
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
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
        || matches.get_count("password-stdin") > 0
        || matches.contains_id("unlock-password-env")
        || matches.get_flag("unlock-password-stdin")
        || matches.contains_id("keyfile")
        || matches.contains_id("keyring-key-env")
        || matches.contains_id("fido2-prf-env")
        || matches.contains_id("recovery-key-env")
}

/// Collect `1..=8` local unlock factors from global flags (with optional TTY fallback).
pub fn collect_unlock_factors(
    matches: &ArgMatches,
    allow_tty_prompt: bool,
    confirm_on_prompt: bool,
    password_override: &UnlockPasswordOverride,
) -> Result<Vec<OwnedFactor>, CliError> {
    let mut factors = Vec::new();

    match password_override {
        UnlockPasswordOverride::Force(PasswordSource::Env(var)) => {
            factors.push(OwnedFactor::Password(read_env_secret_bytes(var)?));
        }
        UnlockPasswordOverride::Force(PasswordSource::Stdin) => {
            factors.push(OwnedFactor::Password(read_stdin_bytes(true)?));
        }
        UnlockPasswordOverride::SkipGlobalPassword => {}
        UnlockPasswordOverride::UseGlobalFlags => {
            if let Some(var) = matches.get_one::<String>("unlock-password-env") {
                factors.push(OwnedFactor::Password(read_env_secret_bytes(var)?));
            } else if matches.get_flag("unlock-password-stdin") {
                factors.push(OwnedFactor::Password(read_stdin_bytes(true)?));
            } else if let Some(vars) = matches.get_many::<String>("password-env") {
                let list: Vec<&String> = vars.collect();
                if list.len() > 1 {
                    return Err(CliError::InvalidArgs(
                        "at most one unlock --password-env is allowed".to_owned(),
                    ));
                }
                if matches.get_count("password-stdin") > 0 {
                    return Err(CliError::InvalidArgs(
                        "cannot combine --password-env and --password-stdin for unlock".to_owned(),
                    ));
                }
                factors.push(OwnedFactor::Password(read_env_secret_bytes(list[0])?));
            } else if matches.get_count("password-stdin") > 0 {
                factors.push(OwnedFactor::Password(read_stdin_bytes(true)?));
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
        factors.push(OwnedFactor::Password(read_stdin_bytes(true)?));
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
