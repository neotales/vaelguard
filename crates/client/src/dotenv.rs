//! Pure, zeroizing byte-cursor `.env` parser (`parse_dotenv_bytes`) and bounded regular-file
//! loader (`<= 1 MiB`, `<= 4096` entries, `<= 64 KiB` values, zero shell interpolation).

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

use vaelsguard_core::{SecretText, VgUri};
use zeroize::Zeroizing;

use crate::error::ClientError;

/// Maximum permitted `.env` input size (`1 MiB`).
pub const MAX_DOTENV_BYTES: usize = 1_048_576;
/// Maximum number of entries permitted in a single `.env` file (`4096`).
pub const MAX_DOTENV_ENTRIES: usize = 4096;
/// Maximum permitted single `.env` value length in bytes (`64 KiB`).
pub const MAX_DOTENV_VALUE_BYTES: usize = 65_536;
/// Maximum environment variable name length (`128` bytes).
const MAX_ENV_KEY_BYTES: usize = 128;

/// Parsed `.env` value (`vg://...` secret reference or literal [`SecretText`]).
#[derive(Clone, PartialEq, Eq)]
pub enum DotenvValue {
    /// Secret URI resolved at runtime (`vg://<vault>/<kind>/<path>[#<field>]`).
    VgUri(VgUri),
    /// Literal value wrapped in [`SecretText`] (zero bare `String`s, redacted `Debug`).
    Literal(SecretText),
}

impl fmt::Debug for DotenvValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VgUri(uri) => f.debug_tuple("DotenvValue::VgUri").field(uri).finish(),
            Self::Literal(_) => f.write_str("DotenvValue::Literal([redacted])"),
        }
    }
}

/// Single validated `(key, value)` binding parsed from a `.env` file.
#[derive(Clone, PartialEq, Eq)]
pub struct DotenvEntry {
    /// Environment variable name (`^[A-Za-z_][A-Za-z0-9_]*$`, `1..=128` bytes).
    pub key: String,
    /// Parsed value (`VgUri` or redacted `SecretText` literal).
    pub value: DotenvValue,
}

impl fmt::Debug for DotenvEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DotenvEntry")
            .field("key", &self.key)
            .field("value", &self.value)
            .finish()
    }
}

/// Validate a POSIX environment variable key (`^[A-Za-z_][A-Za-z0-9_]*$`, `1..=128` bytes).
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if `key` is empty, oversized, or has invalid characters.
pub fn validate_dotenv_key(key: &str) -> Result<(), ClientError> {
    let b = key.as_bytes();
    if b.is_empty() || b.len() > MAX_ENV_KEY_BYTES {
        return Err(ClientError::InvalidInput("invalid dotenv key length"));
    }
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_')
        || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    {
        return Err(ClientError::InvalidInput("invalid dotenv key characters"));
    }
    Ok(())
}

/// Pure, bounded byte-cursor `.env` parser (`<= 1 MiB`, `<= 4096` entries, `<= 64 KiB` values).
///
/// Supports:
/// - Optional leading UTF-8 BOM (`\u{FEFF}`)
/// - Blank lines and `#` comment lines
/// - Optional `export ` prefix
/// - Single-quoted multi-line strings (`'...'`, zero escapes)
/// - Double-quoted multi-line strings (`"..."`, supporting ONLY `\n`, `\r`, `\t`, `\\`, `\"`, `\'`, `\$` — zero `$VAR`/`$(cmd)` interpolation)
/// - Unquoted values preserving `#fragment` in `vg://vault/secrets/app#field` while stripping inline `#` comments preceded by horizontal whitespace (`' '` or `'\t'`)
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] or [`ClientError::Uri`] on malformed input, NUL bytes,
/// non-UTF-8 bytes, unsupported escape sequences, or bound violations.
#[allow(clippy::too_many_lines)]
pub fn parse_dotenv_bytes(bytes: &[u8]) -> Result<Vec<DotenvEntry>, ClientError> {
    if bytes.len() > MAX_DOTENV_BYTES {
        return Err(ClientError::InvalidInput("dotenv input exceeds 1 MiB"));
    }
    if bytes.contains(&0) {
        return Err(ClientError::InvalidInput("dotenv input contains NUL byte"));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(ClientError::InvalidInput("dotenv input is not valid UTF-8"));
    }

    let mut pos = if bytes.starts_with(b"\xEF\xBB\xBF") {
        3usize
    } else {
        0usize
    };
    let mut entries = Vec::new();
    // Single fixed-capacity staging buffer so secret values never trigger Vec growth reallocations.
    let mut val_stage: Zeroizing<Box<[u8]>> =
        Zeroizing::new(vec![0u8; MAX_DOTENV_VALUE_BYTES].into_boxed_slice());

    while pos < bytes.len() {
        pos = skip_horizontal_ws(bytes, pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b'\n' {
            pos += 1;
            continue;
        }
        if bytes[pos] == b'\r' {
            if bytes.get(pos + 1) == Some(&b'\n') {
                pos += 2;
                continue;
            }
            return Err(ClientError::InvalidInput("bare CR in dotenv input"));
        }
        if bytes[pos] == b'#' {
            pos = skip_to_eol(bytes, pos)?;
            continue;
        }

        if bytes[pos..].starts_with(b"export")
            && bytes
                .get(pos + 6)
                .is_some_and(|b| matches!(b, b' ' | b'\t'))
        {
            pos += 6;
            pos = skip_horizontal_ws(bytes, pos);
        }

        // Parse key up to '=' before EOL.
        let key_start = pos;
        let mut eq_pos = None;
        while pos < bytes.len() {
            match bytes[pos] {
                b'=' => {
                    eq_pos = Some(pos);
                    break;
                }
                b'\n' | b'\r' => {
                    return Err(ClientError::InvalidInput("missing '=' in dotenv line"));
                }
                _ => pos += 1,
            }
        }
        let Some(eq) = eq_pos else {
            return Err(ClientError::InvalidInput("missing '=' in dotenv line"));
        };
        let key_raw = std::str::from_utf8(&bytes[key_start..eq])
            .map_err(|_| ClientError::InvalidInput("invalid UTF-8 in dotenv key"))?;
        let key_trimmed = key_raw.trim_end_matches([' ', '\t']);
        validate_dotenv_key(key_trimmed)?;
        pos = eq + 1;

        let val_ws_start = pos;
        pos = skip_horizontal_ws(bytes, pos);
        let had_ws_after_eq = pos > val_ws_start;

        let val_len = if pos < bytes.len() && bytes[pos] == b'\'' {
            pos += 1;
            let mut len = 0usize;
            let mut closed = false;
            while pos < bytes.len() {
                let b = bytes[pos];
                pos += 1;
                if b == b'\'' {
                    closed = true;
                    break;
                }
                if len >= MAX_DOTENV_VALUE_BYTES {
                    return Err(ClientError::InvalidInput(
                        "dotenv single-quoted value exceeds 64 KiB",
                    ));
                }
                val_stage[len] = b;
                len += 1;
            }
            if !closed {
                return Err(ClientError::InvalidInput(
                    "unterminated single-quoted dotenv value",
                ));
            }
            pos = consume_trailing_comment_and_eol(bytes, pos)?;
            len
        } else if pos < bytes.len() && bytes[pos] == b'"' {
            pos += 1;
            let mut len = 0usize;
            let mut closed = false;
            while pos < bytes.len() {
                let b = bytes[pos];
                pos += 1;
                if b == b'"' {
                    closed = true;
                    break;
                }
                let decoded = if b == b'\\' {
                    let Some(&esc) = bytes.get(pos) else {
                        return Err(ClientError::InvalidInput(
                            "unterminated escape in double-quoted dotenv value",
                        ));
                    };
                    pos += 1;
                    match esc {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'\\' => b'\\',
                        b'"' => b'"',
                        b'\'' => b'\'',
                        b'$' => b'$',
                        _ => {
                            return Err(ClientError::InvalidInput(
                                "unsupported escape sequence in dotenv value",
                            ));
                        }
                    }
                } else {
                    b
                };
                if len >= MAX_DOTENV_VALUE_BYTES {
                    return Err(ClientError::InvalidInput(
                        "dotenv double-quoted value exceeds 64 KiB",
                    ));
                }
                val_stage[len] = decoded;
                len += 1;
            }
            if !closed {
                return Err(ClientError::InvalidInput(
                    "unterminated double-quoted dotenv value",
                ));
            }
            pos = consume_trailing_comment_and_eol(bytes, pos)?;
            len
        } else {
            let line_start = pos;
            while pos < bytes.len() && !matches!(bytes[pos], b'\n' | b'\r') {
                pos += 1;
            }
            let raw_val = &bytes[line_start..pos];
            if pos < bytes.len() {
                if bytes[pos] == b'\r' {
                    if bytes.get(pos + 1) != Some(&b'\n') {
                        return Err(ClientError::InvalidInput("bare CR in dotenv input"));
                    }
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            let mut comment_cut = raw_val.len();
            for (i, &b) in raw_val.iter().enumerate() {
                if b == b'#'
                    && ((i == 0 && had_ws_after_eq)
                        || (i > 0 && matches!(raw_val[i - 1], b' ' | b'\t')))
                {
                    comment_cut = i;
                    break;
                }
            }
            let mut trimmed = &raw_val[..comment_cut];
            while let Some(&last) = trimmed.last() {
                if matches!(last, b' ' | b'\t') {
                    trimmed = &trimmed[..trimmed.len() - 1];
                } else {
                    break;
                }
            }
            if trimmed.len() > MAX_DOTENV_VALUE_BYTES {
                return Err(ClientError::InvalidInput(
                    "dotenv unquoted value exceeds 64 KiB",
                ));
            }
            val_stage[..trimmed.len()].copy_from_slice(trimmed);
            trimmed.len()
        };

        if entries.len() >= MAX_DOTENV_ENTRIES {
            return Err(ClientError::InvalidInput(
                "dotenv entry count exceeds 4096 limit",
            ));
        }

        let val_slice = &val_stage[..val_len];
        let val_str = std::str::from_utf8(val_slice)
            .map_err(|_| ClientError::InvalidInput("dotenv value is not valid UTF-8"))?;
        let value = if val_str.starts_with("vg://") {
            DotenvValue::VgUri(VgUri::parse(val_str)?)
        } else {
            DotenvValue::Literal(
                SecretText::from_utf8(val_slice)
                    .map_err(|_| ClientError::InvalidInput("invalid secret text in dotenv"))?,
            )
        };
        val_stage[..val_len].fill(0);
        entries.push(DotenvEntry {
            key: key_trimmed.to_owned(),
            value,
        });
    }

    Ok(entries)
}

/// Safely open and parse a `.env` file (`O_NOFOLLOW | O_NONBLOCK`, no symlinked ancestors,
/// regular file + owner + `(dev, ino)` verified, bounded `<= 1 MiB`).
///
/// # Errors
/// Returns [`ClientError`] on symlinked path/ancestors, size overflow, or parse error.
pub fn read_dotenv_file(path: &Path) -> Result<Vec<DotenvEntry>, ClientError> {
    crate::vgdb1_io::ensure_no_symlinks_on_vgdb_path(path)?;
    let pre_meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ClientError::NotFound,
        _ => ClientError::Io("failed stating env file"),
    })?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(ClientError::InvalidInput("env path is not a regular file"));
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
        _ => ClientError::Io("failed opening env file"),
    })?;
    let fd_meta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating open env file"))?;
    if !fd_meta.file_type().is_file() {
        return Err(ClientError::InvalidInput("env path is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.uid() != crate::config::current_uid()?
            || fd_meta.dev() != pre_meta.dev()
            || fd_meta.ino() != pre_meta.ino()
        {
            return Err(ClientError::InvalidInput(
                "env file ownership or device/inode mismatch",
            ));
        }
    }
    if fd_meta.len() > MAX_DOTENV_BYTES as u64 {
        return Err(ClientError::InvalidInput("env file exceeds 1 MiB"));
    }
    let cap = usize::try_from(fd_meta.len()).unwrap_or(MAX_DOTENV_BYTES);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap + 1));
    std::io::Read::by_ref(&mut file)
        .take((MAX_DOTENV_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| ClientError::Io("failed reading env file"))?;
    if buf.len() > MAX_DOTENV_BYTES {
        return Err(ClientError::InvalidInput("env file exceeds 1 MiB"));
    }
    parse_dotenv_bytes(&buf)
}

fn skip_horizontal_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    pos
}

fn skip_to_eol(bytes: &[u8], mut pos: usize) -> Result<usize, ClientError> {
    while pos < bytes.len() && !matches!(bytes[pos], b'\n' | b'\r') {
        pos += 1;
    }
    if pos < bytes.len() {
        if bytes[pos] == b'\r' {
            if bytes.get(pos + 1) != Some(&b'\n') {
                return Err(ClientError::InvalidInput("bare CR in dotenv input"));
            }
            pos += 2;
        } else {
            pos += 1;
        }
    }
    Ok(pos)
}

fn consume_trailing_comment_and_eol(bytes: &[u8], mut pos: usize) -> Result<usize, ClientError> {
    pos = skip_horizontal_ws(bytes, pos);
    if pos >= bytes.len() {
        return Ok(pos);
    }
    if bytes[pos] == b'#' {
        return skip_to_eol(bytes, pos);
    }
    if bytes[pos] == b'\n' {
        return Ok(pos + 1);
    }
    if bytes[pos] == b'\r' {
        if bytes.get(pos + 1) == Some(&b'\n') {
            return Ok(pos + 2);
        }
        return Err(ClientError::InvalidInput("bare CR in dotenv input"));
    }
    Err(ClientError::InvalidInput(
        "unexpected trailing characters after quoted dotenv value",
    ))
}
