//! Offline SHA-1 breach checking (`HEX40:COUNT` binary search) and bounded HIBP range parser.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use vaelsguard_core::SecretBytes;
use zeroize::Zeroizing;

use crate::error::SealError;

/// Maximum response body size accepted from HIBP range API (`2 MiB`).
pub const MAX_HIBP_RANGE_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum binary-search iterations over an offline hashlist file (`64`).
const MAX_SEARCH_ITERS: usize = 64;
/// Linear scan threshold (`4 KiB`) once the binary-search window shrinks below one block.
const LINEAR_SCAN_WINDOW: u64 = 4096;
/// Minimum line length for a valid `40HEX:1` record.
const MIN_HEX40_LINE_LEN: usize = 42;
/// Maximum expected line length for `40HEX:COUNT` (`40 + 1 + 20 = 61`, capped safely at 128).
const MAX_LINE_BYTES: usize = 128;

/// Outcome of a breach check against an offline hashlist or HIBP range response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreachResult {
    /// `true` if the candidate SHA-1 appeared with `count > 0`.
    pub compromised: bool,
    /// Observed breach occurrence count (`0` when not compromised).
    pub count: u64,
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Compute the 5-char uppercase SHA-1 prefix and 35-char uppercase suffix inside zeroizing
/// buffers, wiping the raw 20-byte SHA-1 digest immediately before returning.
#[must_use]
pub fn sha1_prefix_and_suffix(password: &SecretBytes) -> (String, Zeroizing<[u8; 35]>) {
    let mut digest = Zeroizing::new([0u8; 20]);
    let hash = Sha1::digest(password.expose());
    digest.copy_from_slice(&hash);

    let mut hex40 = Zeroizing::new([0u8; 40]);
    for (i, &b) in digest.iter().enumerate() {
        hex40[i * 2] = HEX_UPPER[usize::from(b >> 4)];
        hex40[i * 2 + 1] = HEX_UPPER[usize::from(b & 0x0F)];
    }
    // `digest` is explicitly dropped & zeroized at end of scope.
    drop(digest);

    let mut prefix = String::with_capacity(5);
    for &b in &hex40[..5] {
        prefix.push(char::from(b));
    }
    let mut suffix = Zeroizing::new([0u8; 35]);
    suffix.copy_from_slice(&hex40[5..40]);
    (prefix, suffix)
}

/// Check `password` against a sorted `HEX40:COUNT\n` offline SHA-1 hashlist file using bounded
/// binary search (`<= 64` seeks, zero full-file load, `O_NOFOLLOW | O_NONBLOCK`).
///
/// # Errors
/// Returns [`SealError::InvalidInput`] if `hashlist_path` is missing, a symlink, not a regular
/// file, or unreadable, or [`SealError::Corrupt`] if file records are malformed.
pub fn check_password_offline(
    password: &SecretBytes,
    hashlist_path: &Path,
) -> Result<BreachResult, SealError> {
    let mut file = open_regular_nofollow_readonly(hashlist_path)?;
    let file_len = file.metadata().map_err(|_| SealError::InvalidInput)?.len();
    if file_len < MIN_HEX40_LINE_LEN as u64 {
        return Ok(BreachResult {
            compromised: false,
            count: 0,
        });
    }

    let mut target_hex = Zeroizing::new([0u8; 40]);
    {
        let mut digest = Zeroizing::new([0u8; 20]);
        let hash = Sha1::digest(password.expose());
        digest.copy_from_slice(&hash);
        for (i, &b) in digest.iter().enumerate() {
            target_hex[i * 2] = HEX_UPPER[usize::from(b >> 4)];
            target_hex[i * 2 + 1] = HEX_UPPER[usize::from(b & 0x0F)];
        }
    }

    let mut low: u64 = 0;
    let mut high: u64 = file_len;
    let mut buf = Zeroizing::new([0u8; 4096]);

    for _ in 0..MAX_SEARCH_ITERS {
        if high.saturating_sub(low) <= LINEAR_SCAN_WINDOW {
            break;
        }
        let mid = low + (high - low) / 2;
        let line_start = find_line_start(&mut file, mid, low, &mut buf)?;
        let Some((line_hex, line_count, next_line_offset)) =
            read_record_at(&mut file, line_start, file_len, &mut buf)?
        else {
            high = line_start;
            continue;
        };

        match line_hex.as_slice().cmp(target_hex.as_slice()) {
            std::cmp::Ordering::Equal => {
                return Ok(BreachResult {
                    compromised: line_count > 0,
                    count: line_count,
                });
            }
            std::cmp::Ordering::Less => {
                if next_line_offset <= low {
                    break;
                }
                low = next_line_offset;
            }
            std::cmp::Ordering::Greater => {
                high = line_start;
            }
        }
    }

    // Bounded sequential tail scan over the remaining <= 4 KiB window (plus partial first line sync).
    let scan_start = if low == 0 {
        0
    } else {
        find_line_start(&mut file, low, 0, &mut buf)?
    };
    let scan_len = usize::try_from(high.saturating_sub(scan_start).min(LINEAR_SCAN_WINDOW * 2))
        .unwrap_or(8192);
    if scan_len == 0 {
        return Ok(BreachResult {
            compromised: false,
            count: 0,
        });
    }

    let mut tail = Zeroizing::new(vec![0u8; scan_len]);
    file.seek(SeekFrom::Start(scan_start))
        .map_err(|_| SealError::InvalidInput)?;
    let n = read_exact_or_eof(&mut file, &mut tail)?;
    for line in tail[..n].split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            continue;
        }
        if let Some((hex, count)) = parse_hex40_count_line(trimmed)?
            && bool::from(hex.ct_eq(&*target_hex))
        {
            return Ok(BreachResult {
                compromised: count > 0,
                count,
            });
        }
    }

    Ok(BreachResult {
        compromised: false,
        count: 0,
    })
}

/// Parse an HIBP k-anonymity range response body (`SUFFIX35:COUNT\r\n`, ignoring `:0` padding rows).
///
/// # Errors
/// Returns [`SealError::InvalidInput`] if `suffix_hex` is not 35 ASCII hex chars, [`SealError::Oversized`]
/// if `body` exceeds `2 MiB`, or [`SealError::Corrupt`] if any non-empty line is malformed.
pub fn parse_hibp_range_response(suffix_hex: &str, body: &[u8]) -> Result<Option<u64>, SealError> {
    if suffix_hex.len() != 35 || !suffix_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SealError::InvalidInput);
    }
    if body.len() > MAX_HIBP_RANGE_BODY_BYTES {
        return Err(SealError::Oversized);
    }

    let mut target_upper = Zeroizing::new([0u8; 35]);
    for (dst, &src) in target_upper.iter_mut().zip(suffix_hex.as_bytes()) {
        *dst = src.to_ascii_uppercase();
    }

    let mut matched_count: Option<u64> = None;
    for line in body.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            continue;
        }
        let colon = trimmed
            .iter()
            .position(|&b| b == b':')
            .ok_or(SealError::Corrupt)?;
        if colon != 35 {
            return Err(SealError::Corrupt);
        }
        let suffix_bytes = &trimmed[..35];
        if !suffix_bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(SealError::Corrupt);
        }
        let count_str = std::str::from_utf8(&trimmed[36..]).map_err(|_| SealError::Corrupt)?;
        let count: u64 = count_str.parse().map_err(|_| SealError::Corrupt)?;

        let mut row_upper = Zeroizing::new([0u8; 35]);
        for (dst, &src) in row_upper.iter_mut().zip(suffix_bytes) {
            *dst = src.to_ascii_uppercase();
        }
        if bool::from(row_upper.ct_eq(&*target_upper)) && count > 0 {
            matched_count = Some(count);
        }
    }

    Ok(matched_count)
}

fn open_regular_nofollow_readonly(path: &Path) -> Result<std::fs::File, SealError> {
    let sym_meta = std::fs::symlink_metadata(path).map_err(|_| SealError::InvalidInput)?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(SealError::InvalidInput);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|_| SealError::InvalidInput)?;
    let fd_meta = file.metadata().map_err(|_| SealError::InvalidInput)?;
    if !fd_meta.is_file() {
        return Err(SealError::InvalidInput);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if sym_meta.dev() != fd_meta.dev() || sym_meta.ino() != fd_meta.ino() {
            return Err(SealError::InvalidInput);
        }
    }
    Ok(file)
}

fn find_line_start(
    file: &mut std::fs::File,
    pos: u64,
    floor: u64,
    buf: &mut Zeroizing<[u8; 4096]>,
) -> Result<u64, SealError> {
    if pos <= floor {
        return Ok(floor);
    }
    let back_start = pos.saturating_sub(MAX_LINE_BYTES as u64).max(floor);
    let len = usize::try_from(pos - back_start).unwrap_or(MAX_LINE_BYTES);
    file.seek(SeekFrom::Start(back_start))
        .map_err(|_| SealError::InvalidInput)?;
    let n = read_exact_or_eof(file, &mut buf[..len])?;
    if let Some(rel_nl) = buf[..n].iter().rposition(|&b| b == b'\n') {
        Ok(back_start + rel_nl as u64 + 1)
    } else if back_start == 0 {
        Ok(0)
    } else {
        // Seek forward from `pos` to the next newline so we start on a clean record boundary.
        file.seek(SeekFrom::Start(pos))
            .map_err(|_| SealError::InvalidInput)?;
        let m = read_exact_or_eof(file, &mut buf[..MAX_LINE_BYTES])?;
        if let Some(rel_nl) = buf[..m].iter().position(|&b| b == b'\n') {
            Ok(pos + rel_nl as u64 + 1)
        } else {
            Ok(pos + m as u64)
        }
    }
}

fn read_record_at(
    file: &mut std::fs::File,
    offset: u64,
    file_len: u64,
    buf: &mut Zeroizing<[u8; 4096]>,
) -> Result<Option<([u8; 40], u64, u64)>, SealError> {
    if offset >= file_len {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| SealError::InvalidInput)?;
    let n = read_exact_or_eof(file, &mut buf[..MAX_LINE_BYTES])?;
    if n == 0 {
        return Ok(None);
    }
    let slice = &buf[..n];
    let (line, consumed) = match slice.iter().position(|&b| b == b'\n') {
        Some(idx) => (&slice[..idx], idx + 1),
        None => (slice, n),
    };
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((hex, count)) = parse_hex40_count_line(trimmed)? else {
        return Err(SealError::Corrupt);
    };
    Ok(Some((hex, count, offset + consumed as u64)))
}

fn parse_hex40_count_line(line: &[u8]) -> Result<Option<([u8; 40], u64)>, SealError> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(SealError::Corrupt)?;
    if colon != 40 {
        return Err(SealError::Corrupt);
    }
    let mut hex = [0u8; 40];
    for (dst, &src) in hex.iter_mut().zip(&line[..40]) {
        if !src.is_ascii_hexdigit() {
            return Err(SealError::Corrupt);
        }
        *dst = src.to_ascii_uppercase();
    }
    let count_str = std::str::from_utf8(&line[41..]).map_err(|_| SealError::Corrupt)?;
    let count: u64 = count_str.parse().map_err(|_| SealError::Corrupt)?;
    Ok(Some((hex, count)))
}

fn read_exact_or_eof(file: &mut std::fs::File, dst: &mut [u8]) -> Result<usize, SealError> {
    let mut total = 0usize;
    while total < dst.len() {
        match file.read(&mut dst[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(SealError::InvalidInput),
        }
    }
    Ok(total)
}
