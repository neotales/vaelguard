//! RFC 6238 TOTP, RFC 4226 HOTP, and strict `&str`-slicing `otpauth://` URI parser.

use std::collections::HashSet;
use std::fmt::{self, Write as _};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use vaelsguard_core::{SecretBytes, SecretText, TotpAlg};
use zeroize::Zeroizing;

use crate::error::SealError;

/// Maximum permitted `otpauth://` URI length (`2 KiB`).
pub const MAX_OTPAUTH_URI_BYTES: usize = 2048;
/// Minimum decoded OTP secret length (`10` bytes = 80 bits).
pub const MIN_OTP_SECRET_BYTES: usize = 10;
/// Maximum decoded OTP secret length (`64` bytes = 512 bits).
pub const MAX_OTP_SECRET_BYTES: usize = 64;

/// Supported OTP HMAC algorithms (`SHA-1`, `SHA-256`, `SHA-512`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpAlgorithm {
    /// HMAC-SHA1 (RFC 4226 / RFC 6238 default).
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

impl From<TotpAlg> for OtpAlgorithm {
    fn from(alg: TotpAlg) -> Self {
        match alg {
            TotpAlg::Sha1 => Self::Sha1,
            TotpAlg::Sha256 => Self::Sha256,
            TotpAlg::Sha512 => Self::Sha512,
        }
    }
}

impl From<OtpAlgorithm> for TotpAlg {
    fn from(alg: OtpAlgorithm) -> Self {
        match alg {
            OtpAlgorithm::Sha1 => Self::Sha1,
            OtpAlgorithm::Sha256 => Self::Sha256,
            OtpAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

/// Validate that `alg` is permitted under `fips_only` policy (`SHA-1` is disallowed).
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`] if `fips_only` is `true` and `alg == OtpAlgorithm::Sha1`.
pub const fn validate_otp_fips(alg: OtpAlgorithm, fips_only: bool) -> Result<(), SealError> {
    if fips_only && matches!(alg, OtpAlgorithm::Sha1) {
        return Err(SealError::FipsDisallowed(
            "HMAC-SHA1 OTP is disallowed in FIPS mode",
        ));
    }
    Ok(())
}

/// Validate that [`TotpAlg`] is permitted under `fips_only` policy (`SHA-1` is disallowed).
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`] if `fips_only` is `true` and `alg == TotpAlg::Sha1`.
pub const fn validate_totp_alg_fips(alg: TotpAlg, fips_only: bool) -> Result<(), SealError> {
    if fips_only && matches!(alg, TotpAlg::Sha1) {
        return Err(SealError::FipsDisallowed(
            "HMAC-SHA1 OTP is disallowed in FIPS mode",
        ));
    }
    Ok(())
}

/// OTP provisioning kind (`totp` vs `hotp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpKind {
    /// Time-based OTP (RFC 6238).
    Totp,
    /// HMAC counter-based OTP (RFC 4226).
    Hotp,
}

/// Computed RFC 6238 TOTP code with remaining step lifetime.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCode {
    /// Zero-padded 6- or 8-digit code in a zeroizing buffer.
    pub code: SecretText,
    /// Seconds remaining until the current step expires (`1..=period_secs`).
    pub remaining_secs: u16,
    /// Step period in seconds (`15..=300`).
    pub period_secs: u16,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"[redacted]")
            .field("remaining_secs", &self.remaining_secs)
            .field("period_secs", &self.period_secs)
            .finish()
    }
}

/// Parsed `otpauth://` provisioning URI with redacted `Debug` output.
///
/// Decoded directly by `&str` slicing into [`SecretBytes`] / [`SecretText`] without using `url::Url`.
#[derive(PartialEq, Eq)]
pub struct OtpAuthUri {
    /// `totp` or `hotp`.
    pub kind: OtpKind,
    /// Percent-decoded account/label (wrapped in [`SecretText`] to avoid leaking account identifiers).
    pub label: SecretText,
    /// Optional issuer name (`<= 128` bytes, wrapped in [`SecretText`]).
    pub issuer: Option<SecretText>,
    /// Decoded raw HMAC key (`10..=64` bytes).
    pub secret: SecretBytes,
    /// HMAC algorithm (`SHA1` default).
    pub alg: OtpAlgorithm,
    /// Digit count (`6` or `8`).
    pub digits: u8,
    /// TOTP period in seconds (`Some(15..=300)` for `Totp`, `None` for `Hotp`).
    pub period_secs: Option<u16>,
    /// HOTP initial counter (`Some(...)` for `Hotp`, `None` for `Totp`).
    pub counter: Option<u64>,
}

impl fmt::Debug for OtpAuthUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpAuthUri")
            .field("kind", &self.kind)
            .field("label", &"[redacted]")
            .field("issuer", &self.issuer.as_ref().map(|_| "[redacted]"))
            .field("secret", &"[redacted]")
            .field("alg", &self.alg)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("counter", &self.counter)
            .finish()
    }
}

impl OtpAuthUri {
    /// Parse and strictly validate an `otpauth://totp/...` or `otpauth://hotp/...` URI by `&str`
    /// slicing (`<= 2048` bytes, zero `url::Url` heap allocations for secrets).
    ///
    /// Rejects duplicate query parameters, decoded secrets outside `10..=64` bytes, invalid Base32,
    /// `digits` outside `{6, 8}`, `period` outside `15..=300`, unknown query keys, and
    /// `totp`/`hotp` parameter mismatches.
    ///
    /// # Errors
    /// Returns [`SealError::Oversized`] if longer than `2048` bytes, or [`SealError::InvalidInput`]
    /// on any syntax, encoding, or parameter error.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        if raw.len() > MAX_OTPAUTH_URI_BYTES {
            return Err(SealError::Oversized);
        }
        if raw.is_empty()
            || raw.bytes().any(|b| b < 0x20 || b == 0x7F)
            || raw.chars().any(char::is_control)
        {
            return Err(SealError::InvalidInput);
        }

        let after_scheme = raw
            .strip_prefix("otpauth://")
            .ok_or(SealError::InvalidInput)?;
        let (kind_str, rest) = after_scheme
            .split_once('/')
            .ok_or(SealError::InvalidInput)?;
        let kind = match kind_str {
            "totp" => OtpKind::Totp,
            "hotp" => OtpKind::Hotp,
            _ => return Err(SealError::InvalidInput),
        };

        let (raw_label, query) = rest.split_once('?').ok_or(SealError::InvalidInput)?;
        if raw_label.is_empty() || raw_label.contains('#') || query.contains('#') {
            return Err(SealError::InvalidInput);
        }
        let label = percent_decode_secret_text(raw_label)?;
        if label.is_empty()
            || label.len() > 256
            || label.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7F)
            || label.as_str().chars().any(char::is_control)
        {
            return Err(SealError::InvalidInput);
        }

        let params = ParsedOtpQuery::parse(kind, query)?;
        Ok(Self {
            kind,
            label,
            issuer: params.issuer,
            secret: params.secret,
            alg: params.alg,
            digits: params.digits,
            period_secs: params.period_secs,
            counter: params.counter,
        })
    }

    /// Parse and validate an `otpauth://` URI, rejecting `SHA1` (including omitted `algorithm`,
    /// which defaults to `SHA1`) when `fips_only` is `true`.
    ///
    /// # Errors
    /// Returns [`SealError::FipsDisallowed`] if `fips_only` is `true` and the resolved algorithm
    /// is `SHA1`, or [`SealError`] on syntax/bounds errors.
    pub fn parse_with_fips(raw: &str, fips_only: bool) -> Result<Self, SealError> {
        let parsed = Self::parse(raw)?;
        validate_otp_fips(parsed.alg, fips_only)?;
        Ok(parsed)
    }
}

struct ParsedOtpQuery {
    issuer: Option<SecretText>,
    secret: SecretBytes,
    alg: OtpAlgorithm,
    digits: u8,
    period_secs: Option<u16>,
    counter: Option<u64>,
}

impl ParsedOtpQuery {
    fn parse(kind: OtpKind, query: &str) -> Result<Self, SealError> {
        let mut seen_keys = HashSet::new();
        let mut secret: Option<SecretBytes> = None;
        let mut issuer: Option<SecretText> = None;
        let mut alg = OtpAlgorithm::Sha1;
        let mut digits: u8 = 6;
        let mut period_secs: Option<u16> = None;
        let mut counter: Option<u64> = None;

        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or(SealError::InvalidInput)?;
            if k.is_empty() || v.is_empty() || !seen_keys.insert(k) {
                return Err(SealError::InvalidInput);
            }
            match k {
                "secret" => secret = Some(decode_base32_secret(v)?),
                "algorithm" => alg = parse_otp_algorithm(v)?,
                "digits" => {
                    digits = match v {
                        "6" => 6,
                        "8" => 8,
                        _ => return Err(SealError::InvalidInput),
                    };
                }
                "period" => {
                    if kind != OtpKind::Totp {
                        return Err(SealError::InvalidInput);
                    }
                    let p: u16 = v.parse().map_err(|_| SealError::InvalidInput)?;
                    if !(15..=300).contains(&p) {
                        return Err(SealError::InvalidInput);
                    }
                    period_secs = Some(p);
                }
                "counter" => {
                    if kind != OtpKind::Hotp {
                        return Err(SealError::InvalidInput);
                    }
                    let c: u64 = v.parse().map_err(|_| SealError::InvalidInput)?;
                    counter = Some(c);
                }
                "issuer" => {
                    let iss = percent_decode_secret_text(v)?;
                    if iss.is_empty()
                        || iss.len() > 128
                        || iss.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7F)
                        || iss.as_str().chars().any(char::is_control)
                    {
                        return Err(SealError::InvalidInput);
                    }
                    issuer = Some(iss);
                }
                _ => return Err(SealError::InvalidInput),
            }
        }

        let secret = secret.ok_or(SealError::InvalidInput)?;
        let period_secs = match kind {
            OtpKind::Totp => Some(period_secs.unwrap_or(30)),
            OtpKind::Hotp => {
                if period_secs.is_some() {
                    return Err(SealError::InvalidInput);
                }
                None
            }
        };
        if kind == OtpKind::Hotp && counter.is_none() {
            return Err(SealError::InvalidInput);
        }
        Ok(Self {
            issuer,
            secret,
            alg,
            digits,
            period_secs,
            counter,
        })
    }
}

/// Compute an RFC 4226 HOTP code (`6` or `8` digits) directly into [`SecretText`].
///
/// # Errors
/// Returns [`SealError::InvalidInput`] if `digits` is outside `{6, 8}` or `secret` is empty / `> 128` bytes.
pub fn compute_hotp(
    alg: OtpAlgorithm,
    secret: &SecretBytes,
    counter: u64,
    digits: u8,
) -> Result<SecretText, SealError> {
    if !matches!(digits, 6 | 8) || secret.is_empty() || secret.len() > 128 {
        return Err(SealError::InvalidInput);
    }
    let counter_be = counter.to_be_bytes();
    let code_u32 = match alg {
        OtpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret.expose())
                .map_err(|_| SealError::InvalidInput)?;
            mac.update(&counter_be);
            let digest = Zeroizing::new(mac.finalize().into_bytes());
            dynamic_truncate(&digest)?
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret.expose())
                .map_err(|_| SealError::InvalidInput)?;
            mac.update(&counter_be);
            let digest = Zeroizing::new(mac.finalize().into_bytes());
            dynamic_truncate(&digest)?
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret.expose())
                .map_err(|_| SealError::InvalidInput)?;
            mac.update(&counter_be);
            let digest = Zeroizing::new(mac.finalize().into_bytes());
            dynamic_truncate(&digest)?
        }
    };

    let modulus = if digits == 6 { 1_000_000 } else { 100_000_000 };
    let val = code_u32 % modulus;
    let width = usize::from(digits);
    let mut out = Zeroizing::new(String::with_capacity(width));
    let _ = write!(&mut *out, "{val:0width$}");
    Ok(SecretText::new(std::mem::take(&mut *out)))
}

/// Compute an RFC 6238 TOTP code (`6` or `8` digits, `period_secs` in `15..=300`) for `unix_secs`.
///
/// # Errors
/// Returns [`SealError::InvalidInput`] if `period_secs` is outside `15..=300`, `digits` is outside
/// `{6, 8}`, or `secret` is empty / `> 128` bytes.
pub fn compute_totp(
    alg: OtpAlgorithm,
    secret: &SecretBytes,
    unix_secs: u64,
    period_secs: u16,
    digits: u8,
) -> Result<TotpCode, SealError> {
    if !(15..=300).contains(&period_secs) {
        return Err(SealError::InvalidInput);
    }
    let period_u64 = u64::from(period_secs);
    let counter = unix_secs / period_u64;
    let elapsed = unix_secs % period_u64;
    let remaining_secs =
        u16::try_from(period_u64 - elapsed).map_err(|_| SealError::InvalidInput)?;
    let code = compute_hotp(alg, secret, counter, digits)?;
    Ok(TotpCode {
        code,
        remaining_secs,
        period_secs,
    })
}

/// FIPS-checked wrapper around [`compute_hotp`].
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`] if `fips_only` is `true` and `alg == OtpAlgorithm::Sha1`,
/// or [`SealError::InvalidInput`] on invalid digits or secret bounds.
pub fn compute_hotp_fips(
    alg: OtpAlgorithm,
    secret: &SecretBytes,
    counter: u64,
    digits: u8,
    fips_only: bool,
) -> Result<SecretText, SealError> {
    validate_otp_fips(alg, fips_only)?;
    compute_hotp(alg, secret, counter, digits)
}

/// FIPS-checked wrapper around [`compute_totp`].
///
/// # Errors
/// Returns [`SealError::FipsDisallowed`] if `fips_only` is `true` and `alg == OtpAlgorithm::Sha1`,
/// or [`SealError::InvalidInput`] on invalid period, digits, or secret bounds.
pub fn compute_totp_fips(
    alg: OtpAlgorithm,
    secret: &SecretBytes,
    unix_secs: u64,
    period_secs: u16,
    digits: u8,
    fips_only: bool,
) -> Result<TotpCode, SealError> {
    validate_otp_fips(alg, fips_only)?;
    compute_totp(alg, secret, unix_secs, period_secs, digits)
}

fn dynamic_truncate(digest: &[u8]) -> Result<u32, SealError> {
    let last = *digest.last().ok_or(SealError::Corrupt)?;
    let offset = usize::from(last & 0x0F);
    let slice = digest.get(offset..offset + 4).ok_or(SealError::Corrupt)?;
    let raw = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    Ok(raw & 0x7FFF_FFFF)
}

fn parse_otp_algorithm(raw: &str) -> Result<OtpAlgorithm, SealError> {
    if raw.eq_ignore_ascii_case("sha1") {
        Ok(OtpAlgorithm::Sha1)
    } else if raw.eq_ignore_ascii_case("sha256") {
        Ok(OtpAlgorithm::Sha256)
    } else if raw.eq_ignore_ascii_case("sha512") {
        Ok(OtpAlgorithm::Sha512)
    } else {
        Err(SealError::InvalidInput)
    }
}

fn decode_base32_secret(input: &str) -> Result<SecretBytes, SealError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return Err(SealError::InvalidInput);
    }
    // Strip optional trailing '=' padding (valid counts only when padded, or unpadded).
    let trimmed = bytes
        .strip_suffix(b"======")
        .or_else(|| bytes.strip_suffix(b"===="))
        .or_else(|| bytes.strip_suffix(b"==="))
        .or_else(|| bytes.strip_suffix(b"="))
        .unwrap_or(bytes);
    if trimmed.is_empty() || trimmed.contains(&b'=') {
        return Err(SealError::InvalidInput);
    }
    // Non-byte-aligned trailing bits check: valid unpadded base32 lengths mod 8 are 0, 2, 4, 5, 7.
    if matches!(trimmed.len() % 8, 1 | 3 | 6) {
        return Err(SealError::InvalidInput);
    }
    if bytes.len() != trimmed.len() && !bytes.len().is_multiple_of(8) {
        return Err(SealError::InvalidInput);
    }

    let max_decoded = (trimmed.len() * 5) / 8;
    if !(MIN_OTP_SECRET_BYTES..=MAX_OTP_SECRET_BYTES).contains(&max_decoded) {
        return Err(SealError::InvalidInput);
    }

    let mut out = Zeroizing::new(Vec::with_capacity(max_decoded));
    let mut acc: u16 = 0;
    let mut bits: u8 = 0;
    for &ch in trimmed {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err(SealError::InvalidInput),
        };
        acc = (acc << 5) | u16::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            #[allow(clippy::cast_possible_truncation)]
            let byte = (acc >> bits) as u8;
            out.push(byte);
            acc &= (1u16 << bits) - 1;
        }
    }
    // Enforce canonical zero padding bits per RFC 4648 §3.5.
    if acc != 0 {
        return Err(SealError::InvalidInput);
    }
    if !(MIN_OTP_SECRET_BYTES..=MAX_OTP_SECRET_BYTES).contains(&out.len()) {
        return Err(SealError::InvalidInput);
    }
    Ok(SecretBytes::from_zeroizing(out))
}

fn percent_decode_bytes(raw: &str) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let bytes = raw.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SealError::InvalidInput);
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(SealError::InvalidInput)?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(SealError::InvalidInput)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn percent_decode_secret_text(raw: &str) -> Result<SecretText, SealError> {
    let decoded = percent_decode_bytes(raw)?;
    SecretText::from_utf8(&decoded).map_err(|_| SealError::InvalidInput)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
