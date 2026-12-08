//! Pure-Rust GF(2^8) Shamir secret sharing and authenticated M-of-N quorum unlock.
//!
//! Security invariants:
//! - Zero `unsafe` code; constant-time GF(256) arithmetic (no secret-indexed lookup tables).
//! - Polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11b`).
//! - Authenticated share encoding (`vgq1:<base64url_no_pad>`), binding `(version, threshold,
//!   total_shares, share_index, quorum_epoch_id, share_bytes, kek_commitment, share_mac)`
//!   so typos, truncation, bit-flips, and cross-ceremony share mixing fail closed immediately.
//! - Secret shares and reconstructed KEKs live inside `Zeroizing` and are cleared on completion,
//!   explicit reset, TTL expiry, and server lock/shutdown.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use vaelguard_core::{Id, KeyBytes};
use zeroize::Zeroizing;

/// Share string prefix for v1 authenticated quorum shares.
pub const QUORUM_SHARE_PREFIX: &str = "vgq1:";

const SHARE_MAGIC: &[u8; 4] = b"VGQ1";
const SHARE_VERSION: u8 = 1;
const MIN_THRESHOLD: u8 = 2;
const MAX_SHARES: u8 = 16;
const SHARE_RAW_LEN: usize = 4 + 1 + 1 + 1 + 1 + 16 + 32 + 32 + 16; // 104 bytes

/// Default TTL after which an incomplete partial quorum ceremony expires and is wiped.
pub const DEFAULT_QUORUM_SESSION_TTL: Duration = Duration::from_secs(600);

/// Parsed, MAC-verified quorum share. Secret share bytes are held in [`Zeroizing`].
/// Fields are private so callers cannot construct or mutate an unverified share.
pub struct QuorumShare {
    threshold: u8,
    total_shares: u8,
    share_index: u8,
    quorum_epoch_id: Id,
    share_bytes: Zeroizing<[u8; 32]>,
    kek_commitment: [u8; 32],
}

impl QuorumShare {
    /// Required distinct shares (`2..=total_shares`).
    #[must_use]
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Total shares issued in this ceremony (`threshold..=16`).
    #[must_use]
    pub const fn total_shares(&self) -> u8 {
        self.total_shares
    }

    /// 1-based X coordinate (`1..=total_shares`).
    #[must_use]
    pub const fn share_index(&self) -> u8 {
        self.share_index
    }

    /// UUID v7 identifying this quorum split ceremony.
    #[must_use]
    pub const fn quorum_epoch_id(&self) -> Id {
        self.quorum_epoch_id
    }
}

impl std::fmt::Debug for QuorumShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuorumShare")
            .field("threshold", &self.threshold)
            .field("total_shares", &self.total_shares)
            .field("share_index", &self.share_index)
            .field("quorum_epoch_id", &self.quorum_epoch_id)
            .field("share_bytes", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Errors produced by quorum split, share parsing, or reconstruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumError {
    /// Invalid threshold/total parameters (`2 <= threshold <= total <= 16`).
    InvalidParams,
    /// Malformed encoding, wrong prefix/version, out-of-range index, or invalid share MAC.
    InvalidShare,
    /// Share does not match the active quorum ceremony epoch/threshold/commitment.
    CeremonyMismatch,
    /// Share index was already submitted in the current ceremony.
    DuplicateShare,
    /// Fewer than `threshold` shares supplied.
    InsufficientShares,
    /// Reconstructed secret failed `kek_commitment` verification.
    CommitmentMismatch,
    /// CSPRNG failure.
    RngFailed,
}

/// Constant-time multiplication in `GF(2^8)` modulo `x^8 + x^4 + x^3 + x + 1` (`0x11b`).
const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        let hi = a & 0x80;
        a <<= 1;
        let reduce = 0u8.wrapping_sub(hi >> 7) & 0x1b;
        a ^= reduce;
        b >>= 1;
        i += 1;
    }
    acc
}

/// Constant-time multiplicative inverse in `GF(2^8)` via Fermat's Little Theorem (`a^254`).
/// Returns `0` for `a == 0`.
const fn gf256_inv(a: u8) -> u8 {
    // 254 = 0b1111_1110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    let a2 = gf256_mul(a, a);
    let a4 = gf256_mul(a2, a2);
    let a8 = gf256_mul(a4, a4);
    let a16 = gf256_mul(a8, a8);
    let a32 = gf256_mul(a16, a16);
    let a64 = gf256_mul(a32, a32);
    let a128 = gf256_mul(a64, a64);

    let r = gf256_mul(a2, a4);
    let r = gf256_mul(r, a8);
    let r = gf256_mul(r, a16);
    let r = gf256_mul(r, a32);
    let r = gf256_mul(r, a64);
    gf256_mul(r, a128)
}

fn compute_kek_commitment(epoch: Id, threshold: u8, total_shares: u8, kek: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelguard-quorum-kek-v1\0");
    hasher.update(epoch.as_bytes());
    hasher.update([threshold, total_shares]);
    hasher.update(kek);
    hasher.finalize().into()
}

/// Derive a domain-separated 32-byte MAC key for authenticating issued quorum shares
/// using the server's digest key (available even while the vault KEK is locked).
#[must_use]
pub fn derive_quorum_mac_key(digest_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelguard-quorum-issuer-mac-v1\0");
    hasher.update(digest_key);
    Zeroizing::new(hasher.finalize().into())
}

fn compute_share_mac(
    mac_key: Option<&[u8; 32]>,
    header: &[u8; 24],
    share_bytes: &[u8; 32],
    kek_commitment: &[u8; 32],
) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelguard-quorum-share-v1\0");
    if let Some(key) = mac_key {
        hasher.update([1u8]);
        hasher.update(key);
    } else {
        hasher.update([0u8]);
    }
    hasher.update(header);
    hasher.update(share_bytes);
    hasher.update(kek_commitment);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&digest[..16]);
    mac
}

/// Split a 32-byte server KEK into `total_shares` authenticated Shamir shares requiring any
/// `threshold` distinct shares to reconstruct (unkeyed integrity check for offline tooling).
///
/// # Errors
/// Returns [`QuorumError::InvalidParams`] if `!(2..=16).contains(&total_shares)` or
/// `!(2..=total_shares).contains(&threshold)`, or [`QuorumError::RngFailed`] if the OS RNG fails.
pub fn split_kek_into_shares(
    kek: &KeyBytes,
    threshold: u8,
    total_shares: u8,
) -> Result<(Id, Vec<Zeroizing<String>>), QuorumError> {
    split_kek_into_shares_authenticated(kek, threshold, total_shares, None)
}

/// Split a 32-byte server KEK into `total_shares` Shamir shares authenticated with an optional
/// issuer `mac_key` (server endpoints always pass `Some(&derive_quorum_mac_key(...))`).
///
/// # Errors
/// Returns [`QuorumError::InvalidParams`] or [`QuorumError::RngFailed`].
pub fn split_kek_into_shares_authenticated(
    kek: &KeyBytes,
    threshold: u8,
    total_shares: u8,
    mac_key: Option<&[u8; 32]>,
) -> Result<(Id, Vec<Zeroizing<String>>), QuorumError> {
    if !(MIN_THRESHOLD..=MAX_SHARES).contains(&total_shares)
        || !(MIN_THRESHOLD..=total_shares).contains(&threshold)
    {
        return Err(QuorumError::InvalidParams);
    }

    let epoch = Id::now_v7();
    let kek_bytes = kek.expose();
    let kek_commitment = compute_kek_commitment(epoch, threshold, total_shares, kek_bytes);

    // Random polynomial coefficients c_1..c_{t-1} per secret byte (c_0 = secret byte).
    let degree = usize::from(threshold - 1);
    let mut coeffs = Zeroizing::new(vec![0u8; 32 * degree]);
    getrandom::fill(&mut coeffs).map_err(|_| QuorumError::RngFailed)?;

    let mut encoded_shares = Vec::with_capacity(usize::from(total_shares));
    for idx in 1..=total_shares {
        let mut share_bytes = Zeroizing::new([0u8; 32]);
        for byte_pos in 0..32 {
            // Horner evaluation: f(x) = (...((c_{d} * x + c_{d-1}) * x + ...) * x + c_0)
            let mut val = 0u8;
            for k in (0..degree).rev() {
                val = gf256_mul(val, idx) ^ coeffs[k * 32 + byte_pos];
            }
            val = gf256_mul(val, idx) ^ kek_bytes[byte_pos];
            share_bytes[byte_pos] = val;
        }

        let mut header = [0u8; 24];
        header[0..4].copy_from_slice(SHARE_MAGIC);
        header[4] = SHARE_VERSION;
        header[5] = threshold;
        header[6] = total_shares;
        header[7] = idx;
        header[8..24].copy_from_slice(epoch.as_bytes());

        let mac = compute_share_mac(mac_key, &header, &share_bytes, &kek_commitment);
        let mut raw = Zeroizing::new([0u8; SHARE_RAW_LEN]);
        raw[0..24].copy_from_slice(&header);
        raw[24..56].copy_from_slice(&*share_bytes);
        raw[56..88].copy_from_slice(&kek_commitment);
        raw[88..104].copy_from_slice(&mac);

        let mut s = Zeroizing::new(String::with_capacity(QUORUM_SHARE_PREFIX.len() + 144));
        s.push_str(QUORUM_SHARE_PREFIX);
        URL_SAFE_NO_PAD.encode_string(*raw, &mut s);
        encoded_shares.push(s);
    }

    Ok((epoch, encoded_shares))
}

/// Parse and structurally verify a `vgq1:<base64url>` quorum share string.
///
/// Safe for untrusted inputs (bounded length, strict base64url decode, constant-time MAC check).
///
/// # Errors
/// Returns [`QuorumError::InvalidShare`] on any syntax, version, bounds, or MAC failure.
pub fn parse_quorum_share(raw_input: &str) -> Result<QuorumShare, QuorumError> {
    parse_quorum_share_authenticated(raw_input, None)
}

/// Parse and issuer-authenticate a `vgq1:<base64url>` quorum share string against `mac_key`.
///
/// # Errors
/// Returns [`QuorumError::InvalidShare`] on any syntax, version, bounds, or keyed MAC failure.
pub fn parse_quorum_share_authenticated(
    raw_input: &str,
    mac_key: Option<&[u8; 32]>,
) -> Result<QuorumShare, QuorumError> {
    let trimmed = raw_input.trim();
    if trimmed.len() > 256 {
        return Err(QuorumError::InvalidShare);
    }
    let payload = trimmed
        .strip_prefix(QUORUM_SHARE_PREFIX)
        .ok_or(QuorumError::InvalidShare)?;
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(payload.as_bytes())
            .map_err(|_| QuorumError::InvalidShare)?,
    );
    if decoded.len() != SHARE_RAW_LEN {
        return Err(QuorumError::InvalidShare);
    }

    let mut header = [0u8; 24];
    header.copy_from_slice(&decoded[0..24]);
    if &header[0..4] != SHARE_MAGIC || header[4] != SHARE_VERSION {
        return Err(QuorumError::InvalidShare);
    }
    let threshold = header[5];
    let total_shares = header[6];
    let share_index = header[7];
    if !(MIN_THRESHOLD..=MAX_SHARES).contains(&total_shares)
        || !(MIN_THRESHOLD..=total_shares).contains(&threshold)
        || share_index == 0
        || share_index > total_shares
    {
        return Err(QuorumError::InvalidShare);
    }

    let quorum_epoch_id = Id::from_slice(&header[8..24]).map_err(|_| QuorumError::InvalidShare)?;

    let mut share_bytes = Zeroizing::new([0u8; 32]);
    share_bytes.copy_from_slice(&decoded[24..56]);

    let mut kek_commitment = [0u8; 32];
    kek_commitment.copy_from_slice(&decoded[56..88]);

    let mut presented_mac = [0u8; 16];
    presented_mac.copy_from_slice(&decoded[88..104]);

    let expected_mac = compute_share_mac(mac_key, &header, &share_bytes, &kek_commitment);
    if !bool::from(presented_mac.ct_eq(&expected_mac)) {
        return Err(QuorumError::InvalidShare);
    }

    Ok(QuorumShare {
        threshold,
        total_shares,
        share_index,
        quorum_epoch_id,
        share_bytes,
        kek_commitment,
    })
}

/// Reconstruct the 32-byte KEK from `>= threshold` verified [`QuorumShare`]s via Lagrange
/// interpolation at `x = 0` over `GF(2^8)` and verify its `kek_commitment` in constant time.
///
/// # Errors
/// Returns [`QuorumError`] on insufficient shares, ceremony mismatch, duplicate share indices,
/// or commitment mismatch.
pub fn reconstruct_kek_from_shares(shares: &[QuorumShare]) -> Result<KeyBytes, QuorumError> {
    let first = shares.first().ok_or(QuorumError::InsufficientShares)?;
    let threshold = usize::from(first.threshold);
    if shares.len() < threshold {
        return Err(QuorumError::InsufficientShares);
    }

    // Validate EVERY supplied share (including any trailing shares beyond `threshold`) so
    // duplicate or foreign-ceremony shares can never be silently ignored.
    let mut seen = [false; 17];
    for s in shares {
        if s.quorum_epoch_id != first.quorum_epoch_id
            || s.threshold != first.threshold
            || s.total_shares != first.total_shares
            || !bool::from(s.kek_commitment.ct_eq(&first.kek_commitment))
        {
            return Err(QuorumError::CeremonyMismatch);
        }
        let idx = usize::from(s.share_index);
        if idx == 0 || idx > usize::from(first.total_shares) {
            return Err(QuorumError::InvalidShare);
        }
        if seen[idx] {
            return Err(QuorumError::DuplicateShare);
        }
        seen[idx] = true;
    }
    let used = &shares[..threshold];

    // Precompute Lagrange basis weights at x = 0:
    // L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i)) in GF(2^8).
    let mut weights = Vec::with_capacity(used.len());
    for (i, si) in used.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in used.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf256_mul(num, sj.share_index);
            den = gf256_mul(den, sj.share_index ^ si.share_index);
        }
        weights.push(gf256_mul(num, gf256_inv(den)));
    }

    let mut recovered = Zeroizing::new([0u8; 32]);
    for byte_pos in 0..32 {
        let mut acc = 0u8;
        for (share, &w) in used.iter().zip(weights.iter()) {
            acc ^= gf256_mul(share.share_bytes[byte_pos], w);
        }
        recovered[byte_pos] = acc;
    }

    let expected = compute_kek_commitment(
        first.quorum_epoch_id,
        first.threshold,
        first.total_shares,
        &recovered,
    );
    if !bool::from(expected.ct_eq(&first.kek_commitment)) {
        return Err(QuorumError::CommitmentMismatch);
    }

    Ok(KeyBytes::from_zeroizing(recovered))
}

/// Outcome of submitting a share into [`QuorumUnlockSession`].
pub enum QuorumSubmission {
    /// More shares are still required.
    Pending {
        /// Active ceremony epoch UUID.
        quorum_epoch_id: Id,
        /// Shares collected so far.
        received: u8,
        /// Shares required to reconstruct.
        threshold: u8,
    },
    /// Threshold met and KEK reconstructed & commitment-verified.
    Ready {
        /// Ceremony epoch UUID.
        quorum_epoch_id: Id,
        /// Threshold met.
        threshold: u8,
        /// Reconstructed 32-byte server KEK.
        kek: KeyBytes,
    },
}

/// Bounded-TTL in-memory accumulator for an in-progress M-of-N quorum unlock ceremony.
pub struct QuorumUnlockSession {
    ttl: Duration,
    active: Option<ActiveQuorum>,
}

struct ActiveQuorum {
    quorum_epoch_id: Id,
    threshold: u8,
    total_shares: u8,
    kek_commitment: [u8; 32],
    started_at: Instant,
    shares: BTreeMap<u8, QuorumShare>,
}

impl Default for QuorumUnlockSession {
    fn default() -> Self {
        Self::new(DEFAULT_QUORUM_SESSION_TTL)
    }
}

impl QuorumUnlockSession {
    /// Construct an empty quorum accumulator with partial-submission `ttl`.
    #[must_use]
    pub const fn new(ttl: Duration) -> Self {
        Self { ttl, active: None }
    }

    /// Clear and zeroize any partial shares in memory. Returns `true` if a partial session existed.
    pub fn reset(&mut self) -> bool {
        self.active.take().is_some()
    }

    /// Evict and zeroize an expired partial quorum session if its TTL has elapsed.
    pub fn evict_if_expired(&mut self) -> bool {
        if let Some(cur) = &self.active
            && cur.started_at.elapsed() >= self.ttl
        {
            self.active = None;
            return true;
        }
        false
    }

    /// Submit one parsed, MAC-verified [`QuorumShare`].
    ///
    /// Automatically discards expired partial sessions before accepting the new share,
    /// rejects duplicate indices and mismatched ceremonies, and clears internal state once
    /// reconstruction completes.
    ///
    /// # Errors
    /// Returns [`QuorumError::CeremonyMismatch`], [`QuorumError::DuplicateShare`], or
    /// [`QuorumError::CommitmentMismatch`].
    pub fn submit(&mut self, share: QuorumShare) -> Result<QuorumSubmission, QuorumError> {
        if let Some(cur) = &self.active
            && cur.started_at.elapsed() >= self.ttl
        {
            self.active = None;
        }

        let cur = self.active.get_or_insert_with(|| ActiveQuorum {
            quorum_epoch_id: share.quorum_epoch_id,
            threshold: share.threshold,
            total_shares: share.total_shares,
            kek_commitment: share.kek_commitment,
            started_at: Instant::now(),
            shares: BTreeMap::new(),
        });

        if cur.quorum_epoch_id != share.quorum_epoch_id
            || cur.threshold != share.threshold
            || cur.total_shares != share.total_shares
            || !bool::from(cur.kek_commitment.ct_eq(&share.kek_commitment))
        {
            return Err(QuorumError::CeremonyMismatch);
        }

        if cur.shares.contains_key(&share.share_index) {
            return Err(QuorumError::DuplicateShare);
        }
        cur.shares.insert(share.share_index, share);

        let received = u8::try_from(cur.shares.len()).unwrap_or(u8::MAX);
        let threshold = cur.threshold;
        let quorum_epoch_id = cur.quorum_epoch_id;

        if received < threshold {
            return Ok(QuorumSubmission::Pending {
                quorum_epoch_id,
                received,
                threshold,
            });
        }

        let Some(completed) = self.active.take() else {
            return Err(QuorumError::InsufficientShares);
        };
        let list: Vec<QuorumShare> = completed.shares.into_values().collect();
        let kek = reconstruct_kek_from_shares(&list)?;
        Ok(QuorumSubmission::Ready {
            quorum_epoch_id,
            threshold,
            kek,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_reconstruct_any_m_of_n_subset() {
        let mut raw = [0u8; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = u8::try_from(i * 7 + 3).expect("u8");
        }
        let original = KeyBytes::from_zeroizing(Zeroizing::new(raw));

        let (epoch, encoded) = split_kek_into_shares(&original, 3, 5).expect("3-of-5 split");
        assert_eq!(encoded.len(), 5);

        let parsed: Vec<QuorumShare> = encoded
            .iter()
            .map(|s| parse_quorum_share(s).expect("valid share"))
            .collect();
        assert!(parsed.iter().all(|s| s.quorum_epoch_id == epoch));

        // Any 3 shares reconstruct the exact original KEK.
        for subset in [&[0usize, 2, 4], &[1, 3, 4], &[0, 1, 2]] {
            let chosen: Vec<QuorumShare> = subset
                .iter()
                .map(|&i| parse_quorum_share(&encoded[i]).expect("reparse"))
                .collect();
            let recovered = reconstruct_kek_from_shares(&chosen).expect("reconstruct");
            assert_eq!(recovered.expose(), original.expose());
        }
    }

    #[test]
    fn tampered_share_duplicate_and_cross_ceremony_are_rejected() {
        let k1 = KeyBytes::from_zeroizing(Zeroizing::new([0x11u8; 32]));
        let k2 = KeyBytes::from_zeroizing(Zeroizing::new([0x22u8; 32]));
        let (_, s1) = split_kek_into_shares(&k1, 2, 3).expect("split 1");
        let (_, s2) = split_kek_into_shares(&k2, 2, 3).expect("split 2");

        // Bit-flip in base64 payload fails MAC check.
        let mut tampered = s1[0].as_str().to_owned();
        let last = tampered.pop().expect("char");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(
            parse_quorum_share(&tampered).unwrap_err(),
            QuorumError::InvalidShare
        );

        // Session rejects duplicate share index and cross-ceremony share.
        let mut session = QuorumUnlockSession::default();
        let p0 = parse_quorum_share(&s1[0]).expect("p0");
        assert!(matches!(
            session.submit(p0).expect("submit 1"),
            QuorumSubmission::Pending {
                received: 1,
                threshold: 2,
                ..
            }
        ));
        let dup = parse_quorum_share(&s1[0]).expect("dup");
        assert_eq!(session.submit(dup).err(), Some(QuorumError::DuplicateShare));

        let other = parse_quorum_share(&s2[1]).expect("other");
        assert_eq!(
            session.submit(other).err(),
            Some(QuorumError::CeremonyMismatch)
        );

        let p2 = parse_quorum_share(&s1[2]).expect("p2");
        match session.submit(p2).expect("submit 2") {
            QuorumSubmission::Ready { kek, .. } => assert_eq!(kek.expose(), k1.expose()),
            QuorumSubmission::Pending { .. } => panic!("expected Ready"),
        }
    }
}
