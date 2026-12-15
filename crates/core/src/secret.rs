//! Mutable, zeroizing byte buffers with redacted `Debug` output.
//!
//! The workspace pins `zeroize` to version `1.9.2` (`zeroize = "1.9.2"` in the root
//! `Cargo.toml`, with the `derive` and `serde` features enabled), whose
//! `Zeroizing<T>::fmt(Debug)` prints the wrapped bytes. Every type here implements
//! `fmt::Debug` manually as `[redacted]` and omits `Display`, `Clone` (except
//! [`SecretText`]), `Serialize`, and `Deserialize` so secret material cannot be
//! accidentally duplicated into heap copies, logs, or JSON.
//!
//! Every type implements [`Zeroize`] and [`ZeroizeOnDrop`] and exposes an explicit
//! in-place [`SecretBytes::wipe`]/[`KeyBytes::wipe`]/[`SecretText::wipe`] so callers can
//! wipe decrypted values, keys, and strings immediately instead of waiting for drop.

use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Secret byte buffer backed by [`Zeroizing<Vec<u8>>`].
///
/// Omits `Clone`, `Display`, `Serialize`, and `Deserialize`. Inner bytes are borrowed only
/// through [`SecretBytes::expose`] and [`SecretBytes::expose_mut`].
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wrap an owned byte vector in a zeroizing buffer.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Wrap an already-zeroizing byte vector.
    #[must_use]
    pub fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// Copy a borrowed slice into a pre-sized zeroizing buffer without reallocation.
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        let mut buf = Zeroizing::new(vec![0u8; slice.len()]);
        buf.copy_from_slice(slice);
        Self(buf)
    }

    /// Allocate a pre-sized zero-filled secret buffer of `len` bytes.
    #[must_use]
    pub fn with_len(len: usize) -> Self {
        Self(Zeroizing::new(vec![0u8; len]))
    }

    /// Byte length of the contained secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the buffer contains zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrow the secret bytes. Keep the borrow narrow and never copy into an immutable `String`.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Mutably borrow the secret bytes in place.
    #[must_use]
    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Wipe the secret bytes in place immediately (zeroizes and clears the buffer).
    pub fn wipe(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([redacted])")
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for SecretBytes {}

/// Fixed 32-byte cryptographic key buffer backed by [`Zeroizing<[u8; 32]>`].
///
/// Omits `Clone`, `Display`, `Serialize`, and `Deserialize`. Inner bytes are borrowed only
/// through [`KeyBytes::expose`] and [`KeyBytes::expose_mut`].
pub struct KeyBytes(Zeroizing<[u8; 32]>);

impl KeyBytes {
    /// Wrap a 32-byte key array in a zeroizing buffer.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Wrap an already-zeroizing 32-byte key array.
    #[must_use]
    pub fn from_zeroizing(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// Copy an exact 32-byte slice into a zeroizing key buffer.
    ///
    /// Returns `None` if `slice.len() != 32`.
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != 32 {
            return None;
        }
        let mut out = Self::zeroed();
        out.expose_mut().copy_from_slice(slice);
        Some(out)
    }

    /// Allocate a zero-initialized 32-byte key buffer.
    #[must_use]
    pub fn zeroed() -> Self {
        Self(Zeroizing::new([0u8; 32]))
    }

    /// Borrow the 32-byte key array.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Mutably borrow the 32-byte key array in place.
    #[must_use]
    pub fn expose_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }

    /// Wipe the key bytes in place immediately (all 32 bytes become zero).
    pub fn wipe(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for KeyBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for KeyBytes {}

impl Drop for KeyBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyBytes([redacted])")
    }
}

impl PartialEq for KeyBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for KeyBytes {}

/// Zeroizing UTF-8 text wrapper backed by [`Zeroizing<String>`] with redacted `Debug` output.
///
/// Unlike bare [`Zeroizing<String>`], whose `Debug` implementation prints the wrapped plaintext,
/// `SecretText` prints `"SecretText([redacted])"` and wipes its backing buffer on drop.
#[derive(Clone, Default)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Wrap an owned or borrowed UTF-8 string in a zeroizing, redacted buffer.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(Zeroizing::new(text.into()))
    }

    /// Validate `bytes` as UTF-8 and copy into a pre-sized zeroizing buffer without reallocation.
    ///
    /// # Errors
    /// Returns [`std::str::Utf8Error`] if `bytes` is not valid UTF-8.
    pub fn from_utf8(bytes: &[u8]) -> Result<Self, std::str::Utf8Error> {
        let s = std::str::from_utf8(bytes)?;
        let mut out = Zeroizing::new(String::with_capacity(s.len()));
        out.push_str(s);
        Ok(Self(out))
    }

    /// Validate an already-zeroizing byte buffer as UTF-8 and move its exact heap buffer
    /// into a [`Zeroizing<String>`] without copying the plaintext.
    ///
    /// The validation borrows the buffer first; on success the owned `Vec<u8>` allocation
    /// is taken out of the [`Zeroizing`] wrapper (leaving an empty buffer behind) and
    /// handed to [`String::from_utf8`], which reuses the same allocation. If the bytes are
    /// not valid UTF-8, `bytes` is dropped here and its contents are wiped automatically
    /// by [`Zeroizing`] drop.
    ///
    /// # Errors
    /// Returns [`std::str::Utf8Error`] if `bytes` is not valid UTF-8.
    pub fn from_zeroizing_bytes(
        mut bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Self, std::str::Utf8Error> {
        let _ = std::str::from_utf8(&bytes)?;
        let inner = std::mem::take(&mut *bytes);
        let text = String::from_utf8(inner).map_err(|err| err.utf8_error())?;
        Ok(Self(Zeroizing::new(text)))
    }

    /// Wipe the secret text in place immediately (zeroizes and clears the buffer).
    pub fn wipe(&mut self) {
        self.zeroize();
    }

    /// Borrow the underlying UTF-8 string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the underlying UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Byte length of the contained UTF-8 text.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the contained text is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText([redacted])")
    }
}

impl Zeroize for SecretText {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretText {}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SecretText {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_wipe_zeroes_and_clears() {
        let mut secret = SecretBytes::from_slice(b"top-secret-bytes");
        secret.wipe();
        assert!(secret.is_empty());
        assert_eq!(secret.len(), 0);
        assert_eq!(secret.expose(), b"");
    }

    #[test]
    fn secret_bytes_zeroize_trait_clears() {
        let mut secret = SecretBytes::from_slice(b"top-secret-bytes");
        secret.zeroize();
        assert!(secret.is_empty());
        assert_eq!(secret.expose(), b"");
    }

    #[test]
    fn key_bytes_wipe_zeroes_all_bytes() {
        let mut key = KeyBytes::new([0xA5; 32]);
        key.wipe();
        assert_eq!(key.expose(), &[0u8; 32]);
        assert_eq!(key, KeyBytes::zeroed());
    }

    #[test]
    fn key_bytes_zeroize_trait_zeroes_all_bytes() {
        let mut key = KeyBytes::new([0x5A; 32]);
        key.zeroize();
        assert_eq!(key.expose(), &[0u8; 32]);
    }

    #[test]
    fn secret_text_wipe_zeroes_and_clears() {
        let mut text = SecretText::new("top-secret-text");
        text.wipe();
        assert!(text.is_empty());
        assert_eq!(text.len(), 0);
        assert_eq!(text.as_str(), "");
        assert_eq!(text.as_bytes(), b"");
    }

    #[test]
    fn secret_text_zeroize_trait_clears() {
        let mut text = SecretText::new("top-secret-text");
        text.zeroize();
        assert!(text.is_empty());
        assert_eq!(text.as_str(), "");
    }

    #[test]
    fn secret_text_partial_eq_is_exact() {
        assert_eq!(SecretText::new("same"), SecretText::new("same"));
        assert_ne!(SecretText::new("same"), SecretText::new("diff"));
        assert_ne!(SecretText::new("same"), SecretText::new("same!"));
        assert_ne!(SecretText::new("same!"), SecretText::new("same"));
    }

    #[test]
    fn from_zeroizing_bytes_accepts_valid_utf8() {
        let bytes = Zeroizing::new(b"hello vaelguard".to_vec());
        let text = SecretText::from_zeroizing_bytes(bytes).expect("valid utf8");
        assert_eq!(text.as_str(), "hello vaelguard");
        assert_eq!(text.len(), "hello vaelguard".len());
    }

    #[test]
    fn from_zeroizing_bytes_rejects_invalid_utf8_cleanly() {
        let bytes = Zeroizing::new(vec![0xFF, 0xFE, 0x41]);
        let result = SecretText::from_zeroizing_bytes(bytes);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.valid_up_to(), 0);
    }
}
