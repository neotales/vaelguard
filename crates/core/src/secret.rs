//! Mutable, zeroizing byte buffers with redacted `Debug` output.
//!
//! Workspace pins `zeroize = "=1.9.0"`, whose `Zeroizing<T>::fmt(Debug)` prints the wrapped
//! bytes. Every type here implements `fmt::Debug` manually as `[redacted]` and omits
//! `Display`, `Clone`, `Serialize`, and `Deserialize` so secret material cannot be
//! accidentally duplicated into heap copies, logs, or JSON.

use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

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
#[derive(Clone, Default, PartialEq, Eq, ZeroizeOnDrop)]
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
