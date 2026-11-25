//! Cryptographic primitives for protecting and checking TOTP secrets.
//!
//! These primitives do not enroll a factor or enforce MFA during sign-in.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use neotales_x_auth_core::AuthError;
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MFA_KEY_DOMAIN: &[u8] = b"neotales-x-auth/mfa-totp-aes256gcm/v1";

/// Legacy v1 MFA key identifier whose ciphertext used the un-derived root key directly.
pub const LEGACY_KEY_ID: &str = "primary";

/// Current v2 MFA key identifier whose ciphertext uses the domain-separated derived key.
pub const CURRENT_KEY_ID: &str = "mfa-v2";

/// Return whether `key_id` is a supported MFA key version for decrypting an existing factor.
#[must_use]
pub fn is_supported_decrypt_key_id(key_id: &str) -> bool {
    matches!(key_id, CURRENT_KEY_ID | LEGACY_KEY_ID)
}

/// Derive a domain-separated 256-bit AES-GCM key from a root 256-bit key using keyed BLAKE3.
///
/// This prevents reusing a raw token-digest key directly as an AES-256-GCM cipher key.
#[must_use]
pub fn derive_encryption_key(root_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let derived = blake3::keyed_hash(root_key, MFA_KEY_DOMAIN);
    Zeroizing::new(*derived.as_bytes())
}

/// Encrypt a TOTP secret using AES-256-GCM with a domain-separated key derived from `key`.
/// The output is a 12-byte random nonce followed by authenticated ciphertext. Bind it to its
/// owning user by supplying that user's stable identifier as `associated_data`.
///
/// # Errors
/// Returns `Store` if randomness or encryption fails.
pub fn encrypt_secret(
    key: &[u8; 32],
    secret: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, AuthError> {
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).map_err(|_| AuthError::Store)?;
    let derived = derive_encryption_key(key);
    let cipher = Aes256Gcm::new((&*derived).into());
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: secret,
                aad: associated_data,
            },
        )
        .map_err(|_| AuthError::Store)?;
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    Ok(result)
}

/// Decrypt a secret produced by [`encrypt_secret`]. The returned plaintext is
/// cleared on drop. The same associated data must be supplied at both calls.
///
/// # Errors
/// Returns `Store` for malformed or unauthenticated ciphertext.
pub fn decrypt_secret(
    key: &[u8; 32],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let derived = derive_encryption_key(key);
    decrypt_with_aes_key(&derived, ciphertext, associated_data)
}

/// Encrypt a TOTP secret for `key_id` using AES-256-GCM.
///
/// Only [`CURRENT_KEY_ID`] (`"mfa-v2"`) is accepted for new encryptions; it uses the
/// domain-separated key from [`derive_encryption_key`]. Any other `key_id` is rejected
/// fail-closed with [`AuthError::Invalid`].
///
/// # Errors
/// Returns `Invalid` for an unsupported `key_id`, or `Store` if randomness or encryption fails.
pub fn encrypt_secret_for_key_id(
    key_id: &str,
    key: &[u8; 32],
    secret: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, AuthError> {
    if key_id != CURRENT_KEY_ID {
        return Err(AuthError::Invalid);
    }
    encrypt_secret(key, secret, associated_data)
}

/// Decrypt an existing MFA factor secret according to its stored `key_id`.
///
/// - [`CURRENT_KEY_ID`] (`"mfa-v2"`): decrypts with [`derive_encryption_key`].
/// - [`LEGACY_KEY_ID`] (`"primary"`): tries the legacy un-derived `key` first and, if AEAD
///   authentication fails, falls back to [`derive_encryption_key`] so historical `"primary"`
///   factors from both pre-derivation and derived `"primary"` revisions remain readable.
/// - Any other `key_id`: rejected fail-closed with [`AuthError::Store`].
///
/// # Errors
/// Returns `Store` for an unknown `key_id` or malformed/unauthenticated ciphertext.
pub fn decrypt_secret_for_key_id(
    key_id: &str,
    key: &[u8; 32],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    match key_id {
        CURRENT_KEY_ID => decrypt_secret(key, ciphertext, associated_data),
        LEGACY_KEY_ID => decrypt_with_aes_key(key, ciphertext, associated_data)
            .or_else(|_| decrypt_secret(key, ciphertext, associated_data)),
        _ => Err(AuthError::Store),
    }
}

fn decrypt_with_aes_key(
    aes_key: &[u8; 32],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    if ciphertext.len() < 12 + 16 {
        return Err(AuthError::Store);
    }
    let cipher = Aes256Gcm::new(aes_key.into());
    let nonce = Nonce::try_from(&ciphertext[..12]).map_err(|_| AuthError::Store)?;
    let secret = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext[12..],
                aad: associated_data,
            },
        )
        .map_err(|_| AuthError::Store)?;
    Ok(Zeroizing::new(secret))
}

/// Compute the six-digit SHA-1 TOTP code for an explicitly supplied Unix time.
///
/// `secret` is the **decoded raw key**, not an enrollment string. [`crate::Auth::enroll_totp`]
/// returns the 160-bit key as unpadded URL-safe base64, so decode that value first. The code
/// covers exactly the current 30-second step. This is the value an authenticator app
/// produces for the same secret and instant; [`verify_totp`] checks it in constant time.
///
/// # Panics
/// Panics only if the HMAC implementation rejects the key length, which `Hmac<Sha1>`
/// does not.
///
/// # Examples
/// ```
/// use neotales_x_auth::mfa::totp_code;
///
/// // The RFC 6238 SHA-1 vector at T = 59, with the decoded 20-byte key.
/// assert_eq!(totp_code(b"12345678901234567890", 59), "287082");
/// ```
#[must_use]
pub fn totp_code(secret: &[u8], unix_seconds: u64) -> String {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&(unix_seconds / 30).to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(hash[19] & 15);
    let binary = u32::from_be_bytes([
        hash[offset],
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]) & 0x7fff_ffff;
    format!("{:06}", binary % 1_000_000)
}

/// Check a six-digit SHA-1 TOTP code at an explicitly supplied Unix time.
///
/// `secret` is the decoded raw key, as for [`totp_code`]. The accepted interval is exactly
/// the current 30-second step.
///
/// # Panics
/// Panics only if the HMAC implementation rejects the key length, which `Hmac<Sha1>`
/// does not.
#[must_use]
pub fn verify_totp(secret: &[u8], code: &str, unix_seconds: u64) -> bool {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    bool::from(
        totp_code(secret, unix_seconds)
            .as_bytes()
            .ct_eq(code.as_bytes()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_authenticates_owner_and_key() {
        let key = [7; 32];
        let secret = b"12345678901234567890";
        let ciphertext = encrypt_secret(&key, secret, b"user").unwrap();
        assert_ne!(ciphertext, encrypt_secret(&key, secret, b"user").unwrap());
        assert_eq!(
            decrypt_secret(&key, &ciphertext, b"user")
                .unwrap()
                .as_slice(),
            secret
        );
        assert!(decrypt_secret(&key, &ciphertext, b"other").is_err());
        assert!(decrypt_secret(&[8; 32], &ciphertext, b"user").is_err());
    }

    #[test]
    // Case 3 from code-ergonomics § Testing: exact cryptographic key-separation assertion.
    fn mfa_key_is_domain_separated_from_root_key() {
        let root_key = [7; 32];
        let derived = derive_encryption_key(&root_key);
        assert_ne!(&*derived, &root_key);
        let secret = b"12345678901234567890";
        let ciphertext = encrypt_secret(&root_key, secret, b"user").unwrap();
        let raw_cipher = Aes256Gcm::new((&root_key).into());
        let nonce = Nonce::try_from(&ciphertext[..12]).unwrap();
        assert!(
            raw_cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &ciphertext[12..],
                        aad: b"user",
                    },
                )
                .is_err(),
            "raw root key must not decrypt MFA ciphertext directly"
        );
    }

    #[test]
    fn key_id_versioning_supports_v2_and_legacy_primary_and_rejects_unknown() {
        let root_key = [7; 32];
        let secret = b"12345678901234567890";

        let v2_ct = encrypt_secret_for_key_id(CURRENT_KEY_ID, &root_key, secret, b"user").unwrap();
        assert_eq!(
            decrypt_secret_for_key_id(CURRENT_KEY_ID, &root_key, &v2_ct, b"user")
                .unwrap()
                .as_slice(),
            secret
        );

        // Legacy v1 factor was encrypted with the un-derived root key under key_id = "primary".
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).unwrap();
        let raw_cipher = Aes256Gcm::new((&root_key).into());
        let encrypted = raw_cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: secret,
                    aad: b"user",
                },
            )
            .unwrap();
        let mut v1_ct = nonce.to_vec();
        v1_ct.extend_from_slice(&encrypted);

        assert_eq!(
            decrypt_secret_for_key_id(LEGACY_KEY_ID, &root_key, &v1_ct, b"user")
                .unwrap()
                .as_slice(),
            secret
        );
        // Historical dev DBs also wrote derived-key ciphertext under key_id = "primary".
        assert_eq!(
            decrypt_secret_for_key_id(LEGACY_KEY_ID, &root_key, &v2_ct, b"user")
                .unwrap()
                .as_slice(),
            secret
        );
        assert!(decrypt_secret_for_key_id(LEGACY_KEY_ID, &root_key, &v2_ct, b"other").is_err());
        assert!(decrypt_secret_for_key_id(LEGACY_KEY_ID, &[8; 32], &v2_ct, b"user").is_err());
        assert!(decrypt_secret_for_key_id(CURRENT_KEY_ID, &root_key, &v1_ct, b"user").is_err());
        assert!(decrypt_secret_for_key_id("unknown-v0", &root_key, &v2_ct, b"user").is_err());
        assert!(decrypt_secret_for_key_id("", &root_key, &v2_ct, b"user").is_err());
        assert!(encrypt_secret_for_key_id(LEGACY_KEY_ID, &root_key, secret, b"user").is_err());
        assert!(encrypt_secret_for_key_id("unknown", &root_key, secret, b"user").is_err());
    }

    #[test]
    fn totp_uses_supplied_time() {
        let secret = b"12345678901234567890";
        // RFC 6238 SHA-1 test vectors, truncated to six digits.
        assert!(verify_totp(secret, "287082", 59));
        assert!(verify_totp(secret, "081804", 1_111_111_109));
        assert!(!verify_totp(secret, "287082", 60));
        assert!(!verify_totp(secret, "x87082", 59));
    }
}
