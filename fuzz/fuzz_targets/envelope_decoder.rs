//! Fuzz `VG01` envelope header parsing, pre-KDF DoS bounds, and AEAD open/tamper rejection.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_core::{KeyBytes, SecretBytes};
use vaelsguard_seal::{
    AEAD_TAG_LEN, CipherId, ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig,
    VgEnvelope, parse_header,
};

fuzz_target!(|data: &[u8]| {
    let limits = OpenLimits::default();
    for kind in [KeyKind::SymmetricKey, KeyKind::Passphrase, KeyKind::X25519] {
        if let Ok(hdr) = parse_header(data, kind, &limits) {
            assert!(kind.allows(hdr.kdf_id));
            assert!(hdr.nonce_end <= data.len());
            assert_eq!(
                hdr.nonce_end + hdr.ciphertext_len + AEAD_TAG_LEN,
                data.len()
            );
            assert!(hdr.ciphertext_len <= limits.max_decoded_len);
            if let Ok(prefix) = hdr.encode_header_prefix() {
                assert_eq!(prefix.as_slice(), &data[..hdr.nonce_end]);
            }
        }
    }

    let key = KeyBytes::new([0x5Au8; 32]);
    let pw = SecretBytes::from_slice(b"fuzz-synthetic-passphrase");
    let aad = ContextAad::from_raw(b"fuzz-vg01-aad".to_vec());

    // Arbitrary byte inputs must never panic or succeed with forged authentication.
    let _ = VgEnvelope::open(
        KeyMaterial::Symmetric(&key),
        KeyKind::SymmetricKey,
        &limits,
        &aad,
        data,
    );
    let _ = VgEnvelope::open(
        KeyMaterial::Passphrase(&pw),
        KeyKind::Passphrase,
        &limits,
        &aad,
        data,
    );

    // Structured round-trip and single-bit tamper check driven by fuzz bytes.
    if !data.is_empty() && data.len() <= 4096 {
        let mut cfg = SealConfig::symmetric_default();
        cfg.cipher = if data[0] & 1 == 0 {
            CipherId::XChaCha20Poly1305
        } else {
            CipherId::Aes256Gcm
        };
        if let Ok(mut sealed) = VgEnvelope::seal(
            &cfg,
            KeyMaterial::Symmetric(&key),
            &HeaderExt::default(),
            &aad,
            data,
        ) {
            let opened = VgEnvelope::open(
                KeyMaterial::Symmetric(&key),
                KeyKind::SymmetricKey,
                &limits,
                &aad,
                &sealed,
            )
            .expect("valid sealed envelope opens cleanly");
            assert_eq!(opened.1.expose(), data);

            // Flip a fuzz-chosen bit and ensure decryption rejects.
            let idx = usize::from(data[0]) % sealed.len();
            sealed[idx] ^= 1 << (data[0] & 7);
            assert!(
                VgEnvelope::open(
                    KeyMaterial::Symmetric(&key),
                    KeyKind::SymmetricKey,
                    &limits,
                    &aad,
                    &sealed,
                )
                .is_err()
            );
        }
    }
});
