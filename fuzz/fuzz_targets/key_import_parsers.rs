//! Fuzz untrusted byte parsers in `vaelguard::key_import`: certificate encoding detection,
//! PEM block splitting, OpenSSH certificate/public-key decoding, and OpenSSH private-key parsing.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard::key_import::{
    decode_openssh_cert_bytes, detect_cert_encoding, parse_openssh_private_key,
    parse_openssh_public_blob, split_pem_cert_blocks,
};
use vaelguard_core::{CertEncoding, KeyKind, KeyUsage};
use vaelguard_seal::SealError;

fuzz_target!(|data: &[u8]| {
    let encoding = detect_cert_encoding(data);
    let _ = decode_openssh_cert_bytes(data);
    let _ = parse_openssh_public_blob(data);
    let _ = parse_openssh_private_key(data);
    let _ = vaelguard_seal::decode_cert_pem_to_der(data);
    let _ = vaelguard_seal::extract_pem_cert_chain(data);
    let _ = vaelguard_seal::decode_plain_private_key_pem(data, false);
    let _ = vaelguard_seal::decode_plain_private_key_pem(data, true);
    let _ = vaelguard_seal::unified_key_from_pkcs8_der(data, KeyUsage::Tls, "", false);
    let _ = vaelguard_seal::unified_key_from_pkcs8_der(data, KeyUsage::Tls, "", true);
    let _ = vaelguard_seal::is_openssh_private_key_encrypted(data);
    let _ = vaelguard_seal::openssh_pub_to_spki(KeyKind::Ed25519, data);
    let _ = vaelguard_seal::is_pfx_der(data);
    assert!(matches!(
        vaelguard_seal::parse_age_secret_key(data, true),
        Err(SealError::FipsDisallowed(_))
    ));
    if let Ok(age_mat) = vaelguard_seal::parse_age_secret_key(data, false) {
        assert!(format!("{age_mat:?}").contains("[redacted]"));
    }
    let _ = vaelguard_seal::decrypt_pkcs8_encrypted_pem(data, b"fuzz-pass", false);
    let _ = vaelguard_seal::decrypt_openssh_private_key(data, Some(b"fuzz-pass"), false);
    let _ = vaelguard_seal::open_pfx(data, b"fuzz-pass", false);
    let _ = vaelguard_seal::parse_cert_metadata(data, None);

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(blocks) = split_pem_cert_blocks(text) {
            for block in &blocks {
                assert!(block.starts_with(b"-----BEGIN CERTIFICATE-----"));
                assert!(block.ends_with(b"-----END CERTIFICATE-----"));
            }
        }

        // A truncated OpenSSH text cert lacking a base64 token must never fall back to raw bytes.
        let trimmed = text.trim();
        if let Some(first) = trimmed.split_whitespace().next()
            && first.ends_with("-cert-v01@openssh.com")
            && trimmed.split_whitespace().nth(1).is_none()
        {
            assert!(
                decode_openssh_cert_bytes(data).is_err(),
                "truncated OpenSSH text certificate must be rejected"
            );
        }
    }

    // Never classify arbitrary truncated input as PEM unless it starts with BEGIN CERTIFICATE.
    if encoding == CertEncoding::Pem {
        assert!(
            data.trim_ascii()
                .starts_with(b"-----BEGIN CERTIFICATE-----")
        );
    }
});
