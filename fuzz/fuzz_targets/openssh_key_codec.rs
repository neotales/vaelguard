//! Fuzz bounded `openssh-key-v1` parser/decryptor and encryptor/formatter in `vaelguard-seal`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_core::{KeyKind, KeyUsage};
use vaelguard_seal::{
    convert_unified_public_key_for_usage, decrypt_openssh_private_key,
    encrypt_openssh_private_key_with_rounds, format_openssh_public_key,
    is_openssh_private_key_encrypted, openssh_pub_to_spki,
};

fuzz_target!(|data: &[u8]| {
    let _ = is_openssh_private_key_encrypted(data);
    for kind in [
        KeyKind::Ed25519,
        KeyKind::X25519,
        KeyKind::EcP256,
        KeyKind::EcP384,
        KeyKind::EcP521,
        KeyKind::Rsa2048,
        KeyKind::Rsa3072,
        KeyKind::Rsa4096,
    ] {
        let _ = openssh_pub_to_spki(kind, data);
    }

    for (pass, fips) in [
        (None, false),
        (Some(b"fuzz-pass".as_slice()), false),
        (Some(b"fuzz-pass".as_slice()), true),
    ] {
        if let Ok(mut mat) = decrypt_openssh_private_key(data, pass, fips) {
            assert!(mat.private_key.is_some());
            assert!(mat.public_key.is_some());
            let dbg = format!("{mat:?}");
            assert!(dbg.contains("[redacted]"));
            let _ = format_openssh_public_key(&mat);
            if let Ok(pem) = encrypt_openssh_private_key_with_rounds(&mat, None, 1, false) {
                let reparsed = decrypt_openssh_private_key(pem.as_bytes(), None, false)
                    .expect("re-serialized unencrypted OpenSSH key must parse");
                assert_eq!(reparsed.key_kind, mat.key_kind);
                assert_eq!(reparsed.public_key, mat.public_key);
                assert_eq!(reparsed.comment, mat.comment);
            }
            let _ = convert_unified_public_key_for_usage(&mut mat, KeyUsage::Tls, fips);
        }
    }
});
