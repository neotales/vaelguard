//! Fuzz bounded `openssh-key-v1` parser/decryptor and encryptor/formatter in `vaelguard-seal`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_core::{KeyKind, KeyUsage};
use vaelguard_seal::{
    convert_unified_public_key_for_usage, decrypt_openssh_private_key,
    derive_openssh_public_key_line, encrypt_openssh_private_key_with_rounds,
    format_openssh_public_key, is_openssh_private_key_encrypted, openssh_pub_to_spki,
    openssh_public_key_matches, sign_ssh_message,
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

    // Public-key matching against arbitrary expected lines / wire blobs.
    let _ = openssh_public_key_matches("", data);
    if let Ok(expected) = std::str::from_utf8(data) {
        let _ = openssh_public_key_matches(expected, data);
    }
    let _ = openssh_public_key_matches("ssh-ed25519 AAAA", data);

    for (pass, fips) in [
        (None, false),
        (Some(b"fuzz-pass".as_slice()), false),
        (Some(b"fuzz-pass".as_slice()), true),
    ] {
        // Mandatory expected-key signing: empty expected key fails closed;
        // a derived line (when derivation succeeds) exercises the parity path.
        let _ = sign_ssh_message(data, pass, "", b"fuzz sign message", fips);
        if let Ok(line) = derive_openssh_public_key_line(data, pass, Some("fuzz@host"), fips) {
            let _ = sign_ssh_message(data, pass, &line, b"fuzz sign message", fips);
            let _ = sign_ssh_message(data, pass, "", b"fuzz sign message", fips);
        }
        let _ = derive_openssh_public_key_line(data, pass, None, fips);
        let _ = derive_openssh_public_key_line(data, pass, Some("fuzz@host"), fips);
        // Over-long comment / passphrase bounds are rejected pre-KDF.
        let _ = derive_openssh_public_key_line(data, pass, Some(&"x".repeat(1025)), fips);
        let oversized_pass = vec![b'x'; 4097];
        let _ = derive_openssh_public_key_line(data, Some(&oversized_pass), None, fips);
        let _ = decrypt_openssh_private_key(data, Some(&oversized_pass), fips);

        if let Ok(mut mat) = decrypt_openssh_private_key(data, pass, fips) {
            assert!(mat.private_key.is_some());
            assert!(mat.public_key.is_some());
            let dbg = format!("{mat:?}");
            assert!(dbg.contains("[redacted]"));
            let _ = format_openssh_public_key(&mat);
            if let Ok(line) = derive_openssh_public_key_line(data, pass, None, fips)
                && let Some(wire) = mat.public_key.as_deref()
            {
                let _ = openssh_public_key_matches(&line, wire);
                let _ = openssh_public_key_matches("ssh-ed25519 AAAA", wire);
                let _ = sign_ssh_message(data, pass, &line, b"fuzz sign message", fips);
            }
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
