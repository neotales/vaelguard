//! Fuzz bounded PBES2 PKCS#8 PEM/DER and RFC 7292 PKCS#12/PFX parsers in `vaelguard-seal`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_seal::{decrypt_pkcs8_encrypted_der, decrypt_pkcs8_encrypted_pem, open_pfx};

fuzz_target!(|data: &[u8]| {
    let _ = decrypt_pkcs8_encrypted_pem(data, b"fuzz-pass", false);
    let _ = decrypt_pkcs8_encrypted_pem(data, b"fuzz-pass", true);
    let _ = decrypt_pkcs8_encrypted_der(data, b"fuzz-pass", false);

    if let Ok(pfx) = open_pfx(data, b"fuzz-pass", false) {
        let dbg = format!("{pfx:?}");
        assert!(dbg.contains("PfxContents"));
    }
    let _ = open_pfx(data, b"fuzz-pass", true);

    if let Some((&pw_len_raw, rest)) = data.split_first() {
        let pw_len = usize::from(pw_len_raw) % 65;
        if rest.len() > pw_len {
            let (pw, container) = rest.split_at(pw_len);
            let _ = decrypt_pkcs8_encrypted_pem(container, pw, false);
            let _ = open_pfx(container, pw, false);
        }
    }
});
