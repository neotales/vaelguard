//! Fuzz bounded X.509 PEM/DER and OpenSSH certificate inspector and SPKI matcher in `vaelguard-seal`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_core::CertEncoding;
use vaelguard_seal::{
    detect_cert_encoding, extract_leaf_spki_der, parse_cert_metadata, spki_matches_private_key_der,
};

fuzz_target!(|data: &[u8]| {
    let _ = detect_cert_encoding(data);

    for hint in [
        None,
        Some(CertEncoding::Der),
        Some(CertEncoding::Pem),
        Some(CertEncoding::OpensshCert),
    ] {
        if let Ok(meta) = parse_cert_metadata(data, hint) {
            assert_eq!(meta.fingerprint.len(), 64);
            assert!(
                meta.fingerprint
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert!(meta.subject.len() <= 512);
            assert!(meta.issuer.len() <= 512);
            assert!(meta.serial.len() <= 128);
        }
    }

    if let Ok(spki) = extract_leaf_spki_der(data, None) {
        let _ = spki_matches_private_key_der(&spki, data);
    }

    let split = data.len() / 2;
    let (cert_part, key_part) = data.split_at(split);
    let _ = spki_matches_private_key_der(cert_part, key_part);
});
