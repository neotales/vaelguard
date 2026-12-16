//! Fuzz `VGA2` portable vault archive decoding, canonical re-encoding, and `age` stream header/decryption bounds.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_client::archive::decrypt_age_bytes_with_max_work_factor;
use vaelguard_client::{
    AgeImportIdentity, decode_vga2_archive, decrypt_age_bytes, encode_vga2_archive,
};
use vaelguard_core::SecretText;

fuzz_target!(|data: &[u8]| {
    if let Ok(archive) = decode_vga2_archive(data) {
        for secret in &archive.secrets {
            let dbg = format!("{secret:?}");
            assert!(dbg.contains("[redacted]"));
        }
        let reencoded = encode_vga2_archive(&archive).expect("decoded VGA2 archive must re-encode");
        let redecoded =
            decode_vga2_archive(&reencoded).expect("re-encoded VGA2 archive must decode");
        assert_eq!(redecoded.vault.slug, archive.vault.slug);
        assert_eq!(redecoded.secrets.len(), archive.secrets.len());
    }

    if data.len() > 16 {
        let (pw_bytes, age_bytes) = data.split_at(16);
        if let Ok(pw_str) = std::str::from_utf8(pw_bytes)
            && !pw_str.is_empty()
            && !pw_str.contains('\0')
        {
            let _ = decrypt_age_bytes_with_max_work_factor(
                age_bytes,
                &AgeImportIdentity::Passphrase(SecretText::new(pw_str)),
                10,
            );
            let _ = decrypt_age_bytes(
                age_bytes,
                &AgeImportIdentity::X25519Identity(SecretText::new(pw_str)),
            );
        }
        if let Ok(pem_str) = std::str::from_utf8(pw_bytes) {
            let _ = decrypt_age_bytes(
                age_bytes,
                &AgeImportIdentity::SshIdentityText(SecretText::new(pem_str)),
            );
        }
    }
});
