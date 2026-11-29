//! Fuzz composite local unlock slot manifest decoding and pre-KDF `unlock_local_mk` rejection.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_core::{Id, KeyBytes, SecretBytes};
use vaelsguard_seal::{
    CipherId, FactorManifest, LocalFactorDescriptor, LocalFactorInput, LocalPasswordParams,
    OpenLimits, YubiKeyResponse, combine_factors_and_seal_local_mk, seal_local_mk_with_manifest,
    unlock_local_mk, yubikey_domain_challenge,
};

fuzz_target!(|data: &[u8]| {
    let limits = OpenLimits::standard();
    if let Ok(manifest) = FactorManifest::decode(data, &limits) {
        let reencoded = manifest.encode().expect("decoded manifest re-encodes");
        assert_eq!(reencoded.as_slice(), data);
    }

    let db_id = [0x11u8; 16];
    let slot_id = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
    let recovery = KeyBytes::new([0x44u8; 32]);
    let pwd = SecretBytes::from_slice(b"fuzz-local-unlock-passphrase");

    // Split fuzz bytes into (manifest_part, wrapped_part) and verify unlock_local_mk never panics.
    let split = data.len() / 2;
    let (manifest_part, wrapped_part) = data.split_at(split);
    let _ = unlock_local_mk(
        &db_id,
        slot_id,
        1,
        manifest_part,
        wrapped_part,
        &[LocalFactorInput::Recovery(&recovery)],
        &limits,
    );
    let _ = unlock_local_mk(
        &db_id,
        slot_id,
        1,
        manifest_part,
        wrapped_part,
        &[LocalFactorInput::Password(&pwd)],
        &limits,
    );
    let yk_resp =
        YubiKeyResponse::from_slice(data).unwrap_or_else(|| YubiKeyResponse::new([0x55u8; 20]));
    assert_eq!(format!("{yk_resp:?}"), "YubiKeyResponse([redacted])");
    let _ = unlock_local_mk(
        &db_id,
        slot_id,
        1,
        manifest_part,
        wrapped_part,
        &[LocalFactorInput::YubiKeyResponse(&yk_resp)],
        &limits,
    );

    // Structured round-trip with fast Recovery and YubiKeyChallenge factors driven by fuzz bytes.
    if data.len() >= 32 {
        let mut mk_bytes = [0u8; 32];
        mk_bytes.copy_from_slice(&data[..32]);
        let _ = yubikey_domain_challenge(&db_id, slot_id, usize::from(data[0]), &mk_bytes);
        let mk = KeyBytes::new(mk_bytes);
        let yk_manifest = FactorManifest {
            descriptors: vec![LocalFactorDescriptor::YubiKeyChallenge {
                slot: if data[0] & 1 == 0 { 1 } else { 2 },
                challenge: mk_bytes,
            }],
        };
        if let Ok((yk_m_bytes, yk_wrapped)) = seal_local_mk_with_manifest(
            &db_id,
            slot_id,
            1,
            &mk,
            &yk_manifest,
            &[LocalFactorInput::YubiKeyResponse(&yk_resp)],
            CipherId::XChaCha20Poly1305,
        ) {
            let opened = unlock_local_mk(
                &db_id,
                slot_id,
                1,
                &yk_m_bytes,
                &yk_wrapped,
                &[LocalFactorInput::YubiKeyResponse(&yk_resp)],
                &limits,
            )
            .expect("valid yubikey manifest slot opens");
            assert_eq!(opened.expose(), mk.expose());
        }
        let params = LocalPasswordParams {
            mem_kib: 19_456,
            time: 1,
            parallelism: 1,
        };
        if let Ok((manifest, mut wrapped)) = combine_factors_and_seal_local_mk(
            &db_id,
            slot_id,
            1,
            &mk,
            &[LocalFactorInput::Recovery(&recovery)],
            params,
            CipherId::XChaCha20Poly1305,
        ) {
            let opened = unlock_local_mk(
                &db_id,
                slot_id,
                1,
                &manifest,
                &wrapped,
                &[LocalFactorInput::Recovery(&recovery)],
                &limits,
            )
            .expect("valid recovery slot opens");
            assert_eq!(opened.expose(), mk.expose());

            let idx = usize::from(data[0]) % wrapped.len();
            wrapped[idx] ^= 1 << (data[0] & 7);
            assert!(
                unlock_local_mk(
                    &db_id,
                    slot_id,
                    1,
                    &manifest,
                    &wrapped,
                    &[LocalFactorInput::Recovery(&recovery)],
                    &limits,
                )
                .is_err()
            );
        }
    }
});
