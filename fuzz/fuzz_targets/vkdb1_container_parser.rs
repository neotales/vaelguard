//! Fuzz `VKDB1` container header parsing, `FIPS_MODE` gating, `FactorManifest` FIPS descriptors,
//! and Suite 1/2/3 container round-trips and tamper rejection.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelkeep_core::{Id, KeyBytes};
use vaelkeep_seal::{
    CipherId, FactorManifest, LocalFactorDescriptor, LocalFactorInput, MAX_VKDB1_HEADER_BYTES,
    MAX_VKDB1_PLAINTEXT_BYTES, MAX_VKDB1_SLOTS, MIN_VKDB1_HEADER_BYTES, MIN_VKDB1_SLOTS,
    OpenLimits, VKDB1_FLAG_FIPS_MODE, Vkdb1CipherSuite, Vkdb1Header, Vkdb1KdfPolicy,
    Vkdb1SealParams, Vkdb1UnlockSlot, combine_factors_and_seal_local_mk_fips, is_sqlite3_magic,
    is_vkdb1_magic, open_vkdb1_container, seal_local_mk_with_manifest, seal_vkdb1_container,
    verify_vkdb1_header_only,
};

fuzz_target!(|data: &[u8]| {
    let _ = is_vkdb1_magic(data);
    let _ = is_sqlite3_magic(data);
    let _ = verify_vkdb1_header_only(data);

    if let Ok(hdr) = Vkdb1Header::decode_unverified(data) {
        let hlen = usize::try_from(hdr.header_len).expect("bounded header_len");
        assert!((MIN_VKDB1_HEADER_BYTES..=MAX_VKDB1_HEADER_BYTES).contains(&hlen));
        assert!(hdr.plaintext_len <= MAX_VKDB1_PLAINTEXT_BYTES);
        assert!((MIN_VKDB1_SLOTS..=MAX_VKDB1_SLOTS).contains(&hdr.unlock_slots.len()));
        assert_eq!(hdr.chunk_size % 16, 0);
        assert!(hdr.generation >= 1);
        if hdr.fips_mode() {
            assert_eq!(hdr.kdf_policy, Vkdb1KdfPolicy::Fips);
            assert!(hdr.cipher_suite.is_fips_approved());
        }
    }

    let mk = KeyBytes::new([0x3Au8; 32]);
    let _ = open_vkdb1_container(data, &mk, false);
    let _ = open_vkdb1_container(data, &mk, true);

    for limits in [OpenLimits::standard(), OpenLimits::fips()] {
        if let Ok(manifest) = FactorManifest::decode(data, &limits) {
            let pw_count = manifest
                .descriptors
                .iter()
                .filter(|d| {
                    matches!(
                        d,
                        LocalFactorDescriptor::Password { .. }
                            | LocalFactorDescriptor::PasswordPbkdf2 { .. }
                    )
                })
                .count();
            assert!(pw_count <= 1);
            let reencoded = manifest.encode().expect("decoded manifest re-encodes");
            assert_eq!(reencoded.as_slice(), data);
        }
    }

    // Structured Suite 1/2/3 round-trip and tamper rejection driven by fuzz bytes.
    if data.len() >= 16 && data.len() <= 16_384 {
        let db_id = [0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1];
        let slot_id = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 2]);
        let recovery = KeyBytes::new([0x44u8; 32]);

        let (suite, flags, kdf_policy, require_fips) = match data[0] % 3 {
            0 => (
                Vkdb1CipherSuite::XChaCha20Poly1305,
                0,
                Vkdb1KdfPolicy::Standard,
                false,
            ),
            1 => (
                Vkdb1CipherSuite::Aes256CtrHmacSha256,
                VKDB1_FLAG_FIPS_MODE,
                Vkdb1KdfPolicy::Fips,
                true,
            ),
            _ => (
                Vkdb1CipherSuite::Aes256Gcm,
                VKDB1_FLAG_FIPS_MODE,
                Vkdb1KdfPolicy::Fips,
                true,
            ),
        };

        let slot_res = if require_fips {
            combine_factors_and_seal_local_mk_fips(
                &db_id,
                slot_id,
                1,
                &mk,
                &[LocalFactorInput::Recovery(&recovery)],
                600_000,
            )
        } else {
            let manifest = FactorManifest {
                descriptors: vec![LocalFactorDescriptor::Recovery { salt: [0x11u8; 32] }],
            };
            seal_local_mk_with_manifest(
                &db_id,
                slot_id,
                1,
                &mk,
                &manifest,
                &[LocalFactorInput::Recovery(&recovery)],
                CipherId::XChaCha20Poly1305,
            )
        };

        if let Ok((manifest_bytes, wrapped_mk)) = slot_res {
            let params = Vkdb1SealParams {
                flags,
                cipher_suite: suite,
                kdf_policy,
                chunk_size: 4096,
                db_id,
                generation: 1,
                unlock_slots: vec![Vkdb1UnlockSlot {
                    slot_id,
                    mk_epoch: 1,
                    status: 1,
                    slot_label: "fuzz-slot".to_owned(),
                    factor_manifest: manifest_bytes,
                    wrapped_local_mk: wrapped_mk,
                    factor_hints: Vec::new(),
                }],
            };
            let payload = &data[1..];
            let mut sealed = seal_vkdb1_container(&params, &mk, payload).expect("seal vkdb1");
            let (opened_hdr, opened_pt) =
                open_vkdb1_container(&sealed, &mk, require_fips).expect("open vkdb1");
            assert_eq!(opened_hdr.cipher_suite, suite);
            assert_eq!(opened_pt.as_slice(), payload);

            if !require_fips {
                assert!(open_vkdb1_container(&sealed, &mk, true).is_err());
                // Forging kdf_policy = 1 on a standard-slot header must be rejected pre-KDF.
                let mut forged_kdf = sealed.clone();
                forged_kdf[17] = 1;
                assert!(Vkdb1Header::decode_unverified(&forged_kdf).is_err());
            }

            // Truncation & trailing garbage checks.
            assert!(open_vkdb1_container(&sealed[..sealed.len() - 1], &mk, require_fips).is_err());
            let mut with_trailing = sealed.clone();
            with_trailing.push(0x00);
            assert!(open_vkdb1_container(&with_trailing, &mk, require_fips).is_err());

            // Chunk-0 / Chunk-1 swap check when >= 2 chunks (both chunks >= 4096B if payload > 8192,
            // and for payload > 4096 swapping chunk 0 and chunk 1 changes frame_idx/is_final/tag).
            if payload.len() > 4096 {
                let hlen = usize::try_from(opened_hdr.header_len).expect("header_len");
                let chunk0_len = 13 + suite.nonce_len() + 4096 + suite.tag_len();
                let chunk1_start = hlen + chunk0_len;
                let mut swapped = sealed[..hlen].to_vec();
                swapped.extend_from_slice(&sealed[chunk1_start..]);
                swapped.extend_from_slice(&sealed[hlen..chunk1_start]);
                assert!(open_vkdb1_container(&swapped, &mk, require_fips).is_err());
            }

            let flip_idx = usize::from(data[0]) % sealed.len();
            sealed[flip_idx] ^= 0x01;
            assert!(open_vkdb1_container(&sealed, &mk, require_fips).is_err());
        }
    }
});
