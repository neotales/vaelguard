//! Comprehensive integration tests for `VGDB1` container framing, tamper rejection, and
//! strict `FIPS_MODE` algorithm/KDF gating in `vaelguard-seal`.

use vaelguard_core::{Id, KeyBytes, LocalFactorKind, SecretBytes, TotpAlg, VaultSecretKind};
use vaelguard_seal::{
    CipherId, ContextAad, DEFAULT_FIPS_PBKDF2_ITERATIONS, DEFAULT_VGDB1_CHUNK_SIZE, FactorManifest,
    HeaderExt, KeyKind, KeyMaterial, LocalFactorDescriptor, LocalFactorInput, LocalPasswordParams,
    MAX_VGDB1_HEADER_BYTES, MAX_VGDB1_PLAINTEXT_BYTES, MIN_VGDB1_HEADER_BYTES, OpenLimits,
    OtpAlgorithm, OtpAuthUri, Pbkdf2Hash, SQLITE3_MAGIC, SealConfig, SealError,
    VGDB1_FIXED_HEADER_LEN, VGDB1_FLAG_FIPS_MODE, VgEnvelope, Vgdb1CipherSuite, Vgdb1FactorHint,
    Vgdb1Header, Vgdb1KdfPolicy, Vgdb1SealParams, Vgdb1UnlockSlot, WriteKdfConfig, YubiKeyResponse,
    check_password_offline_fips, combine_factors_and_seal_local_mk,
    combine_factors_and_seal_local_mk_fips, compute_hotp_fips, compute_totp_fips,
    ensure_breach_check_allowed, is_sqlite3_magic, is_vgdb1_magic, open_vgdb1_container,
    parse_header, seal_local_mk_with_manifest_fips, seal_vgdb1_container,
    seal_vgdb1_container_with_salt, sha1_prefix_and_suffix_fips, unlock_local_mk,
    validate_otp_fips, validate_slot_label, validate_totp_alg_fips, verify_vgdb1_header_only,
};

fn make_fips_slot(
    db_id: &[u8; 16],
    slot_id: Id,
    local_mk: &KeyBytes,
    label: &str,
) -> Vgdb1UnlockSlot {
    let recovery = KeyBytes::new([0x55; 32]);
    let (manifest_bytes, wrapped_mk) = combine_factors_and_seal_local_mk_fips(
        db_id,
        slot_id,
        1,
        local_mk,
        &[LocalFactorInput::Recovery(&recovery)],
        DEFAULT_FIPS_PBKDF2_ITERATIONS,
    )
    .expect("seal fips slot");
    Vgdb1UnlockSlot {
        slot_id,
        mk_epoch: 1,
        status: 1,
        slot_label: label.to_owned(),
        factor_manifest: manifest_bytes,
        wrapped_local_mk: wrapped_mk,
        factor_hints: Vec::new(),
    }
}

fn make_standard_slot(
    db_id: &[u8; 16],
    slot_id: Id,
    local_mk: &KeyBytes,
    label: &str,
) -> Vgdb1UnlockSlot {
    let recovery = KeyBytes::new([0x66; 32]);
    let (manifest_bytes, wrapped_mk) = combine_factors_and_seal_local_mk(
        db_id,
        slot_id,
        1,
        local_mk,
        &[LocalFactorInput::Recovery(&recovery)],
        LocalPasswordParams {
            mem_kib: 19_456,
            time: 1,
            parallelism: 1,
        },
        CipherId::XChaCha20Poly1305,
    )
    .expect("seal standard slot");
    Vgdb1UnlockSlot {
        slot_id,
        mk_epoch: 1,
        status: 1,
        slot_label: label.to_owned(),
        factor_manifest: manifest_bytes,
        wrapped_local_mk: wrapped_mk,
        factor_hints: Vec::new(),
    }
}

fn sample_sqlite_payload(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    if len >= SQLITE3_MAGIC.len() {
        buf[..SQLITE3_MAGIC.len()].copy_from_slice(&SQLITE3_MAGIC);
    }
    for (i, b) in buf.iter_mut().enumerate().skip(SQLITE3_MAGIC.len()) {
        *b = u8::try_from((i * 31 + 7) % 251).expect("mod 251 fits u8");
    }
    buf
}

#[test]
fn vgdb1_roundtrip_all_suites_and_boundaries() {
    let db_id = *Id::now_v7().as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0xA7; 32]);

    let suites = [
        (
            Vgdb1CipherSuite::XChaCha20Poly1305,
            0,
            Vgdb1KdfPolicy::Standard,
            false,
            make_standard_slot(&db_id, slot_id, &local_mk, "standard-slot"),
        ),
        (
            Vgdb1CipherSuite::Aes256CtrHmacSha256,
            VGDB1_FLAG_FIPS_MODE,
            Vgdb1KdfPolicy::Fips,
            true,
            make_fips_slot(&db_id, slot_id, &local_mk, "fips-ctr-slot"),
        ),
        (
            Vgdb1CipherSuite::Aes256Gcm,
            VGDB1_FLAG_FIPS_MODE,
            Vgdb1KdfPolicy::Fips,
            true,
            make_fips_slot(&db_id, slot_id, &local_mk, "fips-gcm-slot"),
        ),
    ];

    let payload_sizes = [0usize, 137, 4096, 8192, 4096 * 3 + 17];

    for (suite, flags, kdf_policy, require_fips, slot) in suites {
        for &size in &payload_sizes {
            let payload = sample_sqlite_payload(size);
            let params = Vgdb1SealParams {
                flags,
                cipher_suite: suite,
                kdf_policy,
                chunk_size: 4096,
                db_id,
                generation: 42,
                unlock_slots: vec![slot.clone()],
            };

            let sealed =
                seal_vgdb1_container(&params, &local_mk, &payload).expect("seal vgdb1 container");
            assert!(is_vgdb1_magic(&sealed));
            assert!(!is_sqlite3_magic(&sealed));
            assert!(is_sqlite3_magic(&SQLITE3_MAGIC));

            let summary =
                verify_vgdb1_header_only(&sealed[..VGDB1_FIXED_HEADER_LEN]).expect("header prefix");
            assert_eq!(summary.generation, 42);
            assert_eq!(summary.plaintext_len, size as u64);
            assert_eq!(summary.cipher_suite, suite);
            assert_eq!(summary.fips_mode(), require_fips);

            let unverified = Vgdb1Header::decode_unverified(&sealed).expect("decode_unverified");
            assert_eq!(unverified.unlock_slots, vec![slot.clone()]);
            assert_eq!(unverified.fips_mode(), require_fips);

            let (opened_hdr, opened_pt) =
                open_vgdb1_container(&sealed, &local_mk, require_fips).expect("open vgdb1");
            assert_eq!(opened_hdr, unverified);
            assert_eq!(opened_pt.as_slice(), payload.as_slice());
        }
    }

    // Two seals of identical payload & key must sample fresh CSPRNG file_salt and yield distinct outputs.
    let fips_slot = make_fips_slot(&db_id, slot_id, &local_mk, "salt-check");
    let params = Vgdb1SealParams {
        flags: VGDB1_FLAG_FIPS_MODE,
        cipher_suite: Vgdb1CipherSuite::Aes256CtrHmacSha256,
        kdf_policy: Vgdb1KdfPolicy::Fips,
        chunk_size: DEFAULT_VGDB1_CHUNK_SIZE,
        db_id,
        generation: 1,
        unlock_slots: vec![fips_slot],
    };
    let pt = sample_sqlite_payload(512);
    let c1 = seal_vgdb1_container(&params, &local_mk, &pt).expect("seal 1");
    let c2 = seal_vgdb1_container(&params, &local_mk, &pt).expect("seal 2");
    assert_ne!(c1, c2);
    assert_ne!(c1[40..72], c2[40..72]);
}

fn assert_header_tamper_rejected(sealed: &[u8], hlen: usize, local_mk: &KeyBytes) {
    // 1. Flip bit in flags (FIPS downgrade or unknown flag bit).
    let mut t_flags = sealed.to_vec();
    t_flags[15] ^= 0x01;
    assert!(open_vgdb1_container(&t_flags, local_mk, false).is_err());

    let mut t_unknown_flag = sealed.to_vec();
    t_unknown_flag[15] ^= 0x02;
    assert_eq!(
        open_vgdb1_container(&t_unknown_flag, local_mk, false).unwrap_err(),
        SealError::Corrupt
    );

    // 2. Flip bit in cipher_suite & kdf_policy.
    let mut t_suite = sealed.to_vec();
    t_suite[16] ^= 0x01;
    assert!(open_vgdb1_container(&t_suite, local_mk, false).is_err());

    let mut t_kdf = sealed.to_vec();
    t_kdf[17] ^= 0x01;
    assert!(open_vgdb1_container(&t_kdf, local_mk, false).is_err());

    // 3. Flip bit in generation, slot_label, and header_mac.
    let mut t_gen = sealed.to_vec();
    t_gen[79] ^= 0x01;
    assert_eq!(
        open_vgdb1_container(&t_gen, local_mk, false).unwrap_err(),
        SealError::AuthenticationFailed
    );

    let mut t_label = sealed.to_vec();
    t_label[113] ^= 0x01;
    assert!(open_vgdb1_container(&t_label, local_mk, false).is_err());

    let mut t_mac = sealed.to_vec();
    t_mac[hlen - 1] ^= 0x80;
    assert_eq!(
        open_vgdb1_container(&t_mac, local_mk, false).unwrap_err(),
        SealError::AuthenticationFailed
    );
}

fn assert_chunk_tamper_rejected(
    sealed: &[u8],
    hlen: usize,
    suite: Vgdb1CipherSuite,
    params: &Vgdb1SealParams,
    pt: &[u8],
    local_mk: &KeyBytes,
) {
    let nonce_len = suite.nonce_len();
    let tag_len = suite.tag_len();

    // Flip bit in chunk 0 nonce/iv, ciphertext, and tag.
    let mut t_iv = sealed.to_vec();
    t_iv[hlen + 13] ^= 0x01;
    assert_eq!(
        open_vgdb1_container(&t_iv, local_mk, false).unwrap_err(),
        SealError::AuthenticationFailed
    );

    let mut t_ct = sealed.to_vec();
    t_ct[hlen + 13 + nonce_len] ^= 0x01;
    assert_eq!(
        open_vgdb1_container(&t_ct, local_mk, false).unwrap_err(),
        SealError::AuthenticationFailed
    );

    let mut t_tag = sealed.to_vec();
    t_tag[hlen + 13 + nonce_len + 4096] ^= 0x01;
    assert_eq!(
        open_vgdb1_container(&t_tag, local_mk, false).unwrap_err(),
        SealError::AuthenticationFailed
    );

    // Truncate final chunk and append trailing byte.
    assert_eq!(
        open_vgdb1_container(&sealed[..sealed.len() - 1], local_mk, false).unwrap_err(),
        SealError::Truncated
    );
    let mut t_ext = sealed.to_vec();
    t_ext.push(0x00);
    assert_eq!(
        open_vgdb1_container(&t_ext, local_mk, false).unwrap_err(),
        SealError::Corrupt
    );

    // Swap chunk 0 and chunk 1 (both 4096B plaintext).
    let chunk0_len = 13 + nonce_len + 4096 + tag_len;
    let chunk1_start = hlen + chunk0_len;
    let chunk2_start = chunk1_start + chunk0_len;
    let mut t_swap = sealed.to_vec();
    let c0 = t_swap[hlen..chunk1_start].to_vec();
    let c1 = t_swap[chunk1_start..chunk2_start].to_vec();
    t_swap[hlen..chunk1_start].copy_from_slice(&c1);
    t_swap[chunk1_start..chunk2_start].copy_from_slice(&c0);
    assert_eq!(
        open_vgdb1_container(&t_swap, local_mk, false).unwrap_err(),
        SealError::Corrupt
    );

    // Splice chunk 0 from another container with the SAME local_mk.
    let other = seal_vgdb1_container(params, local_mk, pt).expect("seal other");
    let mut t_splice = sealed.to_vec();
    t_splice[hlen..chunk1_start].copy_from_slice(&other[hlen..chunk1_start]);
    assert_eq!(
        open_vgdb1_container(&t_splice, local_mk, false).unwrap_err(),
        SealError::AuthenticationFailed
    );
}

#[test]
fn vgdb1_tamper_truncation_extension_swap_and_splice_rejected() {
    let db_id = *Id::now_v7().as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0x31; 32]);
    let wrong_mk = KeyBytes::new([0x32; 32]);
    let pt = sample_sqlite_payload(4096 * 2 + 29);

    for (suite, flags, kdf_policy, slot) in [
        (
            Vgdb1CipherSuite::XChaCha20Poly1305,
            0,
            Vgdb1KdfPolicy::Standard,
            make_standard_slot(&db_id, slot_id, &local_mk, "tamper-std"),
        ),
        (
            Vgdb1CipherSuite::Aes256CtrHmacSha256,
            VGDB1_FLAG_FIPS_MODE,
            Vgdb1KdfPolicy::Fips,
            make_fips_slot(&db_id, slot_id, &local_mk, "tamper-etm"),
        ),
        (
            Vgdb1CipherSuite::Aes256Gcm,
            VGDB1_FLAG_FIPS_MODE,
            Vgdb1KdfPolicy::Fips,
            make_fips_slot(&db_id, slot_id, &local_mk, "tamper-gcm"),
        ),
    ] {
        let params = Vgdb1SealParams {
            flags,
            cipher_suite: suite,
            kdf_policy,
            chunk_size: 4096,
            db_id,
            generation: 7,
            unlock_slots: vec![slot],
        };
        let sealed = seal_vgdb1_container(&params, &local_mk, &pt).expect("seal");
        let hdr = Vgdb1Header::decode_unverified(&sealed).expect("hdr");
        let hlen = usize::try_from(hdr.header_len).expect("hlen");

        assert_eq!(
            open_vgdb1_container(&sealed, &wrong_mk, false).unwrap_err(),
            SealError::AuthenticationFailed
        );
        assert_header_tamper_rejected(&sealed, hlen, &local_mk);
        assert_chunk_tamper_rejected(&sealed, hlen, suite, &params, &pt, &local_mk);
    }
}

#[test]
fn vgdb1_header_structural_bounds_rejected() {
    let db_id = *Id::now_v7().as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0x44; 32]);
    let fips_slot = make_fips_slot(&db_id, slot_id, &local_mk, "valid-slot");

    let params = Vgdb1SealParams {
        flags: VGDB1_FLAG_FIPS_MODE,
        cipher_suite: Vgdb1CipherSuite::Aes256CtrHmacSha256,
        kdf_policy: Vgdb1KdfPolicy::Fips,
        chunk_size: 4096,
        db_id,
        generation: 1,
        unlock_slots: vec![fips_slot],
    };
    let sealed = seal_vgdb1_container(&params, &local_mk, b"hello").expect("seal");

    let mut bad_res = sealed.clone();
    bad_res[19] = 1;
    assert_eq!(
        Vgdb1Header::decode_unverified(&bad_res).unwrap_err(),
        SealError::Corrupt
    );

    let mut zero_salt = sealed.clone();
    zero_salt[40..72].fill(0);
    assert_eq!(
        Vgdb1Header::decode_unverified(&zero_salt).unwrap_err(),
        SealError::Corrupt
    );

    let mut bad_dbid = sealed.clone();
    bad_dbid[24..40].fill(0);
    assert_eq!(
        Vgdb1Header::decode_unverified(&bad_dbid).unwrap_err(),
        SealError::Corrupt
    );

    let mut bad_cs = sealed.clone();
    bad_cs[20..24].copy_from_slice(&4097u32.to_be_bytes());
    assert_eq!(
        Vgdb1Header::decode_unverified(&bad_cs).unwrap_err(),
        SealError::Corrupt
    );

    let mut zero_gen = sealed.clone();
    zero_gen[72..80].fill(0);
    assert_eq!(
        Vgdb1Header::decode_unverified(&zero_gen).unwrap_err(),
        SealError::Corrupt
    );

    let mut huge_pt = sealed.clone();
    huge_pt[80..88].copy_from_slice(&(MAX_VGDB1_PLAINTEXT_BYTES + 1).to_be_bytes());
    assert_eq!(
        Vgdb1Header::decode_unverified(&huge_pt).unwrap_err(),
        SealError::Oversized
    );

    let mut small_hlen = sealed.clone();
    small_hlen[8..12].copy_from_slice(
        &u32::try_from(MIN_VGDB1_HEADER_BYTES - 1)
            .unwrap()
            .to_be_bytes(),
    );
    assert_eq!(
        Vgdb1Header::decode_unverified(&small_hlen).unwrap_err(),
        SealError::Corrupt
    );

    let mut big_hlen = sealed;
    big_hlen[8..12].copy_from_slice(
        &u32::try_from(MAX_VGDB1_HEADER_BYTES + 1)
            .unwrap()
            .to_be_bytes(),
    );
    assert_eq!(
        Vgdb1Header::decode_unverified(&big_hlen).unwrap_err(),
        SealError::Oversized
    );
}

#[test]
fn vgdb1_slot_label_duplicate_and_hint_ordering_guards() {
    assert!(validate_slot_label("primary").is_ok());
    assert!(validate_slot_label("").is_err());
    assert!(validate_slot_label(" padded ").is_err());
    assert!(validate_slot_label("bad\nlabel").is_err());
    assert!(validate_slot_label("bad\x7flabel").is_err());

    let db_id = *Id::now_v7().as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0x44; 32]);
    let fips_slot = make_fips_slot(&db_id, slot_id, &local_mk, "valid-slot");

    let dup_params = Vgdb1SealParams {
        flags: VGDB1_FLAG_FIPS_MODE,
        cipher_suite: Vgdb1CipherSuite::Aes256CtrHmacSha256,
        kdf_policy: Vgdb1KdfPolicy::Fips,
        chunk_size: 4096,
        db_id,
        generation: 1,
        unlock_slots: vec![fips_slot.clone(), fips_slot],
    };
    assert!(seal_vgdb1_container(&dup_params, &local_mk, b"hello").is_err());

    let manifest = FactorManifest {
        descriptors: vec![
            LocalFactorDescriptor::Fido2HmacSecret { salt: [0x21; 32] },
            LocalFactorDescriptor::OsKeyring { salt: [0x22; 32] },
        ],
    };
    let k1 = KeyBytes::new([0x31; 32]);
    let k2 = KeyBytes::new([0x32; 32]);
    let (m_bytes, w_bytes) = seal_local_mk_with_manifest_fips(
        &db_id,
        slot_id,
        1,
        &local_mk,
        &manifest,
        &[
            LocalFactorInput::Fido2HmacSecret(&k1),
            LocalFactorInput::OsKeyring(&k2),
        ],
    )
    .expect("seal multi-factor fips");
    let bad_hints_slot = Vgdb1UnlockSlot {
        slot_id,
        mk_epoch: 1,
        status: 1,
        slot_label: "multi".to_owned(),
        factor_manifest: m_bytes,
        wrapped_local_mk: w_bytes,
        factor_hints: vec![
            Vgdb1FactorHint {
                factor_idx: 1,
                factor_kind: LocalFactorKind::OsKeyring,
                hint_json: r#"{"service":"vg","account":"alice"}"#.to_owned(),
            },
            Vgdb1FactorHint {
                factor_idx: 0,
                factor_kind: LocalFactorKind::Fido2HmacSecret,
                hint_json: r#"{"rp_id":"vault.example.com","credential_id":"aabbccdd"}"#.to_owned(),
            },
        ],
    };
    let bad_hint_params = Vgdb1SealParams {
        flags: VGDB1_FLAG_FIPS_MODE,
        cipher_suite: Vgdb1CipherSuite::Aes256Gcm,
        kdf_policy: Vgdb1KdfPolicy::Fips,
        chunk_size: 4096,
        db_id,
        generation: 1,
        unlock_slots: vec![bad_hints_slot],
    };
    assert!(seal_vgdb1_container(&bad_hint_params, &local_mk, b"hello").is_err());
}

#[test]
fn fips_mode_enforced_on_vgdb1_container_and_slots() {
    let db_id = *Id::now_v7().as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0x77; 32]);
    let fips_slot = make_fips_slot(&db_id, slot_id, &local_mk, "fips-slot");
    let std_slot = make_standard_slot(&db_id, slot_id, &local_mk, "std-slot");

    let suite1_with_fips_flag = Vgdb1SealParams {
        flags: VGDB1_FLAG_FIPS_MODE,
        cipher_suite: Vgdb1CipherSuite::XChaCha20Poly1305,
        kdf_policy: Vgdb1KdfPolicy::Fips,
        chunk_size: 4096,
        db_id,
        generation: 1,
        unlock_slots: vec![fips_slot.clone()],
    };
    assert!(matches!(
        seal_vgdb1_container(&suite1_with_fips_flag, &local_mk, b"x").unwrap_err(),
        SealError::FipsDisallowed(_)
    ));

    let kdf0_with_fips_flag = Vgdb1SealParams {
        flags: VGDB1_FLAG_FIPS_MODE,
        cipher_suite: Vgdb1CipherSuite::Aes256CtrHmacSha256,
        kdf_policy: Vgdb1KdfPolicy::Standard,
        chunk_size: 4096,
        db_id,
        generation: 1,
        unlock_slots: vec![fips_slot],
    };
    assert!(matches!(
        seal_vgdb1_container(&kdf0_with_fips_flag, &local_mk, b"x").unwrap_err(),
        SealError::FipsDisallowed(_)
    ));

    let std_slot_under_fips_policy = Vgdb1SealParams {
        flags: 0,
        cipher_suite: Vgdb1CipherSuite::Aes256Gcm,
        kdf_policy: Vgdb1KdfPolicy::Fips,
        chunk_size: 4096,
        db_id,
        generation: 1,
        unlock_slots: vec![std_slot.clone()],
    };
    assert!(matches!(
        seal_vgdb1_container(&std_slot_under_fips_policy, &local_mk, b"x").unwrap_err(),
        SealError::FipsDisallowed(_)
    ));

    let std_container = seal_vgdb1_container(
        &Vgdb1SealParams {
            flags: 0,
            cipher_suite: Vgdb1CipherSuite::XChaCha20Poly1305,
            kdf_policy: Vgdb1KdfPolicy::Standard,
            chunk_size: 4096,
            db_id,
            generation: 1,
            unlock_slots: vec![std_slot],
        },
        &local_mk,
        b"std",
    )
    .expect("seal std");
    assert!(matches!(
        open_vgdb1_container(&std_container, &local_mk, true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));

    let mut forged_fips_policy = std_container;
    forged_fips_policy[17] = 1; // kdf_policy = Fips
    assert!(matches!(
        Vgdb1Header::decode_unverified(&forged_fips_policy).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
}

#[test]
fn fips_mode_unlock_pbkdf2_sha256_keyfile_and_manifest_gating() {
    let db_id = *Id::now_v7().as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0x77; 32]);
    let pwd = SecretBytes::from_slice(b"correct-horse-battery-staple-fips");
    let dir = canonical_tempdir().expect("tempdir");
    let kf_path = dir.path().join("fips-keyfile.bin");
    std::fs::write(&kf_path, [0x9Bu8; 64]).expect("write keyfile");
    let os_key = KeyBytes::new([0x88; 32]);

    let (m_fips, w_fips) = combine_factors_and_seal_local_mk_fips(
        &db_id,
        slot_id,
        1,
        &local_mk,
        &[
            LocalFactorInput::Password(&pwd),
            LocalFactorInput::KeyFilePath(&kf_path),
            LocalFactorInput::OsKeyring(&os_key),
        ],
        DEFAULT_FIPS_PBKDF2_ITERATIONS,
    )
    .expect("seal fips composite");

    let unlocked = unlock_local_mk(
        &db_id,
        slot_id,
        1,
        &m_fips,
        &w_fips,
        &[
            LocalFactorInput::Password(&pwd),
            LocalFactorInput::KeyFilePath(&kf_path),
            LocalFactorInput::OsKeyring(&os_key),
        ],
        &OpenLimits::fips(),
    )
    .expect("unlock fips composite");
    assert_eq!(unlocked.expose(), local_mk.expose());

    let wrong_pw = SecretBytes::from_slice(b"wrong-passphrase-value");
    assert_eq!(
        unlock_local_mk(
            &db_id,
            slot_id,
            1,
            &m_fips,
            &w_fips,
            &[
                LocalFactorInput::Password(&wrong_pw),
                LocalFactorInput::KeyFilePath(&kf_path),
                LocalFactorInput::OsKeyring(&os_key),
            ],
            &OpenLimits::fips(),
        )
        .unwrap_err(),
        SealError::AuthenticationFailed
    );

    let kf_bytes = SecretBytes::from_slice(&[0x9Bu8; 64]);
    let unlocked_bytes = unlock_local_mk(
        &db_id,
        slot_id,
        1,
        &m_fips,
        &w_fips,
        &[
            LocalFactorInput::Password(&pwd),
            LocalFactorInput::KeyFileBytes(&kf_bytes),
            LocalFactorInput::OsKeyring(&os_key),
        ],
        &OpenLimits::fips(),
    )
    .expect("unlock fips with KeyFileBytes");
    assert_eq!(unlocked_bytes.expose(), local_mk.expose());
}

#[test]
fn fips_mode_manifest_rejections_and_single_password_invariant() {
    let db_id = *Id::now_v7().as_bytes();
    let slot_id = Id::now_v7();
    let local_mk = KeyBytes::new([0x77; 32]);
    let pwd = SecretBytes::from_slice(b"correct-horse-battery-staple-fips");

    let yk = YubiKeyResponse::new([0x11; 20]);
    assert!(matches!(
        combine_factors_and_seal_local_mk_fips(
            &db_id,
            slot_id,
            1,
            &local_mk,
            &[LocalFactorInput::YubiKeyResponse(&yk)],
            DEFAULT_FIPS_PBKDF2_ITERATIONS,
        )
        .unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(matches!(
        combine_factors_and_seal_local_mk_fips(
            &db_id,
            slot_id,
            1,
            &local_mk,
            &[LocalFactorInput::Password(&pwd)],
            310_000,
        )
        .unwrap_err(),
        SealError::FipsDisallowed(_)
    ));

    let mixed_pw = FactorManifest {
        descriptors: vec![
            LocalFactorDescriptor::Password {
                mem_kib: 19_456,
                time: 1,
                parallelism: 1,
                salt: [0x11; 32],
            },
            LocalFactorDescriptor::PasswordPbkdf2 {
                iterations: 600_000,
                salt: [0x22; 32],
            },
        ],
    };
    assert_eq!(mixed_pw.encode().unwrap_err(), SealError::InvalidInput);

    for non_fips_desc in [
        LocalFactorDescriptor::Password {
            mem_kib: 19_456,
            time: 1,
            parallelism: 1,
            salt: [0x11; 32],
        },
        LocalFactorDescriptor::KeyFile { salt: [0x22; 32] },
        LocalFactorDescriptor::YubiKeyChallenge {
            slot: 1,
            challenge: [0x33; 32],
        },
        LocalFactorDescriptor::PasswordPbkdf2 {
            iterations: 310_000,
            salt: [0x44; 32],
        },
    ] {
        let m = FactorManifest {
            descriptors: vec![non_fips_desc],
        };
        let encoded = m.encode().expect("standard encode");
        assert!(matches!(
            FactorManifest::decode(&encoded, &OpenLimits::fips()).unwrap_err(),
            SealError::FipsDisallowed(_)
        ));
    }
}

#[test]
fn fips_mode_open_limits_tightening() {
    let tightened_to_fips = OpenLimits::standard().with_tightened(
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(true),
    );
    assert!(tightened_to_fips.fips_only());
    assert_eq!(tightened_to_fips.min_pbkdf2_sha256_iterations(), 600_000);
    assert_eq!(tightened_to_fips.min_pbkdf2_sha512_iterations(), 600_000);

    let cannot_relax = tightened_to_fips.with_tightened(
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(false),
    );
    assert!(cannot_relax.fips_only());
    assert!(OpenLimits::for_attachment_fips().fips_only());
    assert!(OpenLimits::for_outer_attachment_fips().fips_only());
    assert!(OpenLimits::for_outer_fips().fips_only());
}

#[test]
fn fips_mode_vg01_roundtrips() {
    let pwd = SecretBytes::from_slice(b"correct-horse-battery-staple-fips");
    let local_mk = KeyBytes::new([0x77; 32]);
    let dek = KeyBytes::new([0x51; 32]);

    let aad = ContextAad::secret_version(
        Id::now_v7(),
        Id::now_v7(),
        VaultSecretKind::Secret,
        Id::now_v7(),
        Id::now_v7(),
        1,
        Id::now_v7(),
        1,
    )
    .expect("aad");

    let sealed_sym_fips = VgEnvelope::seal(
        &SealConfig::symmetric_fips(),
        KeyMaterial::Symmetric(&dek),
        &HeaderExt::default(),
        &aad,
        b"fips-secret",
    )
    .expect("seal symmetric_fips");
    assert_eq!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::fips(),
            &aad,
            &sealed_sym_fips,
        )
        .expect("open symmetric_fips")
        .1
        .expose(),
        b"fips-secret"
    );

    let sealed_pwd_fips = VgEnvelope::seal(
        &SealConfig::passphrase_fips(),
        KeyMaterial::Passphrase(&pwd),
        &HeaderExt::default(),
        &aad,
        b"fips-pw-secret",
    )
    .expect("seal passphrase_fips");
    assert_eq!(
        VgEnvelope::open(
            KeyMaterial::Passphrase(&pwd),
            KeyKind::Passphrase,
            &OpenLimits::fips(),
            &aad,
            &sealed_pwd_fips,
        )
        .expect("open passphrase_fips")
        .1
        .expose(),
        b"fips-pw-secret"
    );

    let att_fips = VgEnvelope::seal(
        &SealConfig::attachment_fips(),
        KeyMaterial::Symmetric(&dek),
        &HeaderExt::default(),
        &aad,
        b"fips-attachment",
    )
    .expect("seal attachment_fips");
    let outer_att_fips = VgEnvelope::seal_outer_envelope(
        &SealConfig::outer_attachment_fips(),
        &local_mk,
        &HeaderExt::default(),
        &aad,
        &att_fips,
    )
    .expect("seal outer_attachment_fips");
    assert_eq!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&local_mk),
            KeyKind::SymmetricKey,
            &OpenLimits::for_outer_attachment_fips(),
            &aad,
            &outer_att_fips,
        )
        .expect("open outer_attachment_fips")
        .1
        .expose(),
        att_fips.as_slice()
    );
}

#[test]
fn fips_mode_vg01_otp_and_breach_rejections() {
    let pwd = SecretBytes::from_slice(b"correct-horse-battery-staple-fips");
    let local_mk = KeyBytes::new([0x77; 32]);
    let dek = KeyBytes::new([0x51; 32]);
    let aad = ContextAad::secret_version(
        Id::now_v7(),
        Id::now_v7(),
        VaultSecretKind::Secret,
        Id::now_v7(),
        Id::now_v7(),
        1,
        Id::now_v7(),
        1,
    )
    .expect("aad");

    let bad_configs = [
        (
            SealConfig {
                fips_only: true,
                ..SealConfig::symmetric_default()
            },
            KeyMaterial::Symmetric(&dek),
        ),
        (
            SealConfig {
                fips_only: true,
                ..SealConfig::passphrase_default()
            },
            KeyMaterial::Passphrase(&pwd),
        ),
        (
            SealConfig {
                fips_only: true,
                ..SealConfig::x25519_default()
            },
            KeyMaterial::X25519RecipientPub(&[0x42; 32]),
        ),
        (
            SealConfig {
                cipher: CipherId::Aes256Gcm,
                kdf: WriteKdfConfig::Pbkdf2Hmac {
                    hash: Pbkdf2Hash::Sha256,
                    iterations: 310_000,
                    salt_len: 32,
                },
                ..SealConfig::passphrase_fips()
            },
            KeyMaterial::Passphrase(&pwd),
        ),
    ];
    for (cfg, km) in bad_configs {
        assert!(matches!(
            VgEnvelope::seal(&cfg, km, &HeaderExt::default(), &aad, b"x").unwrap_err(),
            SealError::FipsDisallowed(_)
        ));
    }

    let non_fips_sym = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&dek),
        &HeaderExt::default(),
        &aad,
        b"xchacha",
    )
    .expect("seal std sym");
    assert!(matches!(
        parse_header(&non_fips_sym, KeyKind::SymmetricKey, &OpenLimits::fips()).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(matches!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::fips(),
            &aad,
            &non_fips_sym,
        )
        .unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(matches!(
        VgEnvelope::seal_outer_envelope(
            &SealConfig::outer_fips(),
            &local_mk,
            &HeaderExt::default(),
            &aad,
            &non_fips_sym,
        )
        .unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
}

#[test]
fn fips_mode_otp_and_breach_rejections() {
    let pwd = SecretBytes::from_slice(b"correct-horse-battery-staple-fips");

    // OTP & breach FIPS gating.
    assert!(matches!(
        validate_otp_fips(OtpAlgorithm::Sha1, true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(validate_otp_fips(OtpAlgorithm::Sha256, true).is_ok());
    assert!(matches!(
        validate_totp_alg_fips(TotpAlg::Sha1, true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(validate_totp_alg_fips(TotpAlg::Sha512, true).is_ok());

    assert!(matches!(
        OtpAuthUri::parse_with_fips(
            "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            true
        )
        .unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(matches!(
        OtpAuthUri::parse_with_fips(
            "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA1",
            true
        )
        .unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(
        OtpAuthUri::parse_with_fips(
            "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA256",
            true
        )
        .is_ok()
    );

    let otp_secret = SecretBytes::from_slice(b"12345678901234567890");
    assert!(matches!(
        compute_hotp_fips(OtpAlgorithm::Sha1, &otp_secret, 1, 6, true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(matches!(
        compute_totp_fips(OtpAlgorithm::Sha1, &otp_secret, 59, 30, 6, true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(compute_totp_fips(OtpAlgorithm::Sha256, &otp_secret, 59, 30, 6, true).is_ok());

    assert!(matches!(
        ensure_breach_check_allowed(true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(ensure_breach_check_allowed(false).is_ok());
    assert!(matches!(
        sha1_prefix_and_suffix_fips(&pwd, true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    let dir = canonical_tempdir().expect("tempdir");
    let dummy_list = dir.path().join("empty-hashlist.txt");
    std::fs::write(&dummy_list, b"").expect("write dummy");
    assert!(matches!(
        check_password_offline_fips(&pwd, &dummy_list, true).unwrap_err(),
        SealError::FipsDisallowed(_)
    ));
    assert!(check_password_offline_fips(&pwd, &dummy_list, false).is_ok());
}

#[test]
fn fips_unlock_deterministic_kat() {
    let db_id: [u8; 16] = [
        0x01, 0x90, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];
    let slot_id = Id::from_bytes([
        0x01, 0x90, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
    ]);
    let local_mk = KeyBytes::new([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ]);
    let pwd = SecretBytes::from_slice(b"kat-fips-passphrase-vector");
    let kf_bytes = SecretBytes::from_slice(b"kat-fips-keyfile-material-32-byte-min!!");

    let manifest = FactorManifest {
        descriptors: vec![
            LocalFactorDescriptor::PasswordPbkdf2 {
                iterations: DEFAULT_FIPS_PBKDF2_ITERATIONS,
                salt: [0x11u8; 32],
            },
            LocalFactorDescriptor::KeyFileSha256 { salt: [0x22u8; 32] },
        ],
    };
    let (manifest_bytes, wrapped_mk) = seal_local_mk_with_manifest_fips(
        &db_id,
        slot_id,
        1,
        &local_mk,
        &manifest,
        &[
            LocalFactorInput::Password(&pwd),
            LocalFactorInput::KeyFileBytes(&kf_bytes),
        ],
    )
    .expect("seal kat fips manifest");

    let mut expected_manifest = Vec::with_capacity(76);
    expected_manifest.extend_from_slice(&[1, 2, 1, 37, 1, 0xC0, 0x27, 0x09, 0x00]);
    expected_manifest.extend_from_slice(&[0x11u8; 32]);
    expected_manifest.extend_from_slice(&[2, 33, 2]);
    expected_manifest.extend_from_slice(&[0x22u8; 32]);
    assert_eq!(manifest_bytes, expected_manifest);

    let unwrapped = unlock_local_mk(
        &db_id,
        slot_id,
        1,
        &manifest_bytes,
        &wrapped_mk,
        &[
            LocalFactorInput::Password(&pwd),
            LocalFactorInput::KeyFileBytes(&kf_bytes),
        ],
        &OpenLimits::fips(),
    )
    .expect("unlock kat fips manifest");
    assert_eq!(unwrapped.expose(), local_mk.expose());
}

#[test]
fn vgdb1_suite2_deterministic_kat() {
    let db_id: [u8; 16] = [
        0x01, 0x90, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];
    let slot_id = Id::from_bytes([
        0x01, 0x90, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
    ]);
    let local_mk = KeyBytes::new([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ]);
    let file_salt = [0xA5u8; 32];

    let manifest = FactorManifest {
        descriptors: vec![
            LocalFactorDescriptor::PasswordPbkdf2 {
                iterations: DEFAULT_FIPS_PBKDF2_ITERATIONS,
                salt: [0x11u8; 32],
            },
            LocalFactorDescriptor::KeyFileSha256 { salt: [0x22u8; 32] },
        ],
    };
    let manifest_bytes = manifest.encode().expect("encode kat manifest");

    // Fixed canonical VG01 symmetric Aes256Gcm envelope structure (135B) for deterministic header KAT.
    let mut det_wrapped = Vec::with_capacity(135);
    det_wrapped.extend_from_slice(b"VG01");
    det_wrapped.extend_from_slice(&1u16.to_le_bytes());
    det_wrapped.push(CipherId::Aes256Gcm as u8);
    det_wrapped.push(0); // HkdfSha256
    det_wrapped.extend_from_slice(&33u16.to_le_bytes());
    det_wrapped.extend_from_slice(&28u16.to_le_bytes());
    det_wrapped.push(32);
    det_wrapped.extend_from_slice(&[0x33u8; 32]);
    det_wrapped.extend_from_slice(&0x8002u16.to_le_bytes());
    det_wrapped.extend_from_slice(&4u16.to_le_bytes());
    det_wrapped.extend_from_slice(&1u32.to_le_bytes());
    det_wrapped.extend_from_slice(&0x8003u16.to_le_bytes());
    det_wrapped.extend_from_slice(&16u16.to_le_bytes());
    det_wrapped.extend_from_slice(slot_id.as_bytes());
    det_wrapped.extend_from_slice(&[0x44u8; 12]);
    det_wrapped.extend_from_slice(&[0x55u8; 34]);
    det_wrapped.extend_from_slice(&[0x66u8; 16]);

    let params = Vgdb1SealParams {
        flags: VGDB1_FLAG_FIPS_MODE,
        cipher_suite: Vgdb1CipherSuite::Aes256CtrHmacSha256,
        kdf_policy: Vgdb1KdfPolicy::Fips,
        chunk_size: 4096,
        db_id,
        generation: 1,
        unlock_slots: vec![Vgdb1UnlockSlot {
            slot_id,
            mk_epoch: 1,
            status: 1,
            slot_label: "kat-slot".to_owned(),
            factor_manifest: manifest_bytes,
            wrapped_local_mk: det_wrapped,
            factor_hints: Vec::new(),
        }],
    };
    let pt = b"SQLite format 3\0KAT-PAYLOAD-0001";
    let container =
        seal_vgdb1_container_with_salt(&params, &local_mk, pt, file_salt).expect("seal kat");
    let hdr = Vgdb1Header::decode_unverified(&container).expect("decode kat");
    let hlen = usize::try_from(hdr.header_len).expect("hlen");

    let expected_header_mac: [u8; 32] = [
        0x91, 0x5f, 0x58, 0x90, 0x93, 0xd0, 0x92, 0xda, 0x36, 0x70, 0x06, 0x92, 0x6e, 0x26, 0x48,
        0xfd, 0x44, 0x40, 0xf1, 0x40, 0x7c, 0x6a, 0x21, 0xb9, 0x86, 0x4b, 0x6a, 0x38, 0x17, 0xeb,
        0x6e, 0x60,
    ];
    let expected_iv: [u8; 16] = [
        0x90, 0x3d, 0x34, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    let expected_ct: [u8; 32] = [
        0xa5, 0xfb, 0x56, 0x5c, 0xae, 0x41, 0x52, 0x4a, 0x6b, 0xcb, 0x65, 0x93, 0x26, 0xa5, 0x0d,
        0x9c, 0xab, 0x02, 0xb2, 0x24, 0x14, 0xd3, 0xf6, 0x1b, 0x13, 0x62, 0x11, 0x80, 0x79, 0x2b,
        0xa4, 0xd7,
    ];
    let expected_tag: [u8; 32] = [
        0x68, 0x10, 0xc7, 0xcb, 0x2e, 0x4f, 0x72, 0xe8, 0xa5, 0x81, 0x73, 0x4e, 0xc1, 0x79, 0x44,
        0x39, 0xb3, 0xe7, 0x1f, 0xc5, 0x3b, 0xfc, 0xcf, 0xac, 0x1e, 0xe0, 0xb6, 0x02, 0xde, 0x21,
        0x0a, 0xe5,
    ];

    assert_eq!(hdr.header_mac, expected_header_mac);
    assert_eq!(&container[hlen + 13..hlen + 29], &expected_iv);
    assert_eq!(&container[hlen + 29..hlen + 29 + pt.len()], &expected_ct);
    assert_eq!(
        &container[hlen + 29 + pt.len()..hlen + 29 + pt.len() + 32],
        &expected_tag
    );

    let (_, opened) = open_vgdb1_container(&container, &local_mk, true).expect("open kat");
    assert_eq!(opened.as_slice(), pt);
}

// On macOS, /var is a system symlink; keep the TempDir alive while using its real root.
fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir()
    }
}
