//! Cryptographic contract and vector tests for `vaelguard-seal`.

use std::fmt::Write as _;

use vaelguard_core::{
    Id, KeyBytes, Payload, PayloadCodec, PrincipalKind, SecretBody, SecretBytes, SlotLayer,
    VaultSecretKind,
};
use vaelguard_seal::{
    CipherId, ContextAad, FactorManifest, HeaderExt, KeyKind, KeyMaterial, LocalFactorDescriptor,
    LocalFactorInput, LocalPasswordParams, MAX_ATTACHMENT_ENVELOPE_BYTES, MAX_DECODED_INNER_BYTES,
    OpenLimits, OtpAlgorithm, OtpAuthUri, OtpKind, PassphraseGenConfig, PasswordGenConfig,
    Pbkdf2Hash, SealConfig, SealError, VgEnvelope, WORDLIST, WriteKdfConfig, YubiKeyResponse,
    check_password_offline, combine_factors_and_seal_local_mk, compute_hotp, compute_totp,
    generate_passphrase, generate_password, parse_hibp_range_response, seal_local_mk_with_manifest,
    sha1_prefix_and_suffix, unlock_local_mk, yubikey_domain_challenge,
};
use x25519_dalek::{PublicKey, StaticSecret};

const SENTINEL: &str = "VAELGUARD_SEAL_SENTINEL_998877";

#[test]
fn symmetric_config_switch_still_opens_historical_blobs() {
    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let iid = Id::now_v7();
    let ver_id = Id::now_v7();
    let dek_id = Id::now_v7();
    let dek = KeyBytes::new([0x42; 32]);
    let aad =
        ContextAad::secret_version(tid, vid, VaultSecretKind::Secret, iid, ver_id, 1, dek_id, 1)
            .expect("aad");
    let ext = HeaderExt {
        dek_epoch: Some(1),
        dek_id: Some(dek_id),
        ..HeaderExt::default()
    };

    let cfg_xchacha = SealConfig::symmetric_default();
    let env_v1 = VgEnvelope::seal(
        &cfg_xchacha,
        KeyMaterial::Symmetric(&dek),
        &ext,
        &aad,
        b"v1-secret",
    )
    .expect("seal xchacha");

    let mut cfg_aes = SealConfig::symmetric_default();
    cfg_aes.cipher = CipherId::Aes256Gcm;
    let env_v2 = VgEnvelope::seal(
        &cfg_aes,
        KeyMaterial::Symmetric(&dek),
        &ext,
        &aad,
        b"v2-secret",
    )
    .expect("seal aes");

    let (h1, p1) = VgEnvelope::open(
        KeyMaterial::Symmetric(&dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_inner(),
        &aad,
        &env_v1,
    )
    .expect("open xchacha after config switch");
    assert_eq!(h1.cipher_id, CipherId::XChaCha20Poly1305);
    assert_eq!(p1.expose(), b"v1-secret");

    let (h2, p2) = VgEnvelope::open(
        KeyMaterial::Symmetric(&dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_inner(),
        &aad,
        &env_v2,
    )
    .expect("open aes");
    assert_eq!(h2.cipher_id, CipherId::Aes256Gcm);
    assert_eq!(p2.expose(), b"v2-secret");
}

#[test]
fn passphrase_kdf_switch_argon2id_and_pbkdf2_both_open_via_header() {
    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let dek_id = Id::now_v7();
    let slot_id = Id::now_v7();
    let pwd = SecretBytes::from_slice(SENTINEL.as_bytes());
    let slot_aad = ContextAad::key_slot(
        tid,
        vid,
        SlotLayer::VaultDek,
        slot_id,
        dek_id,
        1,
        PrincipalKind::Recovery,
        tid,
        None,
    )
    .expect("slot aad");
    let slot_ext = HeaderExt {
        dek_epoch: Some(1),
        slot_id: Some(slot_id),
        dek_id: Some(dek_id),
        ..HeaderExt::default()
    };

    let cfg_argon = SealConfig {
        cipher: CipherId::XChaCha20Poly1305,
        kdf: WriteKdfConfig::Argon2id {
            mem_kib: 19_456,
            time: 1,
            parallelism: 1,
            salt_len: 16,
        },
        max_plaintext_len: MAX_DECODED_INNER_BYTES,
        max_envelope_bytes: vaelguard_seal::MAX_ENVELOPE_BYTES,
        fips_only: false,
    };
    let blob_argon = VgEnvelope::seal(
        &cfg_argon,
        KeyMaterial::Passphrase(&pwd),
        &slot_ext,
        &slot_aad,
        b"dek-material",
    )
    .expect("seal argon2");

    let cfg_pbkdf2 = SealConfig {
        cipher: CipherId::Aes256Gcm,
        kdf: WriteKdfConfig::Pbkdf2Hmac {
            hash: Pbkdf2Hash::Sha256,
            iterations: 310_000,
            salt_len: 16,
        },
        max_plaintext_len: MAX_DECODED_INNER_BYTES,
        max_envelope_bytes: vaelguard_seal::MAX_ENVELOPE_BYTES,
        fips_only: false,
    };
    let blob_pbkdf2 = VgEnvelope::seal(
        &cfg_pbkdf2,
        KeyMaterial::Passphrase(&pwd),
        &slot_ext,
        &slot_aad,
        b"dek-material",
    )
    .expect("seal pbkdf2");

    let (_, o1) = VgEnvelope::open(
        KeyMaterial::Passphrase(&pwd),
        KeyKind::Passphrase,
        &OpenLimits::for_inner(),
        &slot_aad,
        &blob_argon,
    )
    .expect("open argon2");
    assert_eq!(o1.expose(), b"dek-material");

    let (_, o2) = VgEnvelope::open(
        KeyMaterial::Passphrase(&pwd),
        KeyKind::Passphrase,
        &OpenLimits::for_inner(),
        &slot_aad,
        &blob_pbkdf2,
    )
    .expect("open pbkdf2");
    assert_eq!(o2.expose(), b"dek-material");
}

#[test]
fn double_layer_client_e2ee_and_aad_binding() {
    let (tid, vid, iid, ver_id) = (Id::now_v7(), Id::now_v7(), Id::now_v7(), Id::now_v7());
    let (inner_dek_id, outer_dek_id) = (Id::now_v7(), Id::now_v7());
    let inner_dek = KeyBytes::new([0x11; 32]);
    let outer_dek = KeyBytes::new([0x22; 32]);

    let payload = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
        SecretBytes::from_slice(SENTINEL.as_bytes()),
    )))
    .expect("encode payload");

    let inner_aad = ContextAad::secret_version(
        tid,
        vid,
        VaultSecretKind::Secret,
        iid,
        ver_id,
        1,
        inner_dek_id,
        1,
    )
    .expect("inner aad");
    let inner_ext = HeaderExt {
        dek_epoch: Some(1),
        dek_id: Some(inner_dek_id),
        ..HeaderExt::default()
    };
    let inner_env = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&inner_dek),
        &inner_ext,
        &inner_aad,
        payload.expose(),
    )
    .expect("seal inner");

    let outer_aad = ContextAad::outer_secret_version(
        tid,
        vid,
        VaultSecretKind::Secret,
        iid,
        ver_id,
        1,
        outer_dek_id,
        1,
        inner_dek_id,
        1,
    )
    .expect("outer aad");
    let outer_ext = HeaderExt {
        dek_epoch: Some(1),
        dek_id: Some(outer_dek_id),
        ..HeaderExt::default()
    };
    let outer_env = VgEnvelope::seal(
        &SealConfig::outer_default(),
        KeyMaterial::Symmetric(&outer_dek),
        &outer_ext,
        &outer_aad,
        &inner_env,
    )
    .expect("seal outer");

    let (_, unwrapped_inner) = VgEnvelope::open(
        KeyMaterial::Symmetric(&outer_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_outer(),
        &outer_aad,
        &outer_env,
    )
    .expect("open outer");
    assert_eq!(unwrapped_inner.expose(), inner_env.as_slice());

    let (_, plaintext) = VgEnvelope::open(
        KeyMaterial::Symmetric(&inner_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_inner(),
        &inner_aad,
        unwrapped_inner.expose(),
    )
    .expect("open inner");
    assert_eq!(plaintext.expose(), payload.expose());

    let swapped_outer_aad = ContextAad::outer_secret_version(
        tid,
        vid,
        VaultSecretKind::Secret,
        iid,
        ver_id,
        2,
        outer_dek_id,
        1,
        inner_dek_id,
        1,
    )
    .expect("swapped aad");
    assert_eq!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&outer_dek),
            KeyKind::SymmetricKey,
            &OpenLimits::for_outer(),
            &swapped_outer_aad,
            &outer_env,
        )
        .unwrap_err(),
        SealError::AuthenticationFailed
    );
}

#[test]
fn x25519_slots_and_pre_kdf_security_gates() {
    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let slot_id = Id::now_v7();
    let dek_id = Id::now_v7();
    let rkey_id = Id::now_v7();

    let recipient_sk_raw = KeyBytes::new([0x77; 32]);
    let recipient_pub = PublicKey::from(&StaticSecret::from(*recipient_sk_raw.expose())).to_bytes();
    let slot_aad = ContextAad::key_slot(
        tid,
        vid,
        SlotLayer::VaultDek,
        slot_id,
        dek_id,
        1,
        PrincipalKind::User,
        tid,
        Some(rkey_id),
    )
    .expect("aad");
    let ext = HeaderExt {
        key_hint: Some("primary-device".to_owned()),
        dek_epoch: Some(1),
        slot_id: Some(slot_id),
        dek_id: Some(dek_id),
        recipient_key_id: Some(rkey_id),
        unknown_non_critical: vec![(0x0042, vec![1, 2, 3])],
        ..HeaderExt::default()
    };

    let wrapped = VgEnvelope::seal(
        &SealConfig::x25519_default(),
        KeyMaterial::X25519RecipientPub(&recipient_pub),
        &ext,
        &slot_aad,
        b"32-byte-vault-dek-payload-here!!",
    )
    .expect("seal x25519");

    assert_eq!(
        VgEnvelope::parse_header(&wrapped, KeyKind::SymmetricKey, &OpenLimits::for_inner())
            .unwrap_err(),
        SealError::WrongKeyKind
    );

    let (hdr, opened) = VgEnvelope::open(
        KeyMaterial::X25519RecipientSk(&recipient_sk_raw),
        KeyKind::X25519,
        &OpenLimits::for_inner(),
        &slot_aad,
        &wrapped,
    )
    .expect("open x25519");
    assert_eq!(opened.expose(), b"32-byte-vault-dek-payload-here!!");
    assert_eq!(
        hdr.encode_header_prefix().expect("re-encode"),
        wrapped[..hdr.nonce_end]
    );
    assert!(
        hdr.header_ext
            .validate_key_slot(slot_id, dek_id, 1, PrincipalKind::User, Some(rkey_id))
            .is_ok()
    );

    assert_eq!(
        VgEnvelope::seal(
            &SealConfig::x25519_default(),
            KeyMaterial::X25519RecipientPub(&[0u8; 32]),
            &ext,
            &slot_aad,
            b"abc",
        )
        .unwrap_err(),
        SealError::Corrupt
    );

    let mut forged = wrapped.clone();
    forged[12..44].fill(0);
    assert_eq!(
        VgEnvelope::open(
            KeyMaterial::X25519RecipientSk(&recipient_sk_raw),
            KeyKind::X25519,
            &OpenLimits::for_inner(),
            &slot_aad,
            &forged,
        )
        .unwrap_err(),
        SealError::Corrupt
    );

    let mut bad_tlv = wrapped;
    let idx = bad_tlv
        .windows(2)
        .position(|w| w == [0x42, 0x00])
        .expect("find tag");
    bad_tlv[idx + 1] = 0x80;
    assert_eq!(
        VgEnvelope::parse_header(&bad_tlv, KeyKind::X25519, &OpenLimits::for_inner()).unwrap_err(),
        SealError::UnsupportedHeaderExtension
    );
}

#[test]
fn composite_local_unlock_single_factor() {
    let mk = KeyBytes::new([0x99; 32]);
    let pwd = SecretBytes::from_slice(SENTINEL.as_bytes());
    let fast_params = LocalPasswordParams {
        mem_kib: 19_456,
        time: 1,
        parallelism: 1,
    };
    let db_id = [0xA1u8; 16];

    let slot_single = Id::now_v7();
    let (m_single, w_single) = combine_factors_and_seal_local_mk(
        &db_id,
        slot_single,
        1,
        &mk,
        &[LocalFactorInput::Password(&pwd)],
        fast_params,
        CipherId::XChaCha20Poly1305,
    )
    .expect("seal single password");

    let unlocked = unlock_local_mk(
        &db_id,
        slot_single,
        1,
        &m_single,
        &w_single,
        &[LocalFactorInput::Password(&pwd)],
        &OpenLimits::for_inner(),
    )
    .expect("unlock single password");
    assert_eq!(unlocked.expose(), mk.expose());

    // Wrong db_id must fail authentication.
    let wrong_db_id = [0xA2u8; 16];
    assert_eq!(
        unlock_local_mk(
            &wrong_db_id,
            slot_single,
            1,
            &m_single,
            &w_single,
            &[LocalFactorInput::Password(&pwd)],
            &OpenLimits::for_inner(),
        )
        .unwrap_err(),
        SealError::AuthenticationFailed
    );

    let wrong_pwd = SecretBytes::from_slice(b"wrong-password");
    assert_eq!(
        unlock_local_mk(
            &db_id,
            slot_single,
            1,
            &m_single,
            &w_single,
            &[LocalFactorInput::Password(&wrong_pwd)],
            &OpenLimits::for_inner(),
        )
        .unwrap_err(),
        SealError::AuthenticationFailed
    );
}

#[test]
fn composite_local_unlock_multi_factor_and_combiner() {
    let mk = KeyBytes::new([0x99; 32]);
    let pwd = SecretBytes::from_slice(SENTINEL.as_bytes());
    let fast_params = LocalPasswordParams {
        mem_kib: 19_456,
        time: 1,
        parallelism: 1,
    };

    let dir = canonical_tempdir().expect("tempdir");
    let mut keyfile = tempfile::NamedTempFile::new_in(dir.path()).expect("keyfile");
    std::io::Write::write_all(&mut keyfile, &vec![0x5Au8; 10_000]).expect("write keyfile");
    let fido = KeyBytes::new([0x31; 32]);
    let recovery = KeyBytes::new([0x32; 32]);
    let db_id = [0xB1u8; 16];

    let slot_multi = Id::now_v7();
    let (m_multi, w_multi) = combine_factors_and_seal_local_mk(
        &db_id,
        slot_multi,
        1,
        &mk,
        &[
            LocalFactorInput::Password(&pwd),
            LocalFactorInput::KeyFilePath(keyfile.path()),
            LocalFactorInput::Fido2HmacSecret(&fido),
            LocalFactorInput::Recovery(&recovery),
        ],
        fast_params,
        CipherId::Aes256Gcm,
    )
    .expect("seal 4-factor");

    let unlocked_multi = unlock_local_mk(
        &db_id,
        slot_multi,
        1,
        &m_multi,
        &w_multi,
        &[
            LocalFactorInput::Password(&pwd),
            LocalFactorInput::KeyFilePath(keyfile.path()),
            LocalFactorInput::Fido2HmacSecret(&fido),
            LocalFactorInput::Recovery(&recovery),
        ],
        &OpenLimits::for_inner(),
    )
    .expect("unlock 4-factor");
    assert_eq!(unlocked_multi.expose(), mk.expose());

    assert_eq!(
        unlock_local_mk(
            &db_id,
            slot_multi,
            1,
            &m_multi,
            &w_multi,
            &[
                LocalFactorInput::Password(&pwd),
                LocalFactorInput::KeyFilePath(keyfile.path()),
                LocalFactorInput::Fido2HmacSecret(&fido),
            ],
            &OpenLimits::for_inner(),
        )
        .unwrap_err(),
        SealError::InvalidInput
    );

    let wrong_fido = KeyBytes::new([0x39; 32]);
    assert_eq!(
        unlock_local_mk(
            &db_id,
            slot_multi,
            1,
            &m_multi,
            &w_multi,
            &[
                LocalFactorInput::Password(&pwd),
                LocalFactorInput::KeyFilePath(keyfile.path()),
                LocalFactorInput::Fido2HmacSecret(&wrong_fido),
                LocalFactorInput::Recovery(&recovery),
            ],
            &OpenLimits::for_inner(),
        )
        .unwrap_err(),
        SealError::AuthenticationFailed
    );
}

#[test]
fn security_hardening_limits_outer_validation_and_local_unlock_guards() {
    // OpenLimits::with_tightened cannot weaken floors or raise ceilings.
    let base = OpenLimits::standard();
    let tightened = base.with_tightened(
        Some(usize::MAX),
        Some(1024),
        Some(100),
        Some(500_000),
        Some(0),
        Some(32),
        Some(64),
        Some(false),
        None,
    );
    assert_eq!(tightened.max_total_len(), base.max_total_len());
    assert_eq!(tightened.max_decoded_len(), 1024);
    assert_eq!(tightened.min_argon2_mem_kib(), base.min_argon2_mem_kib());
    assert_eq!(tightened.max_argon2_mem_kib(), base.max_argon2_mem_kib());
    assert_eq!(tightened.min_argon2_time(), base.min_argon2_time());
    assert_eq!(tightened.max_argon2_time(), base.max_argon2_time());
    assert_eq!(
        tightened.max_argon2_parallelism(),
        base.max_argon2_parallelism()
    );
    assert!(!tightened.allow_pbkdf2());

    // HeaderExt::validate_key_slot kek_id rules.
    let slot_id = Id::now_v7();
    let dek_id = Id::now_v7();
    let rkey_id = Id::now_v7();
    let ext_no_kek = HeaderExt {
        slot_id: Some(slot_id),
        dek_id: Some(dek_id),
        dek_epoch: Some(1),
        ..HeaderExt::default()
    };
    assert_eq!(
        ext_no_kek.validate_key_slot(slot_id, dek_id, 1, PrincipalKind::LocalMk, None),
        Err(SealError::Corrupt)
    );
    assert_eq!(
        ext_no_kek.validate_key_slot(slot_id, dek_id, 1, PrincipalKind::ServerKek, None),
        Err(SealError::Corrupt)
    );
    let ext_with_kek = HeaderExt {
        kek_id: Some("kek-v1".to_owned()),
        recipient_key_id: Some(rkey_id),
        ..ext_no_kek
    };
    assert_eq!(
        ext_with_kek.validate_key_slot(slot_id, dek_id, 1, PrincipalKind::User, Some(rkey_id)),
        Err(SealError::Corrupt)
    );

    // seal_outer_envelope rejects non-VG01 bytes.
    let outer_key = KeyBytes::new([0x22; 32]);
    let aad = ContextAad::secret_version(
        Id::now_v7(),
        Id::now_v7(),
        VaultSecretKind::Secret,
        Id::now_v7(),
        Id::now_v7(),
        1,
        dek_id,
        1,
    )
    .expect("aad");
    assert!(
        VgEnvelope::seal_outer_envelope(
            &SealConfig::outer_default(),
            &outer_key,
            &HeaderExt::default(),
            &aad,
            b"not-a-vg01-envelope",
        )
        .is_err()
    );

    // KeyMaterial / KeyKind mismatch rejected before parse_header.
    let sym = KeyBytes::new([0x11; 32]);
    assert_eq!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&sym),
            KeyKind::Passphrase,
            &OpenLimits::standard(),
            &aad,
            b"short",
        )
        .unwrap_err(),
        SealError::InvalidConfig
    );
}

#[test]
fn local_unlock_input_validation_guards() {
    let slot_id = Id::now_v7();
    let db_id = [0xC1u8; 16];
    let mk = KeyBytes::new([0x88; 32]);
    let fast = LocalPasswordParams {
        mem_kib: 19_456,
        time: 1,
        parallelism: 1,
    };
    let short_pw = SecretBytes::from_slice(b"too-short");
    assert_eq!(
        combine_factors_and_seal_local_mk(
            &db_id,
            slot_id,
            1,
            &mk,
            &[LocalFactorInput::Password(&short_pw)],
            fast,
            CipherId::XChaCha20Poly1305,
        )
        .unwrap_err(),
        SealError::InvalidInput
    );
    let zero_key = KeyBytes::zeroed();
    assert_eq!(
        combine_factors_and_seal_local_mk(
            &db_id,
            slot_id,
            1,
            &mk,
            &[LocalFactorInput::Recovery(&zero_key)],
            fast,
            CipherId::XChaCha20Poly1305,
        )
        .unwrap_err(),
        SealError::InvalidInput
    );
    let dup_key = KeyBytes::new([0x44; 32]);
    assert_eq!(
        combine_factors_and_seal_local_mk(
            &db_id,
            slot_id,
            1,
            &mk,
            &[
                LocalFactorInput::Recovery(&dup_key),
                LocalFactorInput::OsKeyring(&dup_key),
            ],
            fast,
            CipherId::XChaCha20Poly1305,
        )
        .unwrap_err(),
        SealError::InvalidInput
    );
}

#[cfg(unix)]
#[test]
fn keyfile_rejects_symlinks_sockets_and_fifos_without_blocking() {
    let dir = canonical_tempdir().expect("tempdir");
    let real_kf = dir.path().join("real.key");
    std::fs::write(&real_kf, vec![0x5Au8; 64]).expect("write real keyfile");

    let link_kf = dir.path().join("link.key");
    std::os::unix::fs::symlink(&real_kf, &link_kf).expect("create symlink");

    let sock_kf = dir.path().join("sock.key");
    let _listener = std::os::unix::net::UnixListener::bind(&sock_kf).expect("bind unix socket");

    let mk = KeyBytes::new([0x77; 32]);
    let slot_id = Id::now_v7();
    let db_id = [0xD1u8; 16];
    let fast = LocalPasswordParams {
        mem_kib: 19_456,
        time: 1,
        parallelism: 1,
    };

    for bad_path in [&link_kf, &sock_kf] {
        assert_eq!(
            combine_factors_and_seal_local_mk(
                &db_id,
                slot_id,
                1,
                &mk,
                &[LocalFactorInput::KeyFilePath(bad_path)],
                fast,
                CipherId::XChaCha20Poly1305,
            )
            .unwrap_err(),
            SealError::InvalidInput
        );
    }

    let fifo_kf = dir.path().join("fifo.key");
    if let Ok(status) = std::process::Command::new("mkfifo").arg(&fifo_kf).status()
        && status.success()
    {
        assert_eq!(
            combine_factors_and_seal_local_mk(
                &db_id,
                slot_id,
                1,
                &mk,
                &[LocalFactorInput::KeyFilePath(&fifo_kf)],
                fast,
                CipherId::XChaCha20Poly1305,
            )
            .unwrap_err(),
            SealError::InvalidInput
        );
    }
}

#[test]
fn rfc4226_hotp_and_rfc6238_totp_vectors_and_otpauth_uri() {
    // RFC 4226 Appendix D official 6-digit SHA-1 HOTP vectors
    let hotp_secret = SecretBytes::from_slice(b"12345678901234567890");
    let expected_hotp = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (counter, expected) in expected_hotp.iter().enumerate() {
        let code = compute_hotp(OtpAlgorithm::Sha1, &hotp_secret, counter as u64, 6)
            .expect("compute hotp");
        assert_eq!(code.as_str(), *expected, "counter={counter}");
        assert_eq!(format!("{code:?}"), "SecretText([redacted])");
    }

    // RFC 6238 Appendix B official 8-digit SHA-1 / SHA-256 / SHA-512 TOTP vectors
    let s1 = SecretBytes::from_slice(b"12345678901234567890");
    let s256 = SecretBytes::from_slice(b"12345678901234567890123456789012");
    let s512 = SecretBytes::from_slice(
        b"1234567890123456789012345678901234567890123456789012345678901234",
    );
    let rfc6238 = [
        (59u64, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];
    for (ts, e1, e256, e512) in rfc6238 {
        assert_eq!(
            compute_totp(OtpAlgorithm::Sha1, &s1, ts, 30, 8)
                .expect("sha1 totp")
                .code
                .as_str(),
            e1
        );
        assert_eq!(
            compute_totp(OtpAlgorithm::Sha256, &s256, ts, 30, 8)
                .expect("sha256 totp")
                .code
                .as_str(),
            e256
        );
        assert_eq!(
            compute_totp(OtpAlgorithm::Sha512, &s512, ts, 30, 8)
                .expect("sha512 totp")
                .code
                .as_str(),
            e512
        );
    }

    // Strict otpauth:// parsing + Debug redaction + invalid rejections
    let parsed = OtpAuthUri::parse(
        "otpauth://totp/Example%3Aalice@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=30",
    )
    .expect("valid totp uri");
    assert_eq!(parsed.kind, OtpKind::Totp);
    assert_eq!(parsed.alg, OtpAlgorithm::Sha256);
    assert_eq!(parsed.digits, 8);
    assert_eq!(parsed.period_secs, Some(30));
    assert_eq!(
        parsed
            .issuer
            .as_ref()
            .map(vaelguard_core::SecretText::as_str),
        Some("Example")
    );
    let uri_dbg = format!("{parsed:?}");
    assert!(uri_dbg.contains("[redacted]"));
    assert!(!uri_dbg.contains("Example"));

    // TOTP period up to 300s is accepted (matching codec.rs); control bytes in percent-decoded label rejected.
    let period_300 = OtpAuthUri::parse(
        "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&period=300",
    )
    .expect("period=300 valid");
    assert_eq!(period_300.period_secs, Some(300));
    assert!(compute_totp(OtpAlgorithm::Sha1, &s1, 1_234_567_890, 300, 6).is_ok());
    assert!(
        OtpAuthUri::parse("otpauth://totp/Corp%0Aalice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
            .is_err()
    );
    assert!(
        OtpAuthUri::parse("otpauth://totp/Corp%7Falice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
            .is_err()
    );

    let hotp_parsed = OtpAuthUri::parse(
        "otpauth://hotp/Corp:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7&digits=6",
    )
    .expect("valid hotp uri");
    assert_eq!(hotp_parsed.kind, OtpKind::Hotp);
    assert_eq!(hotp_parsed.counter, Some(7));

    // Reject duplicate params, too-short secret (< 10B), invalid digits, counter on TOTP, period on HOTP
    for bad in [
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/a?secret=MFRGGZDF",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=7",
        "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&counter=1",
        "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&period=30&counter=1",
        "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP",
    ] {
        assert!(OtpAuthUri::parse(bad).is_err(), "accepted bad uri: {bad}");
    }
}

#[test]
fn pwgen_and_diceware_wordlist_contracts() {
    assert!(WORDLIST.len() >= 1024);
    let mut seen = std::collections::HashSet::with_capacity(WORDLIST.len());
    for word in WORDLIST {
        assert!(
            !word.is_empty() && word.is_ascii() && word.bytes().all(|b| b.is_ascii_lowercase())
        );
        assert!(seen.insert(word), "duplicate wordlist word: {word}");
    }

    let pw = generate_password(&PasswordGenConfig {
        length: 20,
        upper: true,
        lower: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
    })
    .expect("generate password");
    assert_eq!(pw.value.as_str().len(), 20);
    assert!(pw.entropy_bits > 100.0);
    assert!(pw.value.as_str().bytes().any(|b| b.is_ascii_uppercase()));
    assert!(pw.value.as_str().bytes().any(|b| b.is_ascii_lowercase()));
    assert!(pw.value.as_str().bytes().any(|b| b.is_ascii_digit()));
    assert!(!pw.value.as_str().contains(['0', 'O', '1', 'l', 'I', '|']));

    let phrase = generate_passphrase(&PassphraseGenConfig {
        words: 6,
        separator: '-',
        capitalize: true,
        include_number: true,
    })
    .expect("generate passphrase");
    assert_eq!(phrase.value.as_str().split('-').count(), 6);
    assert!(phrase.value.as_str().bytes().any(|b| b.is_ascii_digit()));
    assert!(phrase.entropy_bits > 70.0);
}

#[test]
fn breach_offline_search_and_hibp_padded_range_parser() {
    let pw = SecretBytes::from_slice(b"password");
    let split = sha1_prefix_and_suffix(&pw);
    assert_eq!(split.prefix(), "5BAA6");
    assert_eq!(split.suffix_str(), "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    let split_dbg = format!("{split:?}");
    assert!(split_dbg.contains("[redacted]"));
    assert!(!split_dbg.contains("5BAA6"));
    assert!(!split_dbg.contains("1E4C9B93"));

    // HIBP padded range response: `:0` padding must be ignored; real match parsed cleanly.
    let suffix_str = split.suffix_str();
    let body = format!(
        "00000000000000000000000000000000000:0\r\n{suffix_str}:3861493\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"
    );
    assert_eq!(
        parse_hibp_range_response(suffix_str, body.as_bytes()).expect("parse range"),
        Some(3_861_493)
    );
    let padded_only = format!("{suffix_str}:0\r\n");
    assert_eq!(
        parse_hibp_range_response(suffix_str, padded_only.as_bytes()).expect("parse padded"),
        None
    );

    // Offline sorted hashlist binary search (first, middle, last, absent)
    let dir = canonical_tempdir().expect("tempdir");
    let hashlist = dir.path().join("pwned.txt");
    let full_target = format!("{}{suffix_str}", split.prefix());
    let contents = format!(
        "0000000000000000000000000000000000000001:5\n\
         {full_target}:998877\n\
         FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2\n"
    );
    std::fs::write(&hashlist, contents).expect("write hashlist");

    let hit = check_password_offline(&pw, &hashlist).expect("offline hit");
    assert!(hit.compromised);
    assert_eq!(hit.count, 998_877);

    let miss = check_password_offline(&SecretBytes::from_slice(b"not-in-list-999"), &hashlist)
        .expect("offline miss");
    assert!(!miss.compromised);
    assert_eq!(miss.count, 0);

    // Regression: >4 KiB hashlist with blank lines around the midpoint must still find targets after blanks.
    let blank_hashlist = dir.path().join("pwned-blanks.txt");
    let mut big_buf = String::new();
    for i in 0..160u32 {
        let _ = writeln!(big_buf, "00000000000000000000000000000000{i:08X}:1");
    }
    big_buf.push_str("\n\r\n\n\n\n\r\n\n");
    let _ = writeln!(big_buf, "{full_target}:42");
    for i in 0..160u32 {
        let _ = writeln!(big_buf, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF{i:08X}:1");
    }
    std::fs::write(&blank_hashlist, big_buf).expect("write blank hashlist");
    let blank_hit = check_password_offline(&pw, &blank_hashlist).expect("offline hit with blanks");
    assert!(blank_hit.compromised);
    assert_eq!(blank_hit.count, 42);

    #[cfg(unix)]
    {
        let link = dir.path().join("pwned-link.txt");
        std::os::unix::fs::symlink(&hashlist, &link).expect("symlink");
        assert_eq!(
            check_password_offline(&pw, &link).unwrap_err(),
            SealError::InvalidInput
        );
    }
}

#[test]
fn yubikey_composite_unlock_and_large_attachment_roundtrip() {
    let db_id = [0x99u8; 16];
    let slot_id = Id::now_v7();
    let mk = KeyBytes::new([0xC3u8; 32]);
    let manifest_chal = [0x42u8; 32];
    let domain_chal =
        yubikey_domain_challenge(&db_id, slot_id, 1, &manifest_chal).expect("domain challenge");
    assert_ne!(domain_chal, manifest_chal);
    assert_ne!(
        domain_chal,
        yubikey_domain_challenge(&db_id, slot_id, 0, &manifest_chal).expect("domain challenge 0")
    );

    let pwd = SecretBytes::from_slice(b"yubikey-composite-pw");
    let yk_resp = YubiKeyResponse::new([0xABu8; 20]);
    assert_eq!(format!("{yk_resp:?}"), "YubiKeyResponse([redacted])");

    let manifest = FactorManifest {
        descriptors: vec![
            LocalFactorDescriptor::Password {
                mem_kib: 19_456,
                time: 1,
                parallelism: 1,
                salt: [0x11u8; 32],
            },
            LocalFactorDescriptor::YubiKeyChallenge {
                slot: 2,
                challenge: manifest_chal,
            },
        ],
    };
    let inputs = [
        LocalFactorInput::Password(&pwd),
        LocalFactorInput::YubiKeyResponse(&yk_resp),
    ];
    let (manifest_bytes, wrapped) = seal_local_mk_with_manifest(
        &db_id,
        slot_id,
        1,
        &mk,
        &manifest,
        &inputs,
        CipherId::XChaCha20Poly1305,
    )
    .expect("seal composite yubikey slot");

    let decoded_manifest =
        FactorManifest::decode(&manifest_bytes, &OpenLimits::standard()).expect("decode manifest");
    assert_eq!(decoded_manifest.descriptors, manifest.descriptors);

    let unlocked = unlock_local_mk(
        &db_id,
        slot_id,
        1,
        &manifest_bytes,
        &wrapped,
        &inputs,
        &OpenLimits::standard(),
    )
    .expect("unlock composite yubikey slot");
    assert_eq!(unlocked.expose(), mk.expose());

    // Wrong response or swapped response fails cleanly
    let wrong_yk = YubiKeyResponse::new([0xACu8; 20]);
    assert!(
        unlock_local_mk(
            &db_id,
            slot_id,
            1,
            &manifest_bytes,
            &wrapped,
            &[
                LocalFactorInput::Password(&pwd),
                LocalFactorInput::YubiKeyResponse(&wrong_yk),
            ],
            &OpenLimits::standard(),
        )
        .is_err()
    );
}

#[test]
fn large_attachment_envelope_roundtrip() {
    // >128 KiB attachment seal + open round-trip (256 KiB payload)
    let dek_id = Id::now_v7();
    let item_id = Id::now_v7();
    let att_id = Id::now_v7();
    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let dek = KeyBytes::new([0x55u8; 32]);
    let att_aad = ContextAad::attachment(tid, vid, item_id, att_id, dek_id, 1).expect("att aad");
    let big_payload = vec![0x7Eu8; 256 * 1024];
    let sealed_att = VgEnvelope::seal(
        &SealConfig::attachment_default(),
        KeyMaterial::Symmetric(&dek),
        &HeaderExt {
            dek_epoch: Some(1),
            dek_id: Some(dek_id),
            ..HeaderExt::default()
        },
        &att_aad,
        &big_payload,
    )
    .expect("seal 256 KiB attachment");
    assert!(sealed_att.len() <= MAX_ATTACHMENT_ENVELOPE_BYTES);

    let (_, opened_att) = VgEnvelope::open(
        KeyMaterial::Symmetric(&dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_attachment(),
        &att_aad,
        &sealed_att,
    )
    .expect("open 256 KiB attachment");
    assert_eq!(opened_att.expose(), big_payload.as_slice());

    // Standard inner limits must still reject >128 KiB attachment blobs
    assert!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&dek),
            KeyKind::SymmetricKey,
            &OpenLimits::for_inner(),
            &att_aad,
            &sealed_att,
        )
        .is_err()
    );

    // Double-layer >128 KiB attachment seal/open round-trip (256 KiB and full 16 MiB).
    let outer_dek_id = Id::now_v7();
    let outer_dek = KeyBytes::new([0x66u8; 32]);
    let outer_att_aad =
        ContextAad::attachment(tid, vid, item_id, att_id, outer_dek_id, 1).expect("outer aad");
    let outer_256k = VgEnvelope::seal_outer_envelope(
        &SealConfig::outer_attachment_default(),
        &outer_dek,
        &HeaderExt {
            dek_epoch: Some(1),
            dek_id: Some(outer_dek_id),
            ..HeaderExt::default()
        },
        &outer_att_aad,
        &sealed_att,
    )
    .expect("seal outer 256 KiB attachment");
    let (_, unwrapped_256k) = VgEnvelope::open(
        KeyMaterial::Symmetric(&outer_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_outer_attachment(),
        &outer_att_aad,
        &outer_256k,
    )
    .expect("open outer 256 KiB attachment");
    assert_eq!(unwrapped_256k.expose(), sealed_att.as_slice());

    // Full 16 MiB double-layer attachment roundtrip
    let max_payload = vec![0xA5u8; vaelguard_seal::MAX_ATTACHMENT_PLAINTEXT_BYTES];
    let inner_16m = VgEnvelope::seal(
        &SealConfig::attachment_default(),
        KeyMaterial::Symmetric(&dek),
        &HeaderExt {
            dek_epoch: Some(1),
            dek_id: Some(dek_id),
            ..HeaderExt::default()
        },
        &att_aad,
        &max_payload,
    )
    .expect("seal 16 MiB inner attachment");
    let outer_16m = VgEnvelope::seal_outer_envelope(
        &SealConfig::outer_attachment_default(),
        &outer_dek,
        &HeaderExt {
            dek_epoch: Some(1),
            dek_id: Some(outer_dek_id),
            ..HeaderExt::default()
        },
        &outer_att_aad,
        &inner_16m,
    )
    .expect("seal 16 MiB outer attachment");
    let (_, unwrapped_16m) = VgEnvelope::open(
        KeyMaterial::Symmetric(&outer_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_outer_attachment(),
        &outer_att_aad,
        &outer_16m,
    )
    .expect("open 16 MiB outer attachment");
    assert_eq!(unwrapped_16m.expose(), inner_16m.as_slice());
}

#[test]
fn factor_manifest_encode_validation_guards() {
    // FactorManifest::encode rejects all-zero salt, >1 Password, and weak Argon2id bounds.
    let zero_salt_manifest = FactorManifest {
        descriptors: vec![LocalFactorDescriptor::Recovery { salt: [0u8; 32] }],
    };
    assert!(zero_salt_manifest.encode().is_err());

    let dup_pw_manifest = FactorManifest {
        descriptors: vec![
            LocalFactorDescriptor::Password {
                mem_kib: 19_456,
                time: 1,
                parallelism: 1,
                salt: [0x11; 32],
            },
            LocalFactorDescriptor::Password {
                mem_kib: 19_456,
                time: 1,
                parallelism: 1,
                salt: [0x22; 32],
            },
        ],
    };
    assert!(dup_pw_manifest.encode().is_err());

    let weak_pw_manifest = FactorManifest {
        descriptors: vec![LocalFactorDescriptor::Password {
            mem_kib: 1024,
            time: 1,
            parallelism: 1,
            salt: [0x11; 32],
        }],
    };
    assert!(weak_pw_manifest.encode().is_err());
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
