//! Cryptographic contract and vector tests for `navault-seal`.

use navault_core::{
    Id, KeyBytes, Payload, PayloadCodec, PrincipalKind, SecretBody, SecretBytes, SlotLayer,
    VaultItemKind,
};
use navault_seal::{
    CipherId, ContextAad, HeaderExt, KeyKind, KeyMaterial, LocalFactorInput, LocalPasswordParams,
    MAX_DECODED_INNER_BYTES, NavEnvelope, OpenLimits, Pbkdf2Hash, SealConfig, SealError,
    WriteKdfConfig, combine_factors_and_seal_local_mk, unlock_local_mk,
};
use x25519_dalek::{PublicKey, StaticSecret};

const SENTINEL: &str = "NAVAULT_SEAL_SENTINEL_998877";

#[test]
fn symmetric_config_switch_still_opens_historical_blobs() {
    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let iid = Id::now_v7();
    let ver_id = Id::now_v7();
    let dek_id = Id::now_v7();
    let dek = KeyBytes::new([0x42; 32]);
    let aad = ContextAad::item_version(tid, vid, VaultItemKind::Secret, iid, ver_id, 1, dek_id, 1)
        .expect("aad");
    let ext = HeaderExt {
        dek_epoch: Some(1),
        dek_id: Some(dek_id),
        ..HeaderExt::default()
    };

    let cfg_xchacha = SealConfig::symmetric_default();
    let env_v1 = NavEnvelope::seal(
        &cfg_xchacha,
        KeyMaterial::Symmetric(&dek),
        &ext,
        &aad,
        b"v1-secret",
    )
    .expect("seal xchacha");

    let mut cfg_aes = SealConfig::symmetric_default();
    cfg_aes.cipher = CipherId::Aes256Gcm;
    let env_v2 = NavEnvelope::seal(
        &cfg_aes,
        KeyMaterial::Symmetric(&dek),
        &ext,
        &aad,
        b"v2-secret",
    )
    .expect("seal aes");

    let (h1, p1) = NavEnvelope::open(
        KeyMaterial::Symmetric(&dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_inner(),
        &aad,
        &env_v1,
    )
    .expect("open xchacha after config switch");
    assert_eq!(h1.cipher_id, CipherId::XChaCha20Poly1305);
    assert_eq!(p1.expose(), b"v1-secret");

    let (h2, p2) = NavEnvelope::open(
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
    };
    let blob_argon = NavEnvelope::seal(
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
    };
    let blob_pbkdf2 = NavEnvelope::seal(
        &cfg_pbkdf2,
        KeyMaterial::Passphrase(&pwd),
        &slot_ext,
        &slot_aad,
        b"dek-material",
    )
    .expect("seal pbkdf2");

    let (_, o1) = NavEnvelope::open(
        KeyMaterial::Passphrase(&pwd),
        KeyKind::Passphrase,
        &OpenLimits::for_inner(),
        &slot_aad,
        &blob_argon,
    )
    .expect("open argon2");
    assert_eq!(o1.expose(), b"dek-material");

    let (_, o2) = NavEnvelope::open(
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

    let inner_aad = ContextAad::item_version(
        tid,
        vid,
        VaultItemKind::Secret,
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
    let inner_env = NavEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&inner_dek),
        &inner_ext,
        &inner_aad,
        payload.expose(),
    )
    .expect("seal inner");

    let outer_aad = ContextAad::outer_item_version(
        tid,
        vid,
        VaultItemKind::Secret,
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
    let outer_env = NavEnvelope::seal(
        &SealConfig::outer_default(),
        KeyMaterial::Symmetric(&outer_dek),
        &outer_ext,
        &outer_aad,
        &inner_env,
    )
    .expect("seal outer");

    let (_, unwrapped_inner) = NavEnvelope::open(
        KeyMaterial::Symmetric(&outer_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_outer(),
        &outer_aad,
        &outer_env,
    )
    .expect("open outer");
    assert_eq!(unwrapped_inner.expose(), inner_env.as_slice());

    let (_, plaintext) = NavEnvelope::open(
        KeyMaterial::Symmetric(&inner_dek),
        KeyKind::SymmetricKey,
        &OpenLimits::for_inner(),
        &inner_aad,
        unwrapped_inner.expose(),
    )
    .expect("open inner");
    assert_eq!(plaintext.expose(), payload.expose());

    let swapped_outer_aad = ContextAad::outer_item_version(
        tid,
        vid,
        VaultItemKind::Secret,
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
        NavEnvelope::open(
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

    let wrapped = NavEnvelope::seal(
        &SealConfig::x25519_default(),
        KeyMaterial::X25519RecipientPub(&recipient_pub),
        &ext,
        &slot_aad,
        b"32-byte-vault-dek-payload-here!!",
    )
    .expect("seal x25519");

    assert_eq!(
        NavEnvelope::parse_header(&wrapped, KeyKind::SymmetricKey, &OpenLimits::for_inner())
            .unwrap_err(),
        SealError::WrongKeyKind
    );

    let (hdr, opened) = NavEnvelope::open(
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
        NavEnvelope::seal(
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
        NavEnvelope::open(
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
        NavEnvelope::parse_header(&bad_tlv, KeyKind::X25519, &OpenLimits::for_inner()).unwrap_err(),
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

    let slot_single = Id::now_v7();
    let (m_single, w_single) = combine_factors_and_seal_local_mk(
        slot_single,
        1,
        &mk,
        &[LocalFactorInput::Password(&pwd)],
        fast_params,
        CipherId::XChaCha20Poly1305,
    )
    .expect("seal single password");

    let unlocked = unlock_local_mk(
        slot_single,
        1,
        &m_single,
        &w_single,
        &[LocalFactorInput::Password(&pwd)],
        &OpenLimits::for_inner(),
    )
    .expect("unlock single password");
    assert_eq!(unlocked.expose(), mk.expose());

    let wrong_pwd = SecretBytes::from_slice(b"wrong-password");
    assert_eq!(
        unlock_local_mk(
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

    let mut keyfile = tempfile::NamedTempFile::new().expect("keyfile");
    std::io::Write::write_all(&mut keyfile, &vec![0x5Au8; 10_000]).expect("write keyfile");
    let fido = KeyBytes::new([0x31; 32]);
    let recovery = KeyBytes::new([0x32; 32]);

    let slot_multi = Id::now_v7();
    let (m_multi, w_multi) = combine_factors_and_seal_local_mk(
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
