//! Fuzz `VG01` envelope header parsing, pre-KDF DoS bounds, X25519/double-layer envelopes, and AEAD open/tamper rejection.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_core::{Id, KeyBytes, SecretBytes};
use vaelguard_seal::{
    AEAD_TAG_LEN, CipherId, ContextAad, HeaderExt, KeyKind, KeyMaterial, MAX_DECODED_INNER_BYTES,
    OpenLimits, SealConfig, VgEnvelope, WriteKdfConfig, parse_header,
};
use x25519_dalek::{PublicKey, StaticSecret};

fuzz_target!(|data: &[u8]| {
    let limits = OpenLimits::standard();
    let backup_limits = OpenLimits::for_key_backup();
    let att_limits = OpenLimits::for_attachment();
    let outer_att_limits = OpenLimits::for_outer_attachment();
    for kind in [KeyKind::SymmetricKey, KeyKind::Passphrase, KeyKind::X25519] {
        if let Ok(hdr) = parse_header(data, kind, &limits) {
            assert!(kind.allows(hdr.kdf_id));
            assert!(hdr.nonce_end <= data.len());
            assert_eq!(
                hdr.nonce_end + hdr.ciphertext_len + AEAD_TAG_LEN,
                data.len()
            );
            assert!(hdr.ciphertext_len <= limits.max_decoded_len());
            if let Ok(prefix) = hdr.encode_header_prefix() {
                assert_eq!(prefix.as_slice(), &data[..hdr.nonce_end]);
            }
        }
        let _ = parse_header(data, kind, &backup_limits);
        let _ = parse_header(data, kind, &att_limits);
        let _ = parse_header(data, kind, &outer_att_limits);
    }

    let key = KeyBytes::new([0x5Au8; 32]);
    let outer_key = KeyBytes::new([0x6Bu8; 32]);
    let x_sk = KeyBytes::new([0x77u8; 32]);
    let x_pub = PublicKey::from(&StaticSecret::from(*x_sk.expose())).to_bytes();
    let pw = SecretBytes::from_slice(b"fuzz-synthetic-passphrase");
    let scope_id = Id::from_bytes([0x01; 16]);
    let vault_id = Id::from_bytes([0x02; 16]);
    let item_id = Id::from_bytes([0x03; 16]);
    let seal_id = Id::from_bytes([0x04; 16]);
    let key_id = Id::from_bytes([0x05; 16]);
    let field_id = Id::from_bytes([0x06; 16]);
    let attachment_id = Id::from_bytes([0x07; 16]);
    let outer_key_id = Id::from_bytes([0x08; 16]);
    let aad = ContextAad::secret_value(scope_id, vault_id, item_id, seal_id, key_id, 1)
        .expect("valid Mark 2 value AAD");
    let aads = [
        aad.clone(),
        ContextAad::secret_notes(scope_id, vault_id, item_id, seal_id, key_id, 1)
            .expect("valid Mark 2 notes AAD"),
        ContextAad::secret_field(scope_id, vault_id, item_id, field_id, seal_id, key_id, 1)
            .expect("valid Mark 2 field AAD"),
        ContextAad::secret_attachment(
            scope_id,
            vault_id,
            item_id,
            attachment_id,
            seal_id,
            key_id,
            1,
        )
        .expect("valid Mark 2 attachment AAD"),
        ContextAad::vault_cert(scope_id, vault_id, item_id, seal_id, key_id, 1)
            .expect("valid Mark 2 cert AAD"),
        ContextAad::vault_key(scope_id, vault_id, item_id, seal_id, key_id, 1)
            .expect("valid Mark 2 key AAD"),
        ContextAad::outer_secret_value(
            scope_id,
            vault_id,
            item_id,
            seal_id,
            key_id,
            1,
            outer_key_id,
            1,
        )
        .expect("valid Mark 2 outer value AAD"),
    ];
    let _ = ContextAad::from_raw(data.to_vec());
    for context_aad in &aads {
        let _ = VgEnvelope::open(
            KeyMaterial::Symmetric(&key),
            KeyKind::SymmetricKey,
            &limits,
            context_aad,
            data,
        );
    }

    // Arbitrary byte inputs must never panic or succeed with forged authentication.
    let _ = VgEnvelope::open(
        KeyMaterial::Symmetric(&key),
        KeyKind::SymmetricKey,
        &limits,
        &aad,
        data,
    );
    let _ = VgEnvelope::open(
        KeyMaterial::Symmetric(&key),
        KeyKind::SymmetricKey,
        &att_limits,
        &aad,
        data,
    );
    let _ = VgEnvelope::open(
        KeyMaterial::Symmetric(&key),
        KeyKind::SymmetricKey,
        &outer_att_limits,
        &aad,
        data,
    );
    let _ = VgEnvelope::open(
        KeyMaterial::Passphrase(&pw),
        KeyKind::Passphrase,
        &limits,
        &aad,
        data,
    );
    let _ = VgEnvelope::open(
        KeyMaterial::Passphrase(&pw),
        KeyKind::Passphrase,
        &backup_limits,
        &aad,
        data,
    );
    let _ = VgEnvelope::open(
        KeyMaterial::X25519RecipientSk(&x_sk),
        KeyKind::X25519,
        &limits,
        &aad,
        data,
    );

    // Structured round-trip: symmetric, X25519, double-layer outer->inner, AAD swap, and bit flip.
    if !data.is_empty() && data.len() <= 4096 {
        let mut cfg = SealConfig::symmetric_default();
        cfg.cipher = if data[0] & 1 == 0 {
            CipherId::XChaCha20Poly1305
        } else {
            CipherId::Aes256Gcm
        };
        if let Ok(mut sealed) = VgEnvelope::seal(
            &cfg,
            KeyMaterial::Symmetric(&key),
            &HeaderExt::default(),
            &aad,
            data,
        ) {
            let opened = VgEnvelope::open(
                KeyMaterial::Symmetric(&key),
                KeyKind::SymmetricKey,
                &limits,
                &aad,
                &sealed,
            )
            .expect("valid sealed envelope opens cleanly");
            assert_eq!(opened.1.expose(), data);

            // Double-layer outer -> inner sealing & AAD swap rejection.
            let tid = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
            let vid = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 2]);
            let iid = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 3]);
            let ver_id =
                Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 4]);
            let dek_id =
                Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 5]);
            let outer_dek_id =
                Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 6]);
            let outer_aad =
                ContextAad::outer_secret_value(tid, vid, iid, ver_id, dek_id, 1, outer_dek_id, 1)
                    .expect("outer Mark 2 AAD");
            let swapped_outer_aad =
                ContextAad::outer_secret_value(tid, vid, iid, ver_id, dek_id, 2, outer_dek_id, 1)
                    .expect("swapped outer Mark 2 AAD");
            let outer = VgEnvelope::seal_outer_envelope(
                &SealConfig::outer_default(),
                &outer_key,
                &HeaderExt::default(),
                &outer_aad,
                &sealed,
            )
            .expect("outer seals valid inner");
            let (_, unwrapped_inner) = VgEnvelope::open(
                KeyMaterial::Symmetric(&outer_key),
                KeyKind::SymmetricKey,
                &OpenLimits::for_outer(),
                &outer_aad,
                &outer,
            )
            .expect("outer opens cleanly");
            assert_eq!(unwrapped_inner.expose(), sealed.as_slice());

            let outer_att = VgEnvelope::seal_outer_envelope(
                &SealConfig::outer_attachment_default(),
                &outer_key,
                &HeaderExt::default(),
                &outer_aad,
                &sealed,
            )
            .expect("outer_attachment seals valid inner");
            let (_, unwrapped_att) = VgEnvelope::open(
                KeyMaterial::Symmetric(&outer_key),
                KeyKind::SymmetricKey,
                &outer_att_limits,
                &outer_aad,
                &outer_att,
            )
            .expect("outer_attachment opens cleanly");
            assert_eq!(unwrapped_att.expose(), sealed.as_slice());
            assert!(
                VgEnvelope::open(
                    KeyMaterial::Symmetric(&outer_key),
                    KeyKind::SymmetricKey,
                    &OpenLimits::for_outer(),
                    &swapped_outer_aad,
                    &outer,
                )
                .is_err()
            );

            // Flip a fuzz-chosen bit and ensure decryption rejects.
            let idx = usize::from(data[0]) % sealed.len();
            sealed[idx] ^= 1 << (data[0] & 7);
            assert!(
                VgEnvelope::open(
                    KeyMaterial::Symmetric(&key),
                    KeyKind::SymmetricKey,
                    &limits,
                    &aad,
                    &sealed,
                )
                .is_err()
            );
        }

        // X25519 seal/open round-trip.
        if let Ok(x_sealed) = VgEnvelope::seal(
            &SealConfig::x25519_default(),
            KeyMaterial::X25519RecipientPub(&x_pub),
            &HeaderExt::default(),
            &aad,
            data,
        ) {
            let opened = VgEnvelope::open(
                KeyMaterial::X25519RecipientSk(&x_sk),
                KeyKind::X25519,
                &limits,
                &aad,
                &x_sealed,
            )
            .expect("valid x25519 envelope opens");
            assert_eq!(opened.1.expose(), data);
        }

        // Fast Argon2id passphrase round-trip on small inputs.
        if data.len() <= 256 {
            let mut fast_cfg = SealConfig::passphrase_default();
            fast_cfg.cipher = cfg.cipher;
            fast_cfg.kdf = WriteKdfConfig::Argon2id {
                mem_kib: 19_456,
                time: 1,
                parallelism: 1,
                salt_len: 16,
            };
            fast_cfg.max_plaintext_len = MAX_DECODED_INNER_BYTES;
            if let Ok(pw_sealed) = VgEnvelope::seal(
                &fast_cfg,
                KeyMaterial::Passphrase(&pw),
                &HeaderExt::default(),
                &aad,
                data,
            ) {
                let opened = VgEnvelope::open(
                    KeyMaterial::Passphrase(&pw),
                    KeyKind::Passphrase,
                    &limits,
                    &aad,
                    &pw_sealed,
                )
                .expect("fast passphrase envelope opens");
                assert_eq!(opened.1.expose(), data);
            }
        }
    }
});
