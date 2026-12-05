//! Fuzz binary `PayloadCodec` decoding, round-trip stability, bounds, and `Debug` redaction.

#![no_main]

use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;
use vaelguard_core::{
    AttachmentMetaBody, CODEC_VERSION_V3, CustomField, CustomFieldKind, FolderLabelBody,
    HotpConfig, Id, KeyBody, KeyBodyFormat, KeyBytes, KeyKind, KeyUsage, KeyVisibility, LoginBody,
    MAX_PAYLOAD_BYTES, NoteBody, PasskeyAlg, PasskeyBody, Payload, PayloadCodec, SecretBody,
    SecretBytes, SecretField, SecretMetadataBody, SecretText, SshKeyAlg, SshPrivateKey, TotpAlg,
    UnifiedKeyMaterial, VaultPath, VaultSecretKind,
};

const FUZZ_SENTINEL: &str = "VAELGUARD_FUZZ_SENTINEL_NEVER_LEAK";

fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = PayloadCodec::decode(data) {
        assert!(data.len() <= MAX_PAYLOAD_BYTES);

        // Re-encoding any valid canonical payload must reproduce the exact wire bytes.
        let reencoded = PayloadCodec::encode(&payload).expect("decoded payload re-encodes");
        assert_eq!(reencoded.expose(), data);

        let expected_kind = match &payload {
            Payload::Secret(_) => Some(VaultSecretKind::Secret),
            Payload::Login(_) => Some(VaultSecretKind::Login),
            Payload::Certificate(_) => Some(VaultSecretKind::Certificate),
            Payload::Key(_) => Some(VaultSecretKind::Key),
            Payload::Note(_) => Some(VaultSecretKind::Note),
            Payload::Passkey(_) => Some(VaultSecretKind::Passkey),
            Payload::Extended { inner, .. } => match inner.as_ref() {
                Payload::Secret(_) => Some(VaultSecretKind::Secret),
                Payload::Login(_) => Some(VaultSecretKind::Login),
                Payload::Certificate(_) => Some(VaultSecretKind::Certificate),
                Payload::Key(_) => Some(VaultSecretKind::Key),
                _ => None,
            },
            _ => None,
        };
        if let Some(kind) = expected_kind {
            assert!(PayloadCodec::decode_for_secret_kind(data, kind).is_ok());
        }

        match &payload {
            Payload::Login(login) => {
                assert!(!login.username.is_empty() && login.username.len() <= 1024);
            }
            Payload::Extended { inner, .. } => {
                if let Payload::Login(login) = inner.as_ref() {
                    assert!(!login.username.is_empty() && login.username.len() <= 1024);
                }
            }
            _ => {}
        }
        if let Payload::Extended {
            ref inner,
            ref urls,
            ref notes,
            ..
        } = payload
        {
            if !urls.is_empty() || !notes.is_empty() {
                assert!(matches!(inner.as_ref(), Payload::Secret(_)));
                assert_eq!(data.first().copied(), Some(CODEC_VERSION_V3));
            }
        }
        // Debug output must never panic and must redact secret/metadata payloads.
        let dbg = format!("{payload:?}");
        if !matches!(
            payload,
            Payload::Certificate(_) | Payload::AttachmentMeta(_)
        ) {
            assert!(dbg.contains("[redacted]"));
        }
    }

    for kind in [
        VaultSecretKind::Secret,
        VaultSecretKind::Login,
        VaultSecretKind::Certificate,
        VaultSecretKind::Key,
        VaultSecretKind::Note,
        VaultSecretKind::Passkey,
    ] {
        let _ = PayloadCodec::decode_for_secret_kind(data, kind);
    }

    // Structured Debug redaction assertion using a synthetic sentinel embedded in field names,
    // comments, and secret values.
    if !data.is_empty() {
        let payloads = [
            Payload::Secret(SecretBody::KvFields(vec![SecretField {
                name: FUZZ_SENTINEL.to_owned(),
                value: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
            }])),
            Payload::Login(LoginBody {
                username: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                password: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                totp: None,
                urls: vec![SecretText::new(format!("https://{FUZZ_SENTINEL}.test"))],
                recovery_codes: vec![SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes())],
                custom_fields: vec![CustomField {
                    name: FUZZ_SENTINEL.to_owned(),
                    kind: CustomFieldKind::Hidden,
                    value: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                }],
                notes: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
            }),
            Payload::Note(NoteBody {
                body: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                tags: vec![SecretText::new(FUZZ_SENTINEL)],
                custom_fields: vec![],
            }),
            Payload::SecretMetadata(SecretMetadataBody {
                path: VaultPath::parse("fuzz/secret").expect("valid path"),
                folder_id: Some(Id::from_bytes([0x01; 16])),
                title: SecretText::new(FUZZ_SENTINEL),
                tags: vec![SecretText::new(FUZZ_SENTINEL)],
                summary: SecretText::new(FUZZ_SENTINEL),
            }),
            Payload::FolderLabel(FolderLabelBody {
                name: SecretText::new(FUZZ_SENTINEL),
                icon: SecretText::new(FUZZ_SENTINEL),
                notes: SecretText::new(FUZZ_SENTINEL),
            }),
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Ssh,
                visibility: KeyVisibility::Private,
                algorithm: "ssh-ed25519".to_owned(),
                format: KeyBodyFormat::SshParsed {
                    alg: SshKeyAlg::Ed25519,
                    pub_blob: vec![
                        0, 0, 0, 11, b's', b's', b'h', b'-', b'e', b'd', b'2', b'5', b'5', b'1',
                        b'9', 0, 0, 0, 32, 23, 203, 121, 251, 43, 65, 32, 242, 177, 236, 101, 228,
                        25, 141, 110, 8, 178, 142, 129, 63, 235, 1, 228, 164, 0, 131, 155, 133,
                        225, 128, 128, 206,
                    ],
                    comment: FUZZ_SENTINEL.to_owned(),
                    private: Some(SshPrivateKey::Ed25519 {
                        seed: KeyBytes::new([0x33u8; 32]),
                    }),
                },
            }),
            Payload::AttachmentMeta(AttachmentMetaBody {
                filename: SecretText::new("secret.txt"),
                content_type: "text/plain".to_owned(),
                byte_len: 12,
                sha256: [0x11; 32],
            }),
            Payload::Passkey(PasskeyBody {
                rp_id: SecretText::new("example.com"),
                rp_name: SecretText::new(FUZZ_SENTINEL),
                user_name: SecretText::new(FUZZ_SENTINEL),
                user_handle: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                credential_id: SecretBytes::from_slice(&[0xAA; 16]),
                alg: PasskeyAlg::Ed25519,
                private_key: KeyBytes::new([0x33u8; 32]),
                public_key: SigningKey::from_bytes(&[0x33u8; 32])
                    .verifying_key()
                    .as_bytes()
                    .to_vec(),
                sign_count: 1,
                backup_eligible: true,
                backup_state: false,
                custom_fields: vec![],
            }),
            Payload::Extended {
                inner: Box::new(Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                    password: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                    totp: None,
                    urls: vec![],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: SecretBytes::from_slice(b""),
                })),
                custom_fields: vec![],
                hotp: Some(HotpConfig {
                    alg: TotpAlg::Sha256,
                    digits: 8,
                    counter: 7,
                    secret: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                }),
                urls: vec![],
                notes: SecretBytes::new(vec![]),
            },
            Payload::Extended {
                inner: Box::new(Payload::Secret(SecretBody::Opaque(
                    SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                ))),
                custom_fields: vec![CustomField {
                    name: FUZZ_SENTINEL.to_owned(),
                    kind: CustomFieldKind::Hidden,
                    value: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
                }],
                hotp: None,
                urls: vec![SecretText::new(format!("https://{FUZZ_SENTINEL}.test/v3"))],
                notes: SecretBytes::from_slice(FUZZ_SENTINEL.as_bytes()),
            },
            Payload::Key(KeyBody {
                key_usage: KeyUsage::Symmetric,
                visibility: KeyVisibility::Private,
                algorithm: "symmetric-256".to_owned(),
                format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                    key_kind: KeyKind::Symmetric256,
                    public_key: None,
                    private_key: Some(SecretBytes::from_slice(&[0x55u8; 32])),
                    comment: FUZZ_SENTINEL.to_owned(),
                }),
            }),
        ];
        for p in &payloads {
            let direct_dbg = format!("{p:?}");
            if !matches!(p, Payload::AttachmentMeta(_)) {
                assert!(direct_dbg.contains("[redacted]"));
            }
            assert!(!direct_dbg.contains(FUZZ_SENTINEL));
            if matches!(p, Payload::Passkey(_)) {
                assert!(!direct_dbg.contains("example.com"));
            }
            if let Ok(enc) = PayloadCodec::encode(p) {
                let dec = PayloadCodec::decode(enc.expose()).expect("synthetic payload decodes");
                let dbg = format!("{dec:?}");
                if !matches!(dec, Payload::AttachmentMeta(_)) {
                    assert!(dbg.contains("[redacted]"));
                }
                assert!(!dbg.contains(FUZZ_SENTINEL));
                if matches!(dec, Payload::Passkey(_)) {
                    assert!(!dbg.contains("example.com"));
                }
            }
        }
    }
});
