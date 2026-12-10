//! Integration contract tests for `vaelguard-core`.

use ed25519_dalek::SigningKey;
use p256::SecretKey as P256SecretKey;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use vaelguard_core::{
    ActorKind, AgentCapability, AgentPolicyEvalContext, AgentPolicyMatcher, AttachmentMetaBody,
    AuditOutcome, BUILTIN_ICONS, CODEC_VERSION, CODEC_VERSION_V2, CODEC_VERSION_V3, CertEncoding,
    CertificateBody, CodecError, CustomField, CustomFieldKind, EncryptionMode, FolderLabelBody,
    GrantEffect, HotpConfig, IconError, Id, KeyBody, KeyBodyFormat, KeyBytes, KeyKind, KeyUsage,
    KeyVisibility, LoginBody, MAX_FOLDER_DEPTH, MAX_PAYLOAD_BYTES, ModePolicy, NoteBody,
    PasskeyAlg, PasskeyBody, Payload, PayloadCodec, PolicyError, PolicyScopeKind,
    PrincipalKeyBackupBody, SecretBody, SecretBytes, SecretField, SecretLinkKind,
    SecretMetadataBody, SecretText, SshKeyAlg, SshPrivateKey, StoreError, TotpAlg, TotpConfig,
    UnifiedKeyMaterial, UriError, VaultAgentPolicy, VaultAgentToken, VaultAudit, VaultAuditInput,
    VaultCapability, VaultEncryptionPolicy, VaultIcon, VaultIconKind, VaultOwnerKind, VaultPath,
    VaultSecretKind, VaultSlug, VgUri, WrappedDekBody, WrappedLocalMkBody, derive_canonical_path,
    encode_canonical_permissions, evaluate_agent_policies, format_rfc3339_micros, is_builtin_icon,
    parse_canonical_permissions, parse_field_manifest, parse_rfc3339_micros, profile_tag,
    resolve_mode, slugify_segment, validate_and_normalize_icon, validate_rp_id, validate_uuid_v7,
};

const SENTINEL: &str = "VAELGUARD_TEST_SENTINEL_DO_NOT_LEAK_991122";

#[test]
fn secret_wrappers_redact_debug_and_use_ct_eq() {
    let sec = SecretBytes::from_slice(SENTINEL.as_bytes());
    let key = KeyBytes::new([0xA5; 32]);
    let txt = SecretText::from_utf8(SENTINEL.as_bytes()).expect("valid utf8");
    let sec_dbg = format!("{sec:?}");
    let key_dbg = format!("{key:?}");
    let txt_dbg = format!("{txt:?}");
    assert_eq!(sec_dbg, "SecretBytes([redacted])");
    assert_eq!(key_dbg, "KeyBytes([redacted])");
    assert_eq!(txt_dbg, "SecretText([redacted])");
    assert!(!sec_dbg.contains(SENTINEL));
    assert!(!key_dbg.contains("165"));
    assert!(!txt_dbg.contains(SENTINEL));
    assert_eq!(txt.as_str(), SENTINEL);
    assert!(SecretText::from_utf8(&[0xFF, 0xFE]).is_err());
    assert_eq!(sec, SecretBytes::from_slice(SENTINEL.as_bytes()));
    assert_ne!(key, KeyBytes::zeroed());
    assert_eq!(txt, SecretText::new(SENTINEL));
}

#[test]
fn vault_path_and_vg_uri_rules() {
    assert!(VaultPath::parse("").is_err());
    assert!(VaultPath::parse(".").is_err());
    assert!(VaultPath::parse("a/./b").is_err());
    assert!(VaultPath::parse("./a").is_err());
    assert!(VaultPath::parse("a/.").is_err());
    assert!(VaultPath::parse("/leading").is_err());
    assert!(VaultPath::parse("trailing/").is_err());
    assert!(VaultPath::parse("a//b").is_err());
    assert!(VaultPath::parse("..").is_err());
    assert!(VaultPath::parse("a/../b").is_err());
    assert!(VaultPath::parse("a/..").is_err());
    assert!(VaultPath::parse("../a").is_err());
    assert!(VaultPath::parse("a?b").is_err());
    assert!(VaultPath::parse("a#b").is_err());
    assert!(VaultPath::parse("a\0b").is_err());
    assert!(VaultPath::parse("a\nb").is_err());
    assert!(VaultPath::parse(&"x".repeat(1025)).is_err());

    let p = VaultPath::parse(&"x".repeat(1024)).expect("1024B valid path");
    assert_eq!(p.as_str().len(), 1024);

    let uri =
        VgUri::parse("vg://prod-infra/secrets/db/postgres#password").expect("valid secret uri");
    assert_eq!(uri.kind, VaultSecretKind::Secret);
    assert_eq!(uri.field.as_deref(), Some("password"));
    assert_eq!(
        uri.to_string(),
        "vg://prod-infra/secrets/db/postgres#password"
    );

    assert_eq!(
        VgUri::parse("vg://prod-infra/keys/ssh/deploy#private"),
        Err(UriError::InvalidFragment)
    );
    assert_eq!(
        VgUri::parse("vg://prod-infra/certificates/tls/leaf#pem"),
        Err(UriError::InvalidFragment)
    );
    assert_eq!(
        VgUri::parse("vg://BadSlug/secrets/a"),
        Err(UriError::InvalidSlug)
    );
    assert_eq!(
        VgUri::parse("vg://ok/unknown/a"),
        Err(UriError::UnknownKind)
    );
    assert_eq!(
        VgUri::parse("vg://ok/secrets/a#"),
        Err(UriError::InvalidFragment)
    );
}

#[test]
fn payload_codec_secret_login_and_note() {
    let secret_payload = Payload::Secret(SecretBody::KvFields(vec![
        SecretField {
            name: "API_TOKEN".to_owned(),
            value: SecretBytes::from_slice(SENTINEL.as_bytes()),
        },
        SecretField {
            name: "HOST".to_owned(),
            value: SecretBytes::from_slice(b"db.internal"),
        },
    ]));
    let secret_dbg = format!("{secret_payload:?}");
    assert!(!secret_dbg.contains(SENTINEL));
    assert!(!secret_dbg.contains("API_TOKEN"));
    assert!(secret_dbg.contains("[redacted]"));
    let enc = PayloadCodec::encode(&secret_payload).expect("encode secret kv");
    assert!(!format!("{enc:?}").contains(SENTINEL));
    let dec = PayloadCodec::decode_for_secret_kind(enc.expose(), VaultSecretKind::Secret)
        .expect("decode secret kv");
    assert!(!format!("{dec:?}").contains(SENTINEL));
    assert!(!format!("{dec:?}").contains("API_TOKEN"));
    assert_eq!(
        PayloadCodec::decode_for_secret_kind(enc.expose(), VaultSecretKind::Login).unwrap_err(),
        CodecError::KindMismatch
    );

    let login_payload = Payload::Login(LoginBody {
        username: SecretBytes::from_slice(b"alice@example.test"),
        password: SecretBytes::from_slice(SENTINEL.as_bytes()),
        totp: Some(TotpConfig {
            alg: TotpAlg::Sha1,
            digits: 6,
            period_secs: 30,
            secret: SecretBytes::from_slice(b"1234567890123456"),
        }),
        urls: vec![SecretText::new("https://app.example.test/login")],
        recovery_codes: vec![SecretBytes::from_slice(b"CODE-1111")],
        custom_fields: vec![CustomField {
            name: "pin".to_owned(),
            kind: CustomFieldKind::Hidden,
            value: SecretBytes::from_slice(b"9999"),
        }],
        notes: SecretBytes::from_slice(b"work account"),
    });
    assert!(!format!("{login_payload:?}").contains(SENTINEL));
    if let Payload::Login(ref l) = login_payload {
        let cf_dbg = format!("{:?}", l.custom_fields[0]);
        assert!(!cf_dbg.contains("pin"));
        assert!(cf_dbg.contains("[redacted]"));
        let url_dbg = format!("{:?}", l.urls[0]);
        assert!(!url_dbg.contains("app.example.test"));
        assert_eq!(url_dbg, "SecretText([redacted])");
    }
    let enc_login = PayloadCodec::encode(&login_payload).expect("encode login");
    let dec_login =
        PayloadCodec::decode_for_secret_kind(enc_login.expose(), VaultSecretKind::Login)
            .expect("decode login");
    assert_eq!(
        PayloadCodec::encode(&dec_login)
            .expect("re-encode")
            .expose(),
        enc_login.expose()
    );

    let note_body = NoteBody {
        body: SecretBytes::from_slice(SENTINEL.as_bytes()),
        tags: vec![SecretText::new("ops")],
        custom_fields: vec![],
    };
    assert_eq!(format!("{:?}", note_body.tags[0]), "SecretText([redacted])");
    let note = PayloadCodec::encode(&Payload::Note(note_body)).expect("encode note");
    assert!(PayloadCodec::decode_for_secret_kind(note.expose(), VaultSecretKind::Note).is_ok());
}

#[test]
fn payload_codec_certificate_and_key_profiles() {
    // Certificate: valid minimal DER X.509 shape (SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING })
    let mut der_cert = vec![
        0x30, 0x09, 0x30, 0x01, 0x00, 0x30, 0x01, 0x00, 0x03, 0x01, 0x00,
    ];
    let cert_payload = Payload::Certificate(CertificateBody {
        encoding: CertEncoding::Der,
        leaf: der_cert.clone(),
        chain: vec![],
    });
    let enc_cert = PayloadCodec::encode(&cert_payload).expect("encode cert");
    assert!(
        PayloadCodec::decode_for_secret_kind(enc_cert.expose(), VaultSecretKind::Certificate)
            .is_ok()
    );

    // Reject private key markers and PKCS#8 PrivateKeyInfo (SEQUENCE { INTEGER, ... })
    let pkcs8_der = vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x30, 0x01, 0x00];
    assert_eq!(
        PayloadCodec::encode(&Payload::Certificate(CertificateBody {
            encoding: CertEncoding::Der,
            leaf: pkcs8_der,
            chain: vec![],
        }))
        .unwrap_err(),
        CodecError::Refused
    );
    der_cert.extend_from_slice(b"-----BEGIN PRIVATE KEY-----");
    assert_eq!(
        PayloadCodec::encode(&Payload::Certificate(CertificateBody {
            encoding: CertEncoding::Pem,
            leaf: der_cert,
            chain: vec![],
        }))
        .unwrap_err(),
        CodecError::Refused
    );

    // Key: SSH key forbids generic_raw (0x01), accepts parsed components (0x02)
    assert_eq!(
        PayloadCodec::encode(&Payload::Key(KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: "ssh-ed25519".to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"raw")),
        }))
        .unwrap_err(),
        CodecError::Refused
    );
}

#[test]
fn payload_codec_ssh_key_profiles() {
    let mut rsa_pub_blob = Vec::new();
    rsa_pub_blob.extend_from_slice(&7u32.to_be_bytes());
    rsa_pub_blob.extend_from_slice(b"ssh-rsa");
    rsa_pub_blob.extend_from_slice(&3u32.to_be_bytes());
    rsa_pub_blob.extend_from_slice(&[0x01, 0x00, 0x01]);
    rsa_pub_blob.extend_from_slice(&3u32.to_be_bytes());
    rsa_pub_blob.extend_from_slice(&[0x00, 0xBC, 0xBF]);

    let ssh_key = Payload::Key(KeyBody {
        key_usage: KeyUsage::Ssh,
        visibility: KeyVisibility::Private,
        algorithm: "ssh-rsa".to_owned(),
        format: KeyBodyFormat::SshParsed {
            alg: SshKeyAlg::Rsa,
            pub_blob: rsa_pub_blob,
            comment: "deploy@host".to_owned(),
            private: Some(SshPrivateKey::Rsa {
                e_be: SecretBytes::from_slice(&[0x01, 0x00, 0x01]),
                p_be: SecretBytes::from_slice(&[0xD3]),
                q_be: SecretBytes::from_slice(&[0xE5]),
            }),
        },
    });
    if let Payload::Key(ref kb) = ssh_key {
        let fmt_dbg = format!("{:?}", kb.format);
        assert!(!fmt_dbg.contains("deploy@host"));
        assert!(fmt_dbg.contains("[redacted]"));
    }
    let enc_key = PayloadCodec::encode(&ssh_key).expect("encode ssh rsa");
    let dec_key = PayloadCodec::decode_for_secret_kind(enc_key.expose(), VaultSecretKind::Key)
        .expect("decode ssh rsa");
    assert_eq!(
        PayloadCodec::encode(&dec_key).expect("re-encode").expose(),
        enc_key.expose()
    );

    // Ed25519 SSH key correspondence check
    let ed_seed = [0x33u8; 32];
    let ed_pub = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    let mut ed_pub_blob = Vec::new();
    ed_pub_blob.extend_from_slice(&11u32.to_be_bytes());
    ed_pub_blob.extend_from_slice(b"ssh-ed25519");
    ed_pub_blob.extend_from_slice(&32u32.to_be_bytes());
    ed_pub_blob.extend_from_slice(&ed_pub);
    let mut wrong_ed_blob = ed_pub_blob.clone();
    wrong_ed_blob[19] ^= 0x01;
    assert_eq!(
        PayloadCodec::encode(&Payload::Key(KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: "ssh-ed25519".to_owned(),
            format: KeyBodyFormat::SshParsed {
                alg: SshKeyAlg::Ed25519,
                pub_blob: wrong_ed_blob,
                comment: String::new(),
                private: Some(SshPrivateKey::Ed25519 {
                    seed: KeyBytes::new(ed_seed),
                }),
            },
        }))
        .unwrap_err(),
        CodecError::Refused
    );

    // Reject non-canonical RSA (leading zero)
    assert_eq!(
        PayloadCodec::encode(&Payload::Key(KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Private,
            algorithm: "ssh-rsa".to_owned(),
            format: KeyBodyFormat::SshParsed {
                alg: SshKeyAlg::Rsa,
                pub_blob: vec![1, 2, 3],
                comment: String::new(),
                private: Some(SshPrivateKey::Rsa {
                    e_be: SecretBytes::from_slice(&[0x00, 0x01, 0x00, 0x01]),
                    p_be: SecretBytes::from_slice(&[0xD3]),
                    q_be: SecretBytes::from_slice(&[0xE5]),
                }),
            },
        }))
        .unwrap_err(),
        CodecError::Refused
    );
}

#[test]
fn openssh_cert_wire_validation() {
    let ed_seed = [0x33u8; 32];
    let ed_pub = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    let mut ed_pub_blob = Vec::new();
    ed_pub_blob.extend_from_slice(&11u32.to_be_bytes());
    ed_pub_blob.extend_from_slice(b"ssh-ed25519");
    ed_pub_blob.extend_from_slice(&32u32.to_be_bytes());
    ed_pub_blob.extend_from_slice(&ed_pub);

    // OpenSSH certificate strict wire format validation
    let mut ossh_cert = Vec::new();
    let push_ssh_str = |buf: &mut Vec<u8>, s: &[u8]| {
        buf.extend_from_slice(&u32::try_from(s.len()).expect("len fits u32").to_be_bytes());
        buf.extend_from_slice(s);
    };
    push_ssh_str(&mut ossh_cert, b"ssh-ed25519-cert-v01@openssh.com");
    push_ssh_str(&mut ossh_cert, &[0xAA; 32]); // nonce
    push_ssh_str(&mut ossh_cert, &ed_pub); // pubkey
    ossh_cert.extend_from_slice(&1u64.to_be_bytes()); // serial
    ossh_cert.extend_from_slice(&1u32.to_be_bytes()); // type = user cert
    push_ssh_str(&mut ossh_cert, b"deploy-cert"); // key_id
    push_ssh_str(&mut ossh_cert, b""); // valid_principals
    ossh_cert.extend_from_slice(&100u64.to_be_bytes()); // valid_after
    ossh_cert.extend_from_slice(&200u64.to_be_bytes()); // valid_before
    push_ssh_str(&mut ossh_cert, b""); // critical_options
    push_ssh_str(&mut ossh_cert, b""); // extensions
    push_ssh_str(&mut ossh_cert, b""); // reserved
    push_ssh_str(&mut ossh_cert, &ed_pub_blob); // signature_key
    push_ssh_str(&mut ossh_cert, &[0x55; 64]); // signature
    let enc_ossh = PayloadCodec::encode(&Payload::Certificate(CertificateBody {
        encoding: CertEncoding::OpensshCert,
        leaf: ossh_cert.clone(),
        chain: vec![],
    }))
    .expect("valid openssh cert wire");
    assert!(PayloadCodec::decode(enc_ossh.expose()).is_ok());

    let mut bad_ossh = ossh_cert;
    bad_ossh.push(0x00); // trailing byte
    assert_eq!(
        PayloadCodec::encode(&Payload::Certificate(CertificateBody {
            encoding: CertEncoding::OpensshCert,
            leaf: bad_ossh,
            chain: vec![],
        }))
        .unwrap_err(),
        CodecError::Refused
    );
}

#[test]
fn payload_codec_metadata_wrappers_and_size_bounds() {
    let meta_body = SecretMetadataBody {
        path: VaultPath::parse("db/prod").expect("path"),
        folder_id: Some(Id::now_v7()),
        title: SecretText::new("Prod DB"),
        tags: vec![SecretText::new("prod")],
        summary: SecretText::new("primary"),
    };
    assert!(!format!("{:?}", meta_body.title).contains("Prod DB"));
    assert!(!format!("{:?}", meta_body.tags[0]).contains("prod"));
    assert!(!format!("{:?}", meta_body.summary).contains("primary"));
    let meta =
        PayloadCodec::encode(&Payload::SecretMetadata(meta_body)).expect("encode secret meta");
    assert!(PayloadCodec::decode(meta.expose()).is_ok());

    let folder_body = FolderLabelBody {
        name: SecretText::new("Production"),
        icon: SecretText::new("lock"),
        notes: SecretText::new("critical"),
    };
    assert!(!format!("{:?}", folder_body.name).contains("Production"));
    assert!(!format!("{:?}", folder_body.icon).contains("lock"));
    assert!(!format!("{:?}", folder_body.notes).contains("critical"));
    let folder =
        PayloadCodec::encode(&Payload::FolderLabel(folder_body)).expect("encode folder label");
    assert!(PayloadCodec::decode(folder.expose()).is_ok());

    let wdek = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
        dek: KeyBytes::new([0x11; 32]),
    }))
    .expect("encode wrapped dek");
    assert_eq!(wdek.len(), 34);
    assert_eq!(wdek.expose()[0], CODEC_VERSION);
    assert_eq!(wdek.expose()[1], profile_tag::WRAPPED_DEK);
    assert!(PayloadCodec::decode(wdek.expose()).is_ok());

    let backup = PayloadCodec::encode(&Payload::PrincipalKeyBackup(PrincipalKeyBackupBody {
        identity_sk: KeyBytes::new([0x22; 32]),
        encryption_sk: KeyBytes::new([0x33; 32]),
    }))
    .expect("encode key backup");
    assert_eq!(backup.len(), 66);
    assert!(PayloadCodec::decode(backup.expose()).is_ok());

    let local_mk = PayloadCodec::encode(&Payload::WrappedLocalMk(WrappedLocalMkBody {
        local_mk: KeyBytes::new([0x44; 32]),
    }))
    .expect("encode local mk");
    assert_eq!(local_mk.len(), 34);
    assert_eq!(local_mk.expose()[0], CODEC_VERSION);
    assert_eq!(local_mk.expose()[1], profile_tag::WRAPPED_LOCAL_MK);
    assert!(PayloadCodec::decode(local_mk.expose()).is_ok());

    // 64 KiB cap boundary
    let max_opaque = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
        SecretBytes::with_len(65_529),
    )))
    .expect("exact 64 KiB boundary");
    assert_eq!(max_opaque.len(), MAX_PAYLOAD_BYTES);
    assert_eq!(
        PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(SecretBytes::with_len(
            65_530
        ))))
        .unwrap_err(),
        CodecError::TooLarge
    );

    // Trailing bytes rejected
    let mut bad_wdek = wdek.expose().to_vec();
    bad_wdek.push(0x00);
    assert_eq!(
        PayloadCodec::decode(&bad_wdek).unwrap_err(),
        CodecError::TrailingBytes
    );
}

#[test]
fn policy_resolution_and_acl_parsing() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("ts");
    let tid = Id::now_v7();
    assert!(validate_uuid_v7(tid));

    let org_pol = VaultEncryptionPolicy {
        id: Id::now_v7(),
        tenant_id: tid,
        scope_kind: PolicyScopeKind::Tenant,
        scope_id: tid,
        mode_policy: ModePolicy::RequireClientE2ee,
        default_mode: EncryptionMode::ClientE2eeDouble,
        enforce_on_user_vaults: false,
        require_org_escrow: true,
        require_escrow_on_user_vaults: false,
        block_unmigrated_writes: true,
        block_dirty_epoch_writes: true,
        updated_by_kind: ActorKind::System,
        updated_by_id: None,
        created_at: now,
        updated_at: now,
        row_version: 0,
    };

    assert_eq!(
        resolve_mode(
            VaultOwnerKind::Tenant,
            Some(EncryptionMode::ServerSealed),
            Some(&org_pol),
            None
        ),
        Err(PolicyError::OrgRequiresClientE2ee)
    );
    assert_eq!(
        resolve_mode(
            VaultOwnerKind::User,
            Some(EncryptionMode::ServerSealed),
            Some(&org_pol),
            None
        ),
        Ok(EncryptionMode::ServerSealed)
    );
    assert_eq!(
        resolve_mode(VaultOwnerKind::User, None, None, None),
        Ok(EncryptionMode::ClientE2eeDouble)
    );

    let json = encode_canonical_permissions(&[
        VaultCapability::Write,
        VaultCapability::ReadMeta,
        VaultCapability::Write,
    ])
    .expect("encode perms");
    assert_eq!(json, r#"["vault:read_meta","vault:write"]"#);
    assert_eq!(
        parse_canonical_permissions(&json).expect("parse perms"),
        vec![VaultCapability::ReadMeta, VaultCapability::Write]
    );
    assert_eq!(
        parse_canonical_permissions(r#"["vault:unknown"]"#),
        Err(StoreError::CorruptAcl)
    );
    assert_eq!(
        parse_canonical_permissions(r#"["vault:write","vault:read_meta"]"#),
        Err(StoreError::CorruptAcl)
    );
    assert_eq!(
        parse_canonical_permissions("not json"),
        Err(StoreError::CorruptAcl)
    );
}

#[test]
fn audit_hash_chain_and_microsecond_timestamp_floor() {
    let tid = Id::now_v7();
    let uid = Id::now_v7();
    let ts_ns = OffsetDateTime::from_unix_timestamp_nanos(1_800_000_000_123_456_789).expect("ns");
    let formatted = format_rfc3339_micros(ts_ns).expect("format");
    assert!(formatted.ends_with(".123456000Z"));
    let parsed = parse_rfc3339_micros(&formatted).expect("parse");
    assert_eq!(parsed.nanosecond(), 123_456_000);

    let input = VaultAuditInput {
        id: Id::now_v7(),
        tenant_id: Some(tid),
        vault_id: None,
        actor_kind: ActorKind::User,
        actor_id: Some(uid),
        token_id: None,
        action: "vault.created".to_owned(),
        subject_kind: Some("vault".to_owned()),
        subject_id: None,
        outcome: AuditOutcome::Ok,
        ip: None,
        user_agent: None,
        detail_code: None,
        created_at: ts_ns,
    };
    let h1 = VaultAudit::compute_entry_hash(&input, tid, 1, &[0u8; 32]).expect("hash");
    let row = VaultAudit {
        id: input.id,
        chain_scope: tid,
        chain_seq: 1,
        tenant_id: input.tenant_id,
        vault_id: input.vault_id,
        actor_kind: input.actor_kind,
        actor_id: input.actor_id,
        token_id: input.token_id,
        action: input.action.clone(),
        subject_kind: input.subject_kind.clone(),
        subject_id: input.subject_id,
        outcome: input.outcome,
        ip: input.ip.clone(),
        user_agent: input.user_agent.clone(),
        detail_code: input.detail_code.clone(),
        prev_hash: [0u8; 32],
        entry_hash: h1,
        created_at: parsed,
    };
    assert!(row.verify_hash(&[0u8; 32]).is_ok());
    assert_eq!(row.verify_hash(&[1u8; 32]), Err(StoreError::Corrupt));
    let _slug = VaultSlug::parse("my-vault-1").expect("slug");

    let mut bad_audit = input;
    bad_audit.action = "bad\naction".to_owned();
    assert_eq!(bad_audit.validate(), Err(StoreError::Invalid));

    assert_eq!(
        parse_field_manifest(r#"["API_KEY","HOST"]"#).expect("valid manifest"),
        vec!["API_KEY".to_owned(), "HOST".to_owned()]
    );
    assert_eq!(
        parse_field_manifest(r#"["bad\u0000name"]"#),
        Err(StoreError::Corrupt)
    );
    assert_eq!(parse_field_manifest(r#"[""]"#), Err(StoreError::Corrupt));
}

#[test]
fn passkey_codec_cose_and_rp_id_validation() {
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let mut ed_cose = vec![0xA4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    ed_cose.extend_from_slice(verifying_key.as_bytes());

    for pub_key in [verifying_key.as_bytes().to_vec(), ed_cose] {
        let pk = Payload::Passkey(PasskeyBody {
            rp_id: SecretText::new("github.com"),
            rp_name: SecretText::new(SENTINEL),
            user_name: SecretText::new(SENTINEL),
            user_handle: SecretBytes::from_slice(b"uid-42"),
            credential_id: SecretBytes::from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]),
            alg: PasskeyAlg::Ed25519,
            private_key: KeyBytes::new([0x33u8; 32]),
            public_key: pub_key,
            sign_count: 7,
            backup_eligible: true,
            backup_state: false,
            custom_fields: vec![CustomField {
                name: "env".to_owned(),
                kind: CustomFieldKind::Text,
                value: SecretBytes::from_slice(b"prod"),
            }],
        });
        let dbg = format!("{pk:?}");
        assert!(dbg.contains("[redacted]"));
        assert!(!dbg.contains(SENTINEL));
        assert!(!dbg.contains("github.com"));

        let enc = PayloadCodec::encode(&pk).expect("encode ed25519 passkey");
        assert_eq!(enc.expose()[0], CODEC_VERSION);
        assert_eq!(enc.expose()[1], profile_tag::PASSKEY);
        let dec = PayloadCodec::decode_for_secret_kind(enc.expose(), VaultSecretKind::Passkey)
            .expect("decode passkey");
        assert_eq!(
            PayloadCodec::encode(&dec).expect("reencode").expose(),
            enc.expose()
        );
        assert!(
            PayloadCodec::decode_for_secret_kind(enc.expose(), VaultSecretKind::Login).is_err()
        );
    }

    // ES256 (P-256) raw SEC1 + canonical COSE_Key
    let p256_sk = P256SecretKey::from_slice(&[0x44u8; 32]).expect("valid p256 scalar");
    let sec1 = p256_sk.public_key().to_sec1_bytes();
    let mut p256_cose = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    p256_cose.extend_from_slice(&sec1[1..33]);
    p256_cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    p256_cose.extend_from_slice(&sec1[33..65]);

    for pub_key in [sec1.to_vec(), p256_cose] {
        let pk = Payload::Passkey(PasskeyBody {
            rp_id: SecretText::new("auth.example.com"),
            rp_name: SecretText::new("Example"),
            user_name: SecretText::new("alice"),
            user_handle: SecretBytes::from_slice(&[1, 2, 3, 4]),
            credential_id: SecretBytes::from_slice(&[0x10; 24]),
            alg: PasskeyAlg::Es256,
            private_key: KeyBytes::new([0x44u8; 32]),
            public_key: pub_key,
            sign_count: 0,
            backup_eligible: false,
            backup_state: false,
            custom_fields: Vec::new(),
        });
        let enc = PayloadCodec::encode(&pk).expect("encode es256 passkey");
        let dec = PayloadCodec::decode(enc.expose()).expect("decode es256 passkey");
        assert_eq!(
            PayloadCodec::encode(&dec).expect("reencode").expose(),
            enc.expose()
        );
    }

    // Reject zero private key, wrong public key, non-canonical rp_id, and VgUri passkeys check.
}

#[test]
fn passkey_validation_guards_and_vg_uri() {
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let bad_pk = Payload::Passkey(PasskeyBody {
        rp_id: SecretText::new("github.com"),
        rp_name: SecretText::new("GitHub"),
        user_name: SecretText::new("alice"),
        user_handle: SecretBytes::from_slice(b"uid"),
        credential_id: SecretBytes::from_slice(&[1, 2, 3]),
        alg: PasskeyAlg::Ed25519,
        private_key: KeyBytes::zeroed(),
        public_key: verifying_key.as_bytes().to_vec(),
        sign_count: 0,
        backup_eligible: false,
        backup_state: false,
        custom_fields: Vec::new(),
    });
    assert!(PayloadCodec::encode(&bad_pk).is_err());

    let mismatch_pk = Payload::Passkey(PasskeyBody {
        rp_id: SecretText::new("github.com"),
        rp_name: SecretText::new("GitHub"),
        user_name: SecretText::new("alice"),
        user_handle: SecretBytes::from_slice(b"uid"),
        credential_id: SecretBytes::from_slice(&[1, 2, 3]),
        alg: PasskeyAlg::Ed25519,
        private_key: KeyBytes::new([0x33u8; 32]),
        public_key: vec![0xAA; 32],
        sign_count: 0,
        backup_eligible: false,
        backup_state: false,
        custom_fields: Vec::new(),
    });
    assert!(PayloadCodec::encode(&mismatch_pk).is_err());

    assert!(validate_rp_id("localhost").is_ok());
    assert!(validate_rp_id("sub.example-1.org").is_ok());
    assert!(validate_rp_id("Example.com").is_err());
    assert!(validate_rp_id("127.0.0.1").is_err());
    assert!(validate_rp_id("https://example.com").is_err());
    assert!(validate_rp_id("example.com.").is_err());

    let uri = VgUri::parse("vg://my-vault/passkeys/web/github#user_name").expect("passkey uri");
    assert_eq!(uri.kind, VaultSecretKind::Passkey);
    assert_eq!(
        uri.to_string(),
        "vg://my-vault/passkeys/web/github#user_name"
    );
}

#[test]
fn attachment_meta_and_codec_v2_extended_whitelist() {
    let meta = Payload::AttachmentMeta(AttachmentMetaBody {
        filename: SecretText::new("tls-backup_01.tar.gz"),
        content_type: "application/gzip".to_owned(),
        byte_len: 1_048_576,
        sha256: [0x5A; 32],
    });
    let enc = PayloadCodec::encode(&meta).expect("encode attachment meta");
    assert_eq!(enc.expose()[0], CODEC_VERSION);
    assert_eq!(enc.expose()[1], profile_tag::ATTACHMENT_META);
    let dec_meta = PayloadCodec::decode(enc.expose()).expect("decode meta");
    assert_eq!(
        PayloadCodec::encode(&dec_meta).expect("reencode").expose(),
        enc.expose()
    );

    for bad_name in ["", ".", "..", "a/b", "a\\b", "c:d", "bad\x00name"] {
        let bad = Payload::AttachmentMeta(AttachmentMetaBody {
            filename: SecretText::new(bad_name),
            content_type: "text/plain".to_owned(),
            byte_len: 10,
            sha256: [0x11; 32],
        });
        assert!(PayloadCodec::encode(&bad).is_err(), "accepted {bad_name:?}");
    }
}

#[test]
fn codec_v2_extended_whitelist_and_rejections() {
    // CODEC_VERSION = 2: Secret + CustomFields (hotp = None)
    let ext_secret = Payload::Extended {
        inner: Box::new(Payload::Secret(SecretBody::Opaque(
            SecretBytes::from_slice(SENTINEL.as_bytes()),
        ))),
        custom_fields: vec![CustomField {
            name: "token_id".to_owned(),
            kind: CustomFieldKind::Text,
            value: SecretBytes::from_slice(b"tok_123"),
        }],
        hotp: None,
        urls: Vec::new(),
        notes: SecretBytes::new(Vec::new()),
    };
    let enc_ext = PayloadCodec::encode(&ext_secret).expect("encode v2 secret");
    assert_eq!(enc_ext.expose()[0], CODEC_VERSION_V2);
    let dec_ext = PayloadCodec::decode_for_secret_kind(enc_ext.expose(), VaultSecretKind::Secret)
        .expect("decode v2 secret");
    assert_eq!(
        PayloadCodec::encode(&dec_ext).expect("reencode").expose(),
        enc_ext.expose()
    );

    // CODEC_VERSION = 2: Login + HotpConfig (custom_fields = [])
    let ext_login = Payload::Extended {
        inner: Box::new(Payload::Login(LoginBody {
            username: SecretBytes::from_slice(b"ops"),
            password: SecretBytes::from_slice(SENTINEL.as_bytes()),
            totp: None,
            urls: vec![],
            recovery_codes: vec![],
            custom_fields: vec![],
            notes: SecretBytes::from_slice(b""),
        })),
        custom_fields: Vec::new(),
        hotp: Some(HotpConfig {
            alg: TotpAlg::Sha256,
            digits: 8,
            counter: 42,
            secret: SecretBytes::from_slice(b"12345678901234567890"),
        }),
        urls: Vec::new(),
        notes: SecretBytes::new(Vec::new()),
    };
    let enc_hotp = PayloadCodec::encode(&ext_login).expect("encode v2 login hotp");
    assert_eq!(enc_hotp.expose()[0], CODEC_VERSION_V2);
    let dec_hotp = PayloadCodec::decode_for_secret_kind(enc_hotp.expose(), VaultSecretKind::Login)
        .expect("decode v2 login hotp");
    assert_eq!(
        PayloadCodec::encode(&dec_hotp).expect("reencode").expose(),
        enc_hotp.expose()
    );

    // Reject disallowed Extended combinations: Note inside Extended, nested Extended, HOTP on Secret
    let bad_note = Payload::Extended {
        inner: Box::new(Payload::Note(NoteBody {
            body: SecretBytes::from_slice(b"hi"),
            tags: vec![],
            custom_fields: vec![],
        })),
        custom_fields: vec![CustomField {
            name: "a".to_owned(),
            kind: CustomFieldKind::Text,
            value: SecretBytes::from_slice(b"b"),
        }],
        hotp: None,
        urls: Vec::new(),
        notes: SecretBytes::new(Vec::new()),
    };
    assert!(PayloadCodec::encode(&bad_note).is_err());

    let bad_hotp_on_secret = Payload::Extended {
        inner: Box::new(Payload::Secret(SecretBody::Opaque(
            SecretBytes::from_slice(b"abc"),
        ))),
        custom_fields: vec![],
        hotp: Some(HotpConfig {
            alg: TotpAlg::Sha1,
            digits: 6,
            counter: 0,
            secret: SecretBytes::from_slice(b"12345678901234567890"),
        }),
        urls: Vec::new(),
        notes: SecretBytes::new(Vec::new()),
    };
    assert!(PayloadCodec::encode(&bad_hotp_on_secret).is_err());

    let nested = Payload::Extended {
        inner: Box::new(ext_secret),
        custom_fields: vec![CustomField {
            name: "outer".to_owned(),
            kind: CustomFieldKind::Text,
            value: SecretBytes::from_slice(b"x"),
        }],
        hotp: None,
        urls: Vec::new(),
        notes: SecretBytes::new(Vec::new()),
    };
    assert!(PayloadCodec::encode(&nested).is_err());
}

fn make_png(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, width, height);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().expect("png header");
    let pixels = vec![0xAAu8; (width as usize) * (height as usize) * 4];
    writer.write_image_data(&pixels).expect("png pixels");
    drop(writer);
    out
}

fn insert_png_chunk_before_iend(png_bytes: &[u8], chunk_type: [u8; 4], data: &[u8]) -> Vec<u8> {
    // Minimal PNG ends with 12-byte IEND chunk (0 length + "IEND" + CRC).
    let iend_pos = png_bytes.len() - 12;
    let mut out = Vec::with_capacity(png_bytes.len() + data.len() + 12);
    out.extend_from_slice(&png_bytes[..iend_pos]);
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    // Recompute CRC-32 over chunk_type + data.
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^= 0xFFFF_FFFF;
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(&png_bytes[iend_pos..]);
    out
}

const JPEG_2X2_HEX: &str = "ffd8ffe000104a46494600010100000100010000ffdb004300080606070605080707070909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837292c30313434341f27393d38323c2e333432ffdb0043010909090c0b0c180d0d1832211c213232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232ffc00011080002000203012200021101031101ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f008e8a28af903f373fffd9";

#[test]
fn icon_registry_normalization_strips_metadata_and_blocks_oversized() {
    assert_eq!(BUILTIN_ICONS.len(), 16);
    assert!(is_builtin_icon("dragon"));
    assert!(is_builtin_icon("passkey"));
    assert!(!is_builtin_icon("not-an-icon"));

    // Reject non-image / oversized / SVG / GIF inputs.
    assert_eq!(validate_and_normalize_icon(b""), Err(IconError::Empty));
    assert_eq!(
        validate_and_normalize_icon(b"<svg/>"),
        Err(IconError::UnsupportedFormat)
    );
    assert_eq!(
        validate_and_normalize_icon(b"GIF89a\x01\x00\x01\x00"),
        Err(IconError::UnsupportedFormat)
    );
    let oversized_png = make_png(257, 4);
    assert_eq!(
        validate_and_normalize_icon(&oversized_png),
        Err(IconError::InvalidDimensions)
    );

    // Valid PNG with embedded tEXt chunk -> stripped cleanly into canonical RGBA8 PNG.
    let raw_png = make_png(4, 4);
    let with_text = insert_png_chunk_before_iend(&raw_png, *b"tEXt", b"Comment\x00secret_leak");
    let norm = validate_and_normalize_icon(&with_text).expect("normalize png");
    assert_eq!(norm.width, 4);
    assert_eq!(norm.height, 4);
    assert!(
        !norm
            .png_bytes
            .windows(4)
            .any(|w| w == b"tEXt" || w == b"zTXt" || w == b"eXIf" || w == b"iCCP")
    );
    assert_eq!(
        norm.sha256,
        <[u8; 32]>::from(Sha256::digest(&norm.png_bytes))
    );

    // Valid 2x2 baseline JPEG -> decoded & normalized to canonical PNG.
    let mut jpeg = Vec::with_capacity(JPEG_2X2_HEX.len() / 2);
    for i in (0..JPEG_2X2_HEX.len()).step_by(2) {
        jpeg.push(u8::from_str_radix(&JPEG_2X2_HEX[i..i + 2], 16).expect("hex"));
    }
    let norm_jpg = validate_and_normalize_icon(&jpeg).expect("normalize jpeg");
    assert_eq!((norm_jpg.width, norm_jpg.height), (2, 2));
    assert!(norm_jpg.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let icon = VaultIcon::custom_png(
        Id::now_v7(),
        Id::now_v7(),
        Id::now_v7(),
        Some(VaultSlug::parse("my-icon").expect("slug")),
        norm_jpg,
        OffsetDateTime::UNIX_EPOCH,
    );
    assert_eq!(icon.kind, VaultIconKind::CustomPng);
    assert!(icon.validate().is_ok());
}

#[test]
fn agent_policy_matcher_and_evaluator_security_rules() {
    let tid = Id::now_v7();
    let vid = Id::now_v7();
    let f_root = Id::now_v7();
    let f_leaf = Id::now_v7();
    let iid = Id::now_v7();
    let p_allow_id = Id::now_v7();
    let p_deny_id = Id::now_v7();
    let now = OffsetDateTime::UNIX_EPOCH;

    // Banned shells, interpreters, wildcards, and relative commands must be rejected.
    for bad_cmd in [
        "/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/python3",
        "/usr/bin/node",
        "/usr/bin/env",
        "/usr/bin/*",
        "psql",
        "./psql",
    ] {
        assert!(
            AgentPolicyMatcher::validate_command_path(bad_cmd).is_err(),
            "{bad_cmd}"
        );
    }
    assert!(AgentPolicyMatcher::validate_command_path("/usr/bin/psql").is_ok());

    let allow = VaultAgentPolicy {
        id: p_allow_id,
        tenant_id: tid,
        vault_id: vid,
        name: "allow-prod-psql".to_owned(),
        description: None,
        effect: GrantEffect::Allow,
        folder_id: Some(f_root),
        include_subfolders: true,
        secret_id: None,
        path_pattern: Some("prod/**".to_owned()),
        tag_key: Some("env".to_owned()),
        tag_value: Some("prod".to_owned()),
        allowed_fields: vec!["*".to_owned()],
        can_use: true,
        can_read_meta: true,
        can_reveal: true,
        can_write: false,
        allowed_commands: vec!["/usr/bin/psql".to_owned()],
        priority: 10,
        disabled: false,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let token = VaultAgentToken {
        id: Id::now_v7(),
        tenant_id: tid,
        vault_id: vid,
        label: "ci".to_owned(),
        token_prefix: "vgc_AbCdEfGh1234".to_owned(),
        token_hash: KeyBytes::new([0x11; 32]),
        policy_ids: vec![p_allow_id],
        expires_at: None,
        max_uses: Some(5),
        used_count: 0,
        last_used_at: None,
        created_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let path = VaultPath::parse("prod/db/primary").expect("path");
    let tags = vec![("env".to_owned(), "prod".to_owned())];

    // Normal password reveal & UseSecret with /usr/bin/psql succeed; `"*"` blocks `private_key`!
    let ctx_ok = AgentPolicyEvalContext {
        tenant_id: tid,
        vault_id: vid,
        secret_id: Some(iid),
        secret_path: Some(&path),
        folder_ancestors: &[f_leaf, f_root],
        tags: &tags,
        capability: AgentCapability::UseSecret,
        field_name: Some("password"),
        command: Some("/usr/bin/psql"),
    };
    assert_eq!(
        evaluate_agent_policies(&token, std::slice::from_ref(&allow), &ctx_ok).effect,
        GrantEffect::Allow
    );

    let mut ctx_priv = ctx_ok.clone();
    ctx_priv.capability = AgentCapability::ReadSecret;
    ctx_priv.field_name = Some("private_key");
    ctx_priv.command = None;
    assert_eq!(
        evaluate_agent_policies(&token, std::slice::from_ref(&allow), &ctx_priv).effect,
        GrantEffect::Deny
    );

    // Deny overrides allow even if allow priority is higher.
    let deny = VaultAgentPolicy {
        id: p_deny_id,
        tenant_id: tid,
        vault_id: vid,
        name: "deny-leaf".to_owned(),
        description: None,
        effect: GrantEffect::Deny,
        folder_id: Some(f_leaf),
        include_subfolders: false,
        secret_id: None,
        path_pattern: None,
        tag_key: None,
        tag_value: None,
        allowed_fields: vec!["*".to_owned()],
        can_use: true,
        can_read_meta: true,
        can_reveal: true,
        can_write: true,
        allowed_commands: Vec::new(),
        priority: 1,
        disabled: false,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    assert_eq!(
        evaluate_agent_policies(&token, &[allow.clone(), deny], &ctx_ok).effect,
        GrantEffect::Deny
    );

    // Missing bound policy fails closed.
    let mut missing_token = VaultAgentToken {
        id: token.id,
        tenant_id: token.tenant_id,
        vault_id: token.vault_id,
        label: token.label.clone(),
        token_prefix: token.token_prefix.clone(),
        token_hash: KeyBytes::new(*token.token_hash.expose()),
        policy_ids: token.policy_ids.clone(),
        expires_at: token.expires_at,
        max_uses: token.max_uses,
        used_count: token.used_count,
        last_used_at: token.last_used_at,
        created_at: token.created_at,
        revoked_at: token.revoked_at,
        row_version: token.row_version,
    };
    missing_token.policy_ids.push(Id::now_v7());
    assert_eq!(
        evaluate_agent_policies(&missing_token, std::slice::from_ref(&allow), &ctx_ok).effect,
        GrantEffect::Deny
    );

    // Hardening regressions:
    // 1. VaultIconKind as_str/parse == "built_in", redacted Debug on VaultIcon/VaultPasskeyIndex, sha256 check
    assert_eq!(VaultIconKind::BuiltIn.as_str(), "built_in");
    assert_eq!(VaultIconKind::parse("built_in"), Ok(VaultIconKind::BuiltIn));
    assert!(VaultIconKind::parse("builtin").is_err());

    let norm_png = validate_and_normalize_icon(&make_png(4, 4)).expect("png");
    let mut bad_sha_icon = VaultIcon::custom_png(
        Id::now_v7(),
        tid,
        vid,
        None,
        norm_png,
        OffsetDateTime::UNIX_EPOCH,
    );
    let icon_dbg = format!("{bad_sha_icon:?}");
    assert!(icon_dbg.contains("bytes_len"));
    bad_sha_icon.sha256 = Some([0xFF; 32]);
    assert_eq!(bad_sha_icon.validate(), Err(StoreError::Invalid));

    // Fixed IDs keep UUID text from accidentally matching the HMAC byte values.
    let pk_idx = vaelguard_core::VaultPasskeyIndex {
        secret_id: Id::from_u128(1),
        tenant_id: Id::from_u128(2),
        vault_id: Id::from_u128(3),
        dek_epoch: 1,
        rp_id_hmac: [0xAB; 32],
        cred_id_hmac: [0xCD; 32],
    };
    let idx_dbg = format!("{pk_idx:?}");
    assert!(idx_dbg.contains("rp_id_hmac: \"[redacted]\""));
    assert!(idx_dbg.contains("cred_id_hmac: \"[redacted]\""));
    assert!(!idx_dbg.contains("171"));
    assert!(!idx_dbg.contains("205"));

    // 2. Strict PNG CRC + JPEG EOI checks
    let mut bad_crc_png = make_png(4, 4);
    let last = bad_crc_png.len() - 1;
    bad_crc_png[last] ^= 0x01;
    assert_eq!(
        validate_and_normalize_icon(&bad_crc_png),
        Err(IconError::DecodeFailed)
    );

    let mut jpeg = Vec::with_capacity(JPEG_2X2_HEX.len() / 2);
    for i in (0..JPEG_2X2_HEX.len()).step_by(2) {
        jpeg.push(u8::from_str_radix(&JPEG_2X2_HEX[i..i + 2], 16).expect("hex"));
    }
    let mut jpeg_trailing = jpeg.clone();
    jpeg_trailing.extend_from_slice(b"trailing");
    assert_eq!(
        validate_and_normalize_icon(&jpeg_trailing),
        Err(IconError::DecodeFailed)
    );
    let jpeg_no_eoi = &jpeg[..jpeg.len() - 2];
    assert_eq!(
        validate_and_normalize_icon(jpeg_no_eoi),
        Err(IconError::DecodeFailed)
    );

    // 3. Policy matcher hardening: command wrappers/suffixes/versioned interpreters, non-exec command,
    //    item_id/item_path requirement, field_name: None deny, corrupt Deny fail-closed.
    for banned in [
        "/usr/bin/perl5.38",
        "/usr/bin/ruby3.3",
        "/usr/bin/node20",
        "/usr/bin/php8.3",
        "/usr/bin/lua5.4",
        "/usr/bin/bash5",
        "/usr/bin/zsh5.9",
        "/usr/bin/pwsh7",
        "/usr/bin/bash.bat",
        "/usr/bin/cmd.cmd",
        "/usr/bin/pwsh.ps1",
        "/usr/bin/wscript.exe",
        "/usr/bin/cscript.exe",
        "/usr/bin/mshta.exe",
        "/usr/bin/perl.exe",
        "/usr/bin/luajit",
        "/usr/bin/deno",
        "/usr/bin/bun",
        "/usr/bin/expect",
        "/usr/bin/tclsh",
        "/usr/bin/xargs",
        "/usr/bin/timeout",
        "/usr/bin/stdbuf",
        "/usr/bin/nohup",
    ] {
        assert!(
            AgentPolicyMatcher::validate_command_path(banned).is_err(),
            "failed to reject {banned}"
        );
    }

    let mut allow_read = allow.clone();
    allow_read.can_reveal = true;
    let mut ctx_read_with_cmd = ctx_ok.clone();
    ctx_read_with_cmd.capability = AgentCapability::ReadSecret;
    ctx_read_with_cmd.command = Some("/usr/bin/psql");
    assert_eq!(
        evaluate_agent_policies(
            &token,
            std::slice::from_ref(&allow_read),
            &ctx_read_with_cmd
        )
        .effect,
        GrantEffect::Deny
    );

    let mut ctx_missing_path = ctx_ok.clone();
    ctx_missing_path.capability = AgentCapability::ReadSecret;
    ctx_missing_path.secret_path = None;
    ctx_missing_path.command = None;
    assert_eq!(
        evaluate_agent_policies(&token, std::slice::from_ref(&allow_read), &ctx_missing_path)
            .effect,
        GrantEffect::Deny
    );

    // Deny with specific field still denies field_name: None
    let mut field_deny = allow_read.clone();
    field_deny.id = p_deny_id;
    field_deny.effect = GrantEffect::Deny;
    field_deny.allowed_fields = vec!["password".to_owned()];
    field_deny.allowed_commands = Vec::new();
    let mut ctx_none_field = ctx_ok.clone();
    ctx_none_field.capability = AgentCapability::ReadSecret;
    ctx_none_field.field_name = None;
    ctx_none_field.command = None;
    let mut allow_star = allow_read.clone();
    allow_star.allowed_fields = vec!["*".to_owned()];
    assert_eq!(
        evaluate_agent_policies(&token, &[allow_star.clone(), field_deny], &ctx_none_field).effect,
        GrantEffect::Deny
    );

    // ReadMeta with item_path == None fails closed when any active Deny carries path_pattern
    let mut path_deny = allow_read.clone();
    path_deny.id = Id::now_v7();
    path_deny.effect = GrantEffect::Deny;
    path_deny.path_pattern = Some("prod/**".to_owned());
    let mut allow_meta = allow_read;
    allow_meta.path_pattern = None;
    let ctx_meta_no_path = AgentPolicyEvalContext {
        tenant_id: tid,
        vault_id: vid,
        secret_id: None,
        secret_path: None,
        folder_ancestors: &[f_leaf, f_root],
        tags: &tags,
        capability: AgentCapability::ReadMeta,
        field_name: None,
        command: None,
    };
    assert_eq!(
        evaluate_agent_policies(&token, &[allow_meta, path_deny], &ctx_meta_no_path).effect,
        GrantEffect::Deny
    );

    // Unbound corrupt Deny policy fails closed in find_matching_deny
    let mut corrupt_deny = allow.clone();
    corrupt_deny.id = Id::now_v7();
    corrupt_deny.effect = GrantEffect::Deny;
    corrupt_deny.allowed_commands = vec!["/bin/sh".to_owned()];
    assert_eq!(
        evaluate_agent_policies(&token, &[allow, corrupt_deny], &ctx_ok).effect,
        GrantEffect::Deny
    );
}

#[test]
fn key_kind_and_secret_link_kind_contracts() {
    let all = [
        KeyKind::Rsa2048,
        KeyKind::Rsa3072,
        KeyKind::Rsa4096,
        KeyKind::EcP256,
        KeyKind::EcP384,
        KeyKind::EcP521,
        KeyKind::Ed25519,
        KeyKind::X25519,
        KeyKind::Symmetric128,
        KeyKind::Symmetric192,
        KeyKind::Symmetric256,
    ];
    for (idx, kind) in all.iter().enumerate() {
        let byte = kind.to_byte();
        assert_eq!(usize::from(byte), idx + 1);
        assert_eq!(KeyKind::from_byte(byte), Some(*kind));
        assert_eq!(KeyKind::parse(kind.as_str()), Ok(*kind));
    }
    assert_eq!(KeyKind::from_byte(0), None);
    assert_eq!(KeyKind::from_byte(12), None);
    assert!(KeyKind::parse("rsa-1024").is_err());

    assert!(!KeyKind::Ed25519.is_fips_allowed());
    assert!(!KeyKind::X25519.is_fips_allowed());
    assert!(KeyKind::Rsa2048.is_fips_allowed());
    assert!(KeyKind::EcP384.is_fips_allowed());
    assert!(KeyKind::Symmetric256.is_fips_allowed());
    assert_eq!(KeyKind::Symmetric128.symmetric_byte_len(), Some(16));
    assert_eq!(KeyKind::Symmetric192.symmetric_byte_len(), Some(24));
    assert_eq!(KeyKind::Symmetric256.symmetric_byte_len(), Some(32));
    assert_eq!(KeyKind::EcP256.symmetric_byte_len(), None);

    assert!(
        KeyKind::Ed25519
            .validate_for_usage(KeyUsage::Ssh, false)
            .is_ok()
    );
    assert!(
        KeyKind::Ed25519
            .validate_for_usage(KeyUsage::Ssh, true)
            .is_err()
    );
    assert!(
        KeyKind::X25519
            .validate_for_usage(KeyUsage::Age, false)
            .is_ok()
    );
    assert!(
        KeyKind::X25519
            .validate_for_usage(KeyUsage::Age, true)
            .is_err()
    );
    assert!(
        KeyKind::EcP256
            .validate_for_usage(KeyUsage::Age, false)
            .is_err()
    );
    assert!(
        KeyKind::Symmetric256
            .validate_for_usage(KeyUsage::Symmetric, true)
            .is_ok()
    );
    assert!(
        KeyKind::Symmetric256
            .validate_for_usage(KeyUsage::Tls, true)
            .is_err()
    );

    assert_eq!(SecretLinkKind::Passphrase.as_str(), "passphrase");
    assert_eq!(
        SecretLinkKind::parse("passphrase"),
        Ok(SecretLinkKind::Passphrase)
    );
    assert_eq!(SecretLinkKind::LoginPasskey.as_str(), "login_passkey");
    assert_eq!(
        SecretLinkKind::parse("login_passkey"),
        Ok(SecretLinkKind::LoginPasskey)
    );
}

#[test]
fn slugify_segment_and_canonical_path_rules() {
    assert_eq!(
        slugify_segment("  Prod US (East)! ").unwrap(),
        "prod-us-east"
    );
    assert_eq!(slugify_segment("..hidden..").unwrap(), "hidden");
    assert!(slugify_segment("").is_err());
    assert!(slugify_segment(".").is_err());
    assert!(slugify_segment("..").is_err());
    assert!(slugify_segment("///...---").is_err());
    assert!(slugify_segment("\x00\x01").is_err());

    let long = "a".repeat(200);
    let slug = slugify_segment(&long).unwrap();
    assert_eq!(slug.len(), 128);

    let p = derive_canonical_path(&["Infra", "Prod US"], "DB Root Password").unwrap();
    assert_eq!(p.as_str(), "infra/prod-us/db-root-password");

    let root_p = derive_canonical_path(&[], "My API Key").unwrap();
    assert_eq!(root_p.as_str(), "my-api-key");

    let max_folders = ["f"; MAX_FOLDER_DEPTH];
    assert!(derive_canonical_path(&max_folders, "item").is_ok());
    let too_deep = ["f"; MAX_FOLDER_DEPTH + 1];
    assert_eq!(
        derive_canonical_path(&too_deep, "item"),
        Err(UriError::InvalidPath)
    );
}

#[test]
fn codec_v3_secret_urls_notes_login_username_and_dto_roundtrip() {
    use vaelguard_core::api::{VaultPayloadDto, WireSecretText};

    // v3 Secret with urls + notes + empty custom_fields
    let v3_secret = Payload::Extended {
        inner: Box::new(Payload::Secret(SecretBody::Opaque(
            SecretBytes::from_slice(SENTINEL.as_bytes()),
        ))),
        custom_fields: vec![],
        hotp: None,
        urls: vec![SecretText::new(format!("https://{SENTINEL}.example"))],
        notes: SecretBytes::from_slice(format!("note-{SENTINEL}").as_bytes()),
    };
    let dbg = format!("{v3_secret:?}");
    assert!(dbg.contains("[redacted]"));
    assert!(!dbg.contains(SENTINEL));

    let enc = PayloadCodec::encode(&v3_secret).expect("encode v3");
    assert_eq!(enc.expose()[0], CODEC_VERSION_V3);
    let dec = PayloadCodec::decode_for_secret_kind(enc.expose(), VaultSecretKind::Secret)
        .expect("decode v3");
    assert_eq!(
        PayloadCodec::encode(&dec).expect("reencode v3").expose(),
        enc.expose()
    );

    // DTO round-trip through from_payload and into_payload
    let dto = VaultPayloadDto::from_payload(dec).expect("from_payload v3");
    let dto_json = serde_json::to_string(&dto).expect("serialize v3 dto");
    let dto_back: VaultPayloadDto = serde_json::from_str(&dto_json).expect("deserialize v3 dto");
    let payload_back = dto_back.into_payload().expect("into_payload v3");
    assert_eq!(
        PayloadCodec::encode(&payload_back).unwrap().expose(),
        enc.expose()
    );

    // v3 wire bytes with empty urls && empty notes MUST be rejected
    let mut bad_v3 = vec![
        CODEC_VERSION_V3,
        profile_tag::SECRET,
        0x00,
        1,
        0,
        0,
        0,
        b'x', // Opaque("x")
        0,    // 0 custom fields
        0,    // 0 urls
        0,
        0,
        0,
        0, // empty notes
    ];
    assert_eq!(
        PayloadCodec::decode(&bad_v3).unwrap_err(),
        CodecError::Refused
    );
    bad_v3[1] = profile_tag::LOGIN;
    assert_eq!(
        PayloadCodec::decode(&bad_v3).unwrap_err(),
        CodecError::Refused
    );

    // Empty LoginBody.username is rejected on both encode & decode & DTO
    let empty_login = Payload::Login(LoginBody {
        username: SecretBytes::from_slice(b""),
        password: SecretBytes::from_slice(b"pw"),
        totp: None,
        urls: vec![],
        recovery_codes: vec![],
        custom_fields: vec![],
        notes: SecretBytes::from_slice(b""),
    });
    assert_eq!(PayloadCodec::encode(&empty_login), Err(CodecError::Refused));

    let ws_dto = VaultPayloadDto::Login(vaelguard_core::api::LoginPayloadDto {
        username: WireSecretText::from_str_slice("   "),
        password: WireSecretText::from_str_slice("pw"),
        totp: None,
        hotp: None,
        urls: vec![],
        recovery_codes: vec![],
        custom_fields: vec![],
        notes: WireSecretText::default(),
    });
    assert_eq!(ws_dto.into_payload().unwrap_err(), CodecError::Refused);
}

#[test]
fn unified_key_material_codec_and_redaction() {
    use pkcs8::EncodePublicKey;

    // Symmetric256
    let sym = Payload::Key(KeyBody {
        key_usage: KeyUsage::Symmetric,
        visibility: KeyVisibility::Private,
        algorithm: KeyKind::Symmetric256.as_str().to_owned(),
        format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
            key_kind: KeyKind::Symmetric256,
            public_key: None,
            private_key: Some(SecretBytes::from_slice(&[0xAB; 32])),
            comment: SENTINEL.to_owned(),
        }),
    });
    let sym_dbg = format!("{sym:?}");
    assert!(sym_dbg.contains("[redacted]"));
    assert!(!sym_dbg.contains(SENTINEL));
    let sym_enc = PayloadCodec::encode(&sym).expect("encode symmetric unified");
    let sym_dec = PayloadCodec::decode(sym_enc.expose()).expect("decode symmetric unified");
    assert_eq!(
        PayloadCodec::encode(&sym_dec).unwrap().expose(),
        sym_enc.expose()
    );

    // P-256 TLS keypair (SPKI + PKCS#8)
    let p256_sk = P256SecretKey::from_slice(&[0x11; 32]).unwrap();
    let p256_spki = p256_sk.public_key().to_public_key_der().unwrap();
    let p256_pkcs8 = pkcs8::EncodePrivateKey::to_pkcs8_der(&p256_sk).unwrap();
    let tls_key = Payload::Key(KeyBody {
        key_usage: KeyUsage::Tls,
        visibility: KeyVisibility::Private,
        algorithm: KeyKind::EcP256.as_str().to_owned(),
        format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
            key_kind: KeyKind::EcP256,
            public_key: Some(p256_spki.as_bytes().to_vec()),
            private_key: Some(SecretBytes::from_slice(p256_pkcs8.as_bytes())),
            comment: "tls".to_owned(),
        }),
    });
    let tls_enc = PayloadCodec::encode(&tls_key).expect("encode tls p256");
    let tls_dec = PayloadCodec::decode(tls_enc.expose()).expect("decode tls p256");
    assert_eq!(
        PayloadCodec::encode(&tls_dec).unwrap().expose(),
        tls_enc.expose()
    );

    // Mismatched P-256 SPKI vs PKCS#8 fails with CodecError::Refused
    let other_spki = P256SecretKey::from_slice(&[0x22; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    let bad_tls = Payload::Key(KeyBody {
        key_usage: KeyUsage::Tls,
        visibility: KeyVisibility::Private,
        algorithm: KeyKind::EcP256.as_str().to_owned(),
        format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
            key_kind: KeyKind::EcP256,
            public_key: Some(other_spki.as_bytes().to_vec()),
            private_key: Some(SecretBytes::from_slice(p256_pkcs8.as_bytes())),
            comment: String::new(),
        }),
    });
    assert_eq!(
        PayloadCodec::encode(&bad_tls).unwrap_err(),
        CodecError::Refused
    );
}

#[test]
fn pgp_public_blob_rejects_private_key_markers_for_both_visibilities() {
    let valid_pub =
        b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBF...\n-----END PGP PUBLIC KEY BLOCK-----";
    let priv_markers: [&[u8]; 6] = [
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...\n-----END PGP PRIVATE KEY BLOCK-----",
        b"-----begin pgp private key block-----\nlQOYBF...\n-----end pgp private key block-----",
        b"openssh-key-v1\0bad",
        &[0x95, 0x01, 0x04, 0x00],
        &[0xC5, 0x01, 0x04, 0x00],
        &[0xC7, 0x01, 0x04, 0x00],
    ];

    for visibility in [KeyVisibility::Public, KeyVisibility::Private] {
        let make_priv = || {
            (visibility == KeyVisibility::Private)
                .then(|| SecretBytes::from_slice(b"pgp-secret-material"))
        };

        // Valid PGP public key block succeeds for both Public and Private visibility.
        let ok_payload = Payload::Key(KeyBody {
            key_usage: KeyUsage::Pgp,
            visibility,
            algorithm: KeyKind::Rsa4096.as_str().to_owned(),
            format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                key_kind: KeyKind::Rsa4096,
                public_key: Some(valid_pub.to_vec()),
                private_key: make_priv(),
                comment: String::new(),
            }),
        });
        let encoded = PayloadCodec::encode(&ok_payload).expect("valid PGP public key encodes");
        assert!(PayloadCodec::decode(encoded.expose()).is_ok());

        for bad_pub in priv_markers {
            let bad_payload = Payload::Key(KeyBody {
                key_usage: KeyUsage::Pgp,
                visibility,
                algorithm: KeyKind::Rsa4096.as_str().to_owned(),
                format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                    key_kind: KeyKind::Rsa4096,
                    public_key: Some(bad_pub.to_vec()),
                    private_key: make_priv(),
                    comment: String::new(),
                }),
            });
            assert_eq!(
                PayloadCodec::encode(&bad_payload).unwrap_err(),
                CodecError::Refused,
                "PGP {visibility:?} must refuse private marker in public_key"
            );
        }
    }
}
