//! Integration contract tests for `vaelsguard-core`.

use ed25519_dalek::SigningKey;
use time::OffsetDateTime;
use vaelsguard_core::{
    ActorKind, AuditOutcome, CODEC_VERSION, CertEncoding, CertificateBody, CodecError, CustomField,
    CustomFieldKind, EncryptionMode, FolderLabelBody, Id, ItemMetadataBody, KeyBody, KeyBodyFormat,
    KeyBytes, KeyUsage, KeyVisibility, LoginBody, MAX_PAYLOAD_BYTES, ModePolicy, NoteBody, Payload,
    PayloadCodec, PolicyError, PolicyScopeKind, PrincipalKeyBackupBody, SecretBody, SecretBytes,
    SecretField, SecretText, SshKeyAlg, SshPrivateKey, StoreError, TotpAlg, TotpConfig, UriError,
    VaultAudit, VaultAuditInput, VaultCapability, VaultEncryptionPolicy, VaultItemKind,
    VaultOwnerKind, VaultPath, VaultSlug, VgUri, WrappedDekBody, WrappedLocalMkBody,
    encode_canonical_permissions, format_rfc3339_micros, parse_canonical_permissions,
    parse_field_manifest, parse_rfc3339_micros, profile_tag, resolve_mode, validate_uuid_v7,
};

const SENTINEL: &str = "VAELSGUARD_TEST_SENTINEL_DO_NOT_LEAK_991122";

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
    assert_eq!(uri.kind, VaultItemKind::Secret);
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
    let dec = PayloadCodec::decode_for_item_kind(enc.expose(), VaultItemKind::Secret)
        .expect("decode secret kv");
    assert!(!format!("{dec:?}").contains(SENTINEL));
    assert!(!format!("{dec:?}").contains("API_TOKEN"));
    assert_eq!(
        PayloadCodec::decode_for_item_kind(enc.expose(), VaultItemKind::Login).unwrap_err(),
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
    let dec_login = PayloadCodec::decode_for_item_kind(enc_login.expose(), VaultItemKind::Login)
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
    assert!(PayloadCodec::decode_for_item_kind(note.expose(), VaultItemKind::Note).is_ok());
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
        PayloadCodec::decode_for_item_kind(enc_cert.expose(), VaultItemKind::Certificate).is_ok()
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
    let dec_key = PayloadCodec::decode_for_item_kind(enc_key.expose(), VaultItemKind::Key)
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
    let meta_body = ItemMetadataBody {
        path: VaultPath::parse("db/prod").expect("path"),
        folder_id: Some(Id::now_v7()),
        title: SecretText::new("Prod DB"),
        tags: vec![SecretText::new("prod")],
        summary: SecretText::new("primary"),
    };
    assert!(!format!("{:?}", meta_body.title).contains("Prod DB"));
    assert!(!format!("{:?}", meta_body.tags[0]).contains("prod"));
    assert!(!format!("{:?}", meta_body.summary).contains("primary"));
    let meta = PayloadCodec::encode(&Payload::ItemMetadata(meta_body)).expect("encode item meta");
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
