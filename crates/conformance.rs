//! Backend-agnostic conformance suite for [`vaelguard_core::VaultStore`].
//!
//! Included via `#[path = "../../conformance.rs"] mod shared;` inside each store backend's
//! integration test crate so every SQLite/Postgres/etc. driver satisfies identical domain,
//! cryptography, ACL, audit-chain, hard-purge, and redaction invariants.

#![allow(dead_code)]

use time::Duration;
use vaelguard_core::{
    ActorKind, AuditOutcome, CaLevel, CertEncoding, CertificateBody, ChangeEntityKind, ChangeOp,
    CreateSecretRequest, EncryptionMode, EvalGrantRequest, FolderLabelBody, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, Id, KeyBody, KeyBodyFormat, KeyBytes, KeyStatus, KeyUsage,
    KeyVisibility, LoginBody, LoginMatchKind, ModePolicy, NoteBody, Payload, PayloadCodec,
    PolicyScopeKind, PrincipalKind, PutSecretVersionRequest, RotateVaultDekRequest, SecretBody,
    SecretBytes, SecretField, SecretLinkKind, SecretMetadataBody, SecretText, SlotLayer, SshKeyAlg,
    SshPrivateKey, StoreError, StoreKind, Timestamp, Vault, VaultAuditInput, VaultCapability,
    VaultCertMeta, VaultEncryptionPolicy, VaultFolder, VaultGrant, VaultKeyMeta, VaultKeySlot,
    VaultKind, VaultLoginIndex, VaultOrgCa, VaultOrgCaCrl, VaultOwnerKind, VaultPath,
    VaultPrincipalKey, VaultSecret, VaultSecretKind, VaultSecretLink, VaultSecretVersion,
    VaultSlug, VaultStore, WrappedDekBody, floor_micros,
};
use vaelguard_seal::{
    CipherId, ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
    WriteKdfConfig,
};

/// Deterministic synthetic test timestamp rounded to SQLite microsecond precision.
pub fn ts(unix_secs: i64) -> Timestamp {
    floor_micros(Timestamp::from_unix_timestamp(unix_secs).expect("valid unix timestamp"))
        .expect("floor micros")
}

/// Deterministic test vault context with freshly generated IDs and sealed DEK.
pub struct TestCtx {
    pub tenant_id: Id,
    pub owner_id: Id,
    pub user_id: Id,
    pub group_id: Id,
    pub vault_id: Id,
    pub dek_id: Id,
    pub dek_epoch: u32,
    pub dek: KeyBytes,
    pub kek: KeyBytes,
    pub now: Timestamp,
}

impl TestCtx {
    pub fn new(now_secs: i64) -> Self {
        Self {
            tenant_id: Id::now_v7(),
            owner_id: Id::now_v7(),
            user_id: Id::now_v7(),
            group_id: Id::now_v7(),
            vault_id: Id::now_v7(),
            dek_id: Id::now_v7(),
            dek_epoch: 1,
            dek: KeyBytes::new([0x42u8; 32]),
            kek: KeyBytes::new([0x7Au8; 32]),
            now: ts(now_secs),
        }
    }
}

/// Wrap `dek` into `WrappedDekBody` inside a `VG01` envelope using `vaelguard-slot-v1` AAD.
pub fn seal_vault_dek_slot(
    ctx: &TestCtx,
    slot_id: Id,
    principal_kind: PrincipalKind,
    principal_id: Id,
    cipher: CipherId,
) -> VaultKeySlot {
    let body = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
        dek: KeyBytes::new(*ctx.dek.expose()),
    }))
    .expect("encode wrapped DEK");
    let mut cfg = SealConfig::symmetric_default();
    cfg.cipher = cipher;
    let kek_id = matches!(
        principal_kind,
        PrincipalKind::ServerKek | PrincipalKind::LocalMk
    )
    .then(|| "fixture-kek-v1".to_owned());
    let ext = HeaderExt {
        kek_id,
        dek_id: Some(ctx.dek_id),
        dek_epoch: Some(ctx.dek_epoch),
        slot_id: Some(slot_id),
        ..HeaderExt::default()
    };
    let aad = ContextAad::key_slot(
        ctx.tenant_id,
        ctx.vault_id,
        SlotLayer::VaultDek,
        slot_id,
        ctx.dek_id,
        ctx.dek_epoch,
        principal_kind,
        principal_id,
        None,
    )
    .expect("slot aad");
    let wrapped = if principal_kind == PrincipalKind::Recovery {
        let mut recovery_cfg = SealConfig::passphrase_default();
        recovery_cfg.cipher = cipher;
        recovery_cfg.kdf = WriteKdfConfig::Argon2id {
            mem_kib: 19_456,
            time: 1,
            parallelism: 1,
            salt_len: 16,
        };
        let recovery_pw = SecretBytes::from_slice(b"fixture-recovery-passphrase");
        VgEnvelope::seal(
            &recovery_cfg,
            KeyMaterial::Passphrase(&recovery_pw),
            &ext,
            &aad,
            body.expose(),
        )
        .expect("seal recovery dek slot")
    } else {
        VgEnvelope::seal(
            &cfg,
            KeyMaterial::Symmetric(&ctx.kek),
            &ext,
            &aad,
            body.expose(),
        )
        .expect("seal dek slot")
    };
    VaultKeySlot {
        id: slot_id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        slot_layer: SlotLayer::VaultDek,
        dek_id: ctx.dek_id,
        dek_epoch: ctx.dek_epoch,
        principal_kind,
        principal_id,
        recipient_key_id: None,
        wrapped_dek: wrapped,
        status: KeyStatus::Active,
        expires_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 1,
    }
}

/// Seal a domain [`Payload`] into `VG01` (`vaelguard-v1` AAD) for storing in `vault_secret_versions`.
pub fn seal_secret_payload(
    ctx: &TestCtx,
    secret_kind: VaultSecretKind,
    secret_id: Id,
    version_id: Id,
    version_num: u64,
    payload: &Payload,
    cipher: CipherId,
) -> Vec<u8> {
    let encoded = PayloadCodec::encode(payload).expect("encode secret payload");
    let mut cfg = SealConfig::symmetric_default();
    cfg.cipher = cipher;
    let ext = HeaderExt {
        dek_id: Some(ctx.dek_id),
        dek_epoch: Some(ctx.dek_epoch),
        ..HeaderExt::default()
    };
    let aad = ContextAad::secret_version(
        ctx.tenant_id,
        ctx.vault_id,
        secret_kind,
        secret_id,
        version_id,
        version_num,
        ctx.dek_id,
        ctx.dek_epoch,
    )
    .expect("secret aad");
    VgEnvelope::seal(
        &cfg,
        KeyMaterial::Symmetric(&ctx.dek),
        &ext,
        &aad,
        encoded.expose(),
    )
    .expect("seal secret payload")
}

/// Open and decode a `VG01`-sealed `vault_secret_versions` payload.
pub fn open_secret_payload(ctx: &TestCtx, version: &VaultSecretVersion) -> Payload {
    let aad = ContextAad::secret_version(
        ctx.tenant_id,
        ctx.vault_id,
        version.secret_kind,
        version.secret_id,
        version.id,
        version.version_num,
        version.dek_id,
        version.dek_epoch,
    )
    .expect("open secret aad");
    let (_hdr, pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(&ctx.dek),
        KeyKind::SymmetricKey,
        &OpenLimits::default(),
        &aad,
        &version.ciphertext,
    )
    .expect("open secret envelope");
    PayloadCodec::decode_for_secret_kind(pt.expose(), version.secret_kind).expect("decode payload")
}

/// Seal encrypted secret metadata (`0x10` `SecretMetadataBody`) with `vaelguard-meta-v1` AAD.
pub fn seal_secret_metadata(
    ctx: &TestCtx,
    folder_id: Option<Id>,
    secret_kind: VaultSecretKind,
    secret_id: Id,
    path: VaultPath,
    title: &str,
    row_version: u64,
) -> Vec<u8> {
    let meta = Payload::SecretMetadata(SecretMetadataBody {
        path,
        folder_id,
        title: SecretText::new(title),
        tags: vec![SecretText::new("conformance")],
        summary: SecretText::new("fixture"),
    });
    let encoded = PayloadCodec::encode(&meta).expect("encode metadata");
    let aad = ContextAad::secret_metadata(
        ctx.tenant_id,
        ctx.vault_id,
        folder_id,
        secret_kind,
        secret_id,
        ctx.dek_epoch,
        row_version,
    )
    .expect("meta aad");
    VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt::default(),
        &aad,
        encoded.expose(),
    )
    .expect("seal metadata")
}

/// Seal a folder label (`0x11` `FolderLabelBody`) with `vaelguard-folder-v1` AAD.
pub fn seal_folder_label(ctx: &TestCtx, folder_id: Id, name: &str, row_version: u64) -> Vec<u8> {
    let body = Payload::FolderLabel(FolderLabelBody {
        name: SecretText::new(name),
        icon: SecretText::new(""),
        notes: SecretText::new(""),
    });
    let encoded = PayloadCodec::encode(&body).expect("encode folder label");
    let aad = ContextAad::folder_label(
        ctx.tenant_id,
        ctx.vault_id,
        folder_id,
        ctx.dek_epoch,
        row_version,
    )
    .expect("folder aad");
    VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&ctx.dek),
        &HeaderExt::default(),
        &aad,
        encoded.expose(),
    )
    .expect("seal folder label")
}

/// Build a sample vault row bound to `ctx`.
pub fn make_vault(ctx: &TestCtx, slug: &str, mode: EncryptionMode) -> Vault {
    Vault {
        id: ctx.vault_id,
        tenant_id: ctx.tenant_id,
        vault_kind: VaultKind::Shared,
        owner_kind: VaultOwnerKind::User,
        owner_id: ctx.owner_id,
        slug: VaultSlug::parse(slug).expect("valid slug"),
        name: format!("Vault {slug}"),
        description: Some("Conformance fixture vault".to_owned()),
        encryption_mode: mode,
        current_dek_id: ctx.dek_id,
        current_dek_epoch: ctx.dek_epoch,
        outer_dek_id: None,
        outer_dek_epoch: None,
        rekey_required: false,
        sync_seq: 0,
        min_sync_seq: 0,
        created_by_kind: ActorKind::User,
        created_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
        updated_at: ctx.now,
        deleted_at: None,
        row_version: 1,
    }
}

/// Build a baseline `VaultSecret` header.
pub fn make_secret_header(
    ctx: &TestCtx,
    folder_id: Option<Id>,
    secret_kind: VaultSecretKind,
    path_str: &str,
    title: Option<&str>,
) -> (VaultSecret, Id) {
    let secret_id = Id::now_v7();
    let version_id = Id::now_v7();
    let path = VaultPath::parse(path_str).expect("valid path");
    let meta_cipher = seal_secret_metadata(
        ctx,
        folder_id,
        secret_kind,
        secret_id,
        path.clone(),
        title.unwrap_or("e2ee"),
        1,
    );
    let secret = VaultSecret {
        id: secret_id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        folder_id,
        secret_kind,
        path,
        title: title.map(str::to_owned),
        icon_id: None,
        metadata_cipher: meta_cipher,
        current_version_id: Some(version_id),
        current_version_num: 1,
        dek_epoch: ctx.dek_epoch,
        outer_dek_epoch: None,
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_by_kind: ActorKind::User,
        created_by_id: Some(ctx.owner_id),
        updated_by_kind: ActorKind::User,
        updated_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    (secret, version_id)
}

/// Build a `VaultSecretVersion` sealing `payload`.
pub fn make_secret_version(
    ctx: &TestCtx,
    secret: &VaultSecret,
    version_id: Id,
    version_num: u64,
    payload: &Payload,
    cipher: CipherId,
) -> VaultSecretVersion {
    VaultSecretVersion {
        id: version_id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        secret_id: secret.id,
        secret_kind: secret.secret_kind,
        version_num,
        dek_id: ctx.dek_id,
        dek_epoch: ctx.dek_epoch,
        outer_dek_id: None,
        outer_dek_epoch: None,
        ciphertext: seal_secret_payload(
            ctx,
            secret.secret_kind,
            secret.id,
            version_id,
            version_num,
            payload,
            cipher,
        ),
        field_manifest: None,
        created_by_kind: ActorKind::User,
        created_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
    }
}

/// Run the full backend-agnostic [`VaultStore`] conformance suite against an empty or fresh store.
pub async fn run_vault_store_conformance<S: VaultStore + Sync>(
    store: &S,
    tenant_id: Id,
    owner_id: Id,
) {
    let mut ctx = TestCtx::new(1_780_000_000);
    ctx.tenant_id = tenant_id;
    ctx.owner_id = owner_id;
    let slot_id = Id::now_v7();
    let slot = seal_vault_dek_slot(
        &ctx,
        slot_id,
        PrincipalKind::ServerKek,
        ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    let vault = make_vault(&ctx, "team-prod", EncryptionMode::ServerSealed);
    store
        .create_vault(&vault, &[slot], None)
        .await
        .expect("create vault");

    let (ssh_key_id, cert_id, secret_id) = test_all_five_item_kinds(store, &ctx).await;
    test_versions_conflict_and_trash(store, &ctx, secret_id).await;
    test_links_and_revoked_key(store, &ctx, cert_id, ssh_key_id).await;
    test_grants_and_ancestors(store, &ctx).await;
    test_audit_chain_and_changes(store, &ctx).await;
    test_cross_tenant_isolation_and_missing_item_eval(store, &ctx, ssh_key_id, slot_id).await;
    test_pki_and_escrow_dek_rotation(store, &ctx).await;
    test_sentinel_redaction(store, &ctx).await;
}

async fn create_secret_and_login<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) -> Id {
    let (secret_entry, sec_vid) = make_secret_header(
        ctx,
        None,
        VaultSecretKind::Secret,
        "infra/api-token",
        Some("API Token"),
    );
    let sec_payload = Payload::Secret(SecretBody::KvFields(vec![SecretField {
        name: "token".to_owned(),
        value: SecretBytes::from_slice(b"fixture-api-token-bytes"),
    }]));
    let sec_ver = make_secret_version(
        ctx,
        &secret_entry,
        sec_vid,
        1,
        &sec_payload,
        CipherId::XChaCha20Poly1305,
    );
    let secret_id = secret_entry.id;
    store
        .create_secret(CreateSecretRequest {
            secret: secret_entry,
            version: sec_ver,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create secret");

    let (login_entry, login_vid) = make_secret_header(
        ctx,
        None,
        VaultSecretKind::Login,
        "web/console",
        Some("Console Login"),
    );
    let login_payload = Payload::Login(LoginBody {
        username: SecretBytes::from_slice(b"ops@example.test"),
        password: SecretBytes::from_slice(b"fixture-login-pw"),
        totp: None,
        urls: vec![SecretText::new("https://console.example.test")],
        recovery_codes: vec![SecretBytes::from_slice(b"REC-0001")],
        custom_fields: vec![],
        notes: SecretBytes::from_slice(b"prod console"),
    });
    let login_ver = make_secret_version(
        ctx,
        &login_entry,
        login_vid,
        1,
        &login_payload,
        CipherId::Aes256Gcm,
    );
    let hmac = [0xABu8; 32];
    store
        .create_secret(CreateSecretRequest {
            secret: login_entry.clone(),
            version: login_ver,
            key_meta: None,
            cert_meta: None,
            login_index: vec![VaultLoginIndex {
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                secret_id: login_entry.id,
                dek_epoch: ctx.dek_epoch,
                match_kind: LoginMatchKind::Origin,
                origin_hmac: hmac,
            }],
            audit: None,
        })
        .await
        .expect("create login");
    let matches = store
        .lookup_login_index(
            ctx.tenant_id,
            ctx.vault_id,
            LoginMatchKind::Origin,
            &hmac,
            ctx.now,
        )
        .await
        .expect("lookup login");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].id, login_entry.id);
    secret_id
}

async fn create_cert_item<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) -> Id {
    let (cert_entry, cert_ver_id) = make_secret_header(
        ctx,
        None,
        VaultSecretKind::Certificate,
        "tls/wildcard",
        Some("Wildcard Cert"),
    );
    let cert_id = cert_entry.id;
    let cert_payload = Payload::Certificate(CertificateBody {
        encoding: CertEncoding::Der,
        leaf: vec![
            0x30, 0x09, 0x30, 0x01, 0x00, 0x30, 0x01, 0x00, 0x03, 0x01, 0x00,
        ],
        chain: vec![],
    });
    let cert_ver = make_secret_version(
        ctx,
        &cert_entry,
        cert_ver_id,
        1,
        &cert_payload,
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_secret(CreateSecretRequest {
            secret: cert_entry,
            version: cert_ver,
            key_meta: None,
            cert_meta: Some(VaultCertMeta {
                secret_id: cert_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                encoding: CertEncoding::Der,
                fingerprint: "a".repeat(64),
                subject: "CN=*.example.test".to_owned(),
                issuer: "CN=Fixture CA".to_owned(),
                serial: "01".to_owned(),
                not_before: ctx.now,
                not_after: ctx.now + Duration::days(365),
                updated_at: ctx.now,
            }),
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create certificate");
    // Verify OpenSSH certificate wire encoding also round-trips cleanly.
    let mut ossh_cert_wire = Vec::new();
    let push_ssh = |buf: &mut Vec<u8>, s: &[u8]| {
        buf.extend_from_slice(&u32::try_from(s.len()).expect("len").to_be_bytes());
        buf.extend_from_slice(s);
    };
    let ed_pub = [
        23u8, 203, 121, 251, 43, 65, 32, 242, 177, 236, 101, 228, 25, 141, 110, 8, 178, 142, 129,
        63, 235, 1, 228, 164, 0, 131, 155, 133, 225, 128, 128, 206,
    ];
    let mut sig_key_blob = Vec::new();
    push_ssh(&mut sig_key_blob, b"ssh-ed25519");
    push_ssh(&mut sig_key_blob, &ed_pub);
    push_ssh(&mut ossh_cert_wire, b"ssh-ed25519-cert-v01@openssh.com");
    push_ssh(&mut ossh_cert_wire, &[0xBB; 32]);
    push_ssh(&mut ossh_cert_wire, &ed_pub);
    ossh_cert_wire.extend_from_slice(&42u64.to_be_bytes());
    ossh_cert_wire.extend_from_slice(&1u32.to_be_bytes());
    push_ssh(&mut ossh_cert_wire, b"conformance-cert");
    push_ssh(&mut ossh_cert_wire, b"");
    ossh_cert_wire.extend_from_slice(&1000u64.to_be_bytes());
    ossh_cert_wire.extend_from_slice(&2000u64.to_be_bytes());
    push_ssh(&mut ossh_cert_wire, b"");
    push_ssh(&mut ossh_cert_wire, b"");
    push_ssh(&mut ossh_cert_wire, b"");
    push_ssh(&mut ossh_cert_wire, &sig_key_blob);
    push_ssh(&mut ossh_cert_wire, &[0x77; 64]);
    let ossh_encoded = PayloadCodec::encode(&Payload::Certificate(CertificateBody {
        encoding: CertEncoding::OpensshCert,
        leaf: ossh_cert_wire,
        chain: vec![],
    }))
    .expect("encode openssh cert wire");
    assert!(
        PayloadCodec::decode_for_secret_kind(ossh_encoded.expose(), VaultSecretKind::Certificate)
            .is_ok()
    );

    cert_id
}

async fn create_ssh_key_item<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) -> Id {
    let (key_entry, key_vid) = make_secret_header(
        ctx,
        None,
        VaultSecretKind::Key,
        "ssh/deploy",
        Some("Deploy SSH Key"),
    );
    let ssh_key_id = key_entry.id;
    let ed_pub = [
        23u8, 203, 121, 251, 43, 65, 32, 242, 177, 236, 101, 228, 25, 141, 110, 8, 178, 142, 129,
        63, 235, 1, 228, 164, 0, 131, 155, 133, 225, 128, 128, 206,
    ];
    let mut pub_blob = Vec::with_capacity(4 + 11 + 4 + 32);
    pub_blob.extend_from_slice(&11u32.to_be_bytes());
    pub_blob.extend_from_slice(b"ssh-ed25519");
    pub_blob.extend_from_slice(&32u32.to_be_bytes());
    pub_blob.extend_from_slice(&ed_pub);

    let key_payload = Payload::Key(KeyBody {
        key_usage: KeyUsage::Ssh,
        visibility: KeyVisibility::Private,
        algorithm: "ssh-ed25519".to_owned(),
        format: KeyBodyFormat::SshParsed {
            alg: SshKeyAlg::Ed25519,
            pub_blob,
            comment: "deploy@example.test".to_owned(),
            private: Some(SshPrivateKey::Ed25519 {
                seed: KeyBytes::new([0x33u8; 32]),
            }),
        },
    });
    let key_ver = make_secret_version(
        ctx,
        &key_entry,
        key_vid,
        1,
        &key_payload,
        CipherId::Aes256Gcm,
    );
    store
        .create_secret(CreateSecretRequest {
            secret: key_entry,
            version: key_ver,
            key_meta: Some(VaultKeyMeta {
                secret_id: ssh_key_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                key_usage: KeyUsage::Ssh,
                key_kind: None,
                visibility: KeyVisibility::Private,
                algorithm: "ssh-ed25519".to_owned(),
                fingerprint: "b".repeat(64),
                public_blob: Some(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5".to_vec()),
                comment: Some("deploy@example.test".to_owned()),
                revoked_at: None,
                updated_at: ctx.now,
                row_version: 1,
            }),
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create ssh key");
    ssh_key_id
}

async fn test_all_five_item_kinds<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) -> (Id, Id, Id) {
    let secret_id = create_secret_and_login(store, ctx).await;
    let cert_id = create_cert_item(store, ctx).await;
    let ssh_key_id = create_ssh_key_item(store, ctx).await;

    let (note_entry, note_ver_id) = make_secret_header(
        ctx,
        None,
        VaultSecretKind::Note,
        "runbooks/bootstrap",
        Some("Bootstrap"),
    );
    let note_payload = Payload::Note(NoteBody {
        body: SecretBytes::from_slice(b"fixture note text"),
        tags: vec![SecretText::new("ops")],
        custom_fields: vec![],
    });
    let note_ver = make_secret_version(
        ctx,
        &note_entry,
        note_ver_id,
        1,
        &note_payload,
        CipherId::XChaCha20Poly1305,
    );
    let note_id = note_entry.id;
    store
        .create_secret(CreateSecretRequest {
            secret: note_entry,
            version: note_ver,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create note");

    let secrets = store
        .list_secrets(ctx.tenant_id, ctx.vault_id, false)
        .await
        .expect("list secrets");
    assert_eq!(secrets.len(), 5);
    let fetched_note = store
        .get_secret_version(ctx.tenant_id, ctx.vault_id, note_id, None)
        .await
        .expect("get note version");
    assert!(matches!(
        open_secret_payload(ctx, &fetched_note),
        Payload::Note(_)
    ));
    let fetched_key = store
        .get_secret_version(ctx.tenant_id, ctx.vault_id, ssh_key_id, None)
        .await
        .expect("get ssh key version");
    assert!(matches!(
        open_secret_payload(ctx, &fetched_key),
        Payload::Key(_)
    ));
    (ssh_key_id, cert_id, secret_id)
}

async fn test_versions_conflict_and_trash<S: VaultStore + Sync>(
    store: &S,
    ctx: &TestCtx,
    secret_id: Id,
) {
    let cur = store
        .get_secret(ctx.tenant_id, ctx.vault_id, secret_id)
        .await
        .expect("get secret");
    assert_eq!(cur.current_version_num, 1);
    let v2_id = Id::now_v7();
    let v2_payload = Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"v2-rotated")));
    let v2 = make_secret_version(
        ctx,
        &cur,
        v2_id,
        2,
        &v2_payload,
        CipherId::XChaCha20Poly1305,
    );
    let new_meta = seal_secret_metadata(
        ctx,
        cur.folder_id,
        cur.secret_kind,
        cur.id,
        cur.path.clone(),
        "API Token v2",
        2,
    );
    store
        .put_secret_version(PutSecretVersionRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            secret_id: cur.id,
            new_version: v2.clone(),
            new_folder_id: cur.folder_id,
            new_path: cur.path.clone(),
            new_title: Some("API Token v2".to_owned()),
            new_metadata_cipher: new_meta.clone(),
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            expected_row_version: cur.row_version,
            now: ctx.now + Duration::seconds(10),
            audit: None,
        })
        .await
        .expect("put secret version 2");

    // Stale expected_row_version must return StoreError::Conflict.
    let err = store
        .put_secret_version(PutSecretVersionRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            secret_id: cur.id,
            new_version: make_secret_version(
                ctx,
                &cur,
                Id::now_v7(),
                3,
                &v2_payload,
                CipherId::Aes256Gcm,
            ),
            new_folder_id: cur.folder_id,
            new_path: cur.path.clone(),
            new_title: None,
            new_metadata_cipher: new_meta,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            expected_row_version: 1,
            now: ctx.now + Duration::seconds(11),
            audit: None,
        })
        .await
        .expect_err("stale row_version must conflict");
    assert_eq!(err, StoreError::Conflict);

    let history = store
        .list_secret_versions(ctx.tenant_id, ctx.vault_id, secret_id)
        .await
        .expect("list versions");
    assert_eq!(
        history.iter().map(|v| v.version_num).collect::<Vec<_>>(),
        vec![2, 1]
    );
    test_trash_and_restore(store, ctx, secret_id, &cur.path).await;
}

async fn test_trash_and_restore<S: VaultStore + Sync>(
    store: &S,
    ctx: &TestCtx,
    secret_id: Id,
    path: &VaultPath,
) {
    store
        .soft_delete_secret(
            ctx.tenant_id,
            ctx.vault_id,
            secret_id,
            2,
            ctx.now + Duration::seconds(12),
            None,
        )
        .await
        .expect("trash secret");
    assert!(
        store
            .get_secret_by_path(ctx.tenant_id, ctx.vault_id, VaultSecretKind::Secret, path)
            .await
            .is_err()
    );
    store
        .restore_secret(
            ctx.tenant_id,
            ctx.vault_id,
            secret_id,
            2,
            ctx.now + Duration::seconds(13),
            None,
        )
        .await
        .expect("restore secret");
    let restored = store
        .get_secret(ctx.tenant_id, ctx.vault_id, secret_id)
        .await
        .expect("restored secret");
    assert!(restored.deleted_at.is_none());
    assert_eq!(restored.row_version, 2);
    let meta_aad = ContextAad::secret_metadata(
        ctx.tenant_id,
        ctx.vault_id,
        restored.folder_id,
        restored.secret_kind,
        restored.id,
        restored.dek_epoch,
        restored.row_version,
    )
    .expect("meta aad");
    assert!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&ctx.dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &meta_aad,
            &restored.metadata_cipher,
        )
        .is_ok()
    );
}

#[allow(clippy::too_many_lines)]
async fn test_links_and_revoked_key<S: VaultStore + Sync>(
    store: &S,
    ctx: &TestCtx,
    cert_id: Id,
    ssh_key_id: Id,
) {
    let link = VaultSecretLink {
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        link_kind: SecretLinkKind::CertKey,
        source_id: cert_id,
        source_kind: VaultSecretKind::Certificate,
        target_id: ssh_key_id,
        target_kind: VaultSecretKind::Key,
        created_at: ctx.now,
    };
    store
        .create_secret_link(&link, None)
        .await
        .expect("create cert_key link");
    assert_eq!(
        store
            .list_secret_links(ctx.tenant_id, ctx.vault_id, cert_id)
            .await
            .expect("list links")
            .len(),
        1
    );

    let purge_err = store
        .purge_secret(
            ctx.tenant_id,
            ctx.vault_id,
            ssh_key_id,
            1,
            ctx.now + Duration::seconds(20),
            None,
        )
        .await
        .expect_err("purge linked secret must return Conflict");
    assert_eq!(purge_err, StoreError::Conflict);

    store
        .delete_secret_link(
            ctx.tenant_id,
            ctx.vault_id,
            SecretLinkKind::CertKey,
            cert_id,
            ssh_key_id,
            ctx.now + Duration::seconds(21),
            None,
        )
        .await
        .expect("delete link");

    store
        .revoke_key(
            ctx.tenant_id,
            ctx.vault_id,
            ssh_key_id,
            1,
            store
                .get_secret(ctx.tenant_id, ctx.vault_id, ssh_key_id)
                .await
                .expect("parent revision")
                .row_version,
            ActorKind::User,
            Some(ctx.owner_id),
            ctx.now + Duration::seconds(22),
            None,
        )
        .await
        .expect("revoke key");
    let read_err = store
        .get_secret_version(ctx.tenant_id, ctx.vault_id, ssh_key_id, None)
        .await
        .expect_err("revoked key private read must refuse");
    assert_eq!(read_err, StoreError::Revoked);
    let meta = store
        .read_key_meta(ctx.tenant_id, ctx.vault_id, ssh_key_id)
        .await
        .expect("key meta remains readable");
    assert!(meta.revoked_at.is_some());
    let key_entry = store
        .get_secret(ctx.tenant_id, ctx.vault_id, ssh_key_id)
        .await
        .expect("get revoked key secret");
    assert_eq!(key_entry.row_version, 1);
    let key_meta_aad = ContextAad::secret_metadata(
        ctx.tenant_id,
        ctx.vault_id,
        key_entry.folder_id,
        key_entry.secret_kind,
        key_entry.id,
        key_entry.dek_epoch,
        key_entry.row_version,
    )
    .expect("key meta aad");
    assert!(
        VgEnvelope::open(
            KeyMaterial::Symmetric(&ctx.dek),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &key_meta_aad,
            &key_entry.metadata_cipher,
        )
        .is_ok()
    );
}

async fn setup_grant_hierarchy<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) -> (Id, Id) {
    let f_parent_id = Id::now_v7();
    let f_child_id = Id::now_v7();
    store
        .create_folder(
            &VaultFolder {
                id: f_parent_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                parent_id: None,
                icon_id: None,
                label_cipher: seal_folder_label(ctx, f_parent_id, "infra", 1),
                dek_epoch: ctx.dek_epoch,
                outer_dek_epoch: None,
                created_at: ctx.now,
                updated_at: ctx.now,
                deleted_at: None,
                row_version: 1,
            },
            None,
        )
        .await
        .expect("create parent folder");
    store
        .create_folder(
            &VaultFolder {
                id: f_child_id,
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                parent_id: Some(f_parent_id),
                icon_id: None,
                label_cipher: seal_folder_label(ctx, f_child_id, "db", 1),
                dek_epoch: ctx.dek_epoch,
                outer_dek_epoch: None,
                created_at: ctx.now,
                updated_at: ctx.now,
                deleted_at: None,
                row_version: 1,
            },
            None,
        )
        .await
        .expect("create child folder");
    let (child_secret, child_vid) = make_secret_header(
        ctx,
        Some(f_child_id),
        VaultSecretKind::Note,
        "infra/db/readme",
        None,
    );
    let child_secret_id = child_secret.id;
    let ver = make_secret_version(
        ctx,
        &child_secret,
        child_vid,
        1,
        &Payload::Note(NoteBody {
            body: SecretBytes::from_slice(b"acl note"),
            tags: vec![],
            custom_fields: vec![],
        }),
        CipherId::XChaCha20Poly1305,
    );
    store
        .create_secret(CreateSecretRequest {
            secret: child_secret,
            version: ver,
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect("create secret in child folder");
    (f_parent_id, child_secret_id)
}

async fn test_grants_and_ancestors<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    let (f_parent_id, child_secret_id) = setup_grant_hierarchy(store, ctx).await;

    // Vault-level Allow(ReadSecret, Write) for user; parent-folder Deny(Write) for group.
    store
        .create_grant(
            &VaultGrant {
                id: Id::now_v7(),
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                scope_kind: GrantScopeKind::Vault,
                folder_id: None,
                secret_id: None,
                principal_kind: GrantPrincipalKind::User,
                principal_id: ctx.user_id,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::ReadSecret, VaultCapability::Write],
                expires_at: None,
                granted_by_kind: ActorKind::User,
                granted_by_id: Some(ctx.owner_id),
                created_at: ctx.now,
                updated_at: ctx.now,
                revoked_at: None,
            },
            None,
        )
        .await
        .expect("create vault allow grant");
    store
        .create_grant(
            &VaultGrant {
                id: Id::now_v7(),
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                scope_kind: GrantScopeKind::Folder,
                folder_id: Some(f_parent_id),
                secret_id: None,
                principal_kind: GrantPrincipalKind::Group,
                principal_id: ctx.group_id,
                effect: GrantEffect::Deny,
                permissions: vec![VaultCapability::Write],
                expires_at: None,
                granted_by_kind: ActorKind::User,
                granted_by_id: Some(ctx.owner_id),
                created_at: ctx.now,
                updated_at: ctx.now,
                revoked_at: None,
            },
            None,
        )
        .await
        .expect("create folder deny grant");
    // Expired allow on Grant must be ignored.
    store
        .create_grant(
            &VaultGrant {
                id: Id::now_v7(),
                tenant_id: ctx.tenant_id,
                vault_id: ctx.vault_id,
                scope_kind: GrantScopeKind::Item,
                folder_id: None,
                secret_id: Some(child_secret_id),
                principal_kind: GrantPrincipalKind::User,
                principal_id: ctx.user_id,
                effect: GrantEffect::Allow,
                permissions: vec![VaultCapability::Grant],
                expires_at: Some(ctx.now - Duration::seconds(1)),
                granted_by_kind: ActorKind::User,
                granted_by_id: Some(ctx.owner_id),
                created_at: ctx.now,
                updated_at: ctx.now,
                revoked_at: None,
            },
            None,
        )
        .await
        .expect("create expired grant");

    let caps = store
        .evaluate_permissions(&EvalGrantRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            folder_id: None,
            secret_id: Some(child_secret_id),
            principal_kind: ActorKind::User,
            principal_id: ctx.user_id,
            group_ids: vec![ctx.group_id],
            now: ctx.now,
        })
        .await
        .expect("eval permissions");
    assert_eq!(caps, vec![VaultCapability::ReadSecret]);
}

async fn test_audit_chain_and_changes<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    let e1 = store
        .append_audit(VaultAuditInput {
            id: Id::now_v7(),
            tenant_id: Some(ctx.tenant_id),
            vault_id: Some(ctx.vault_id),
            actor_kind: ActorKind::User,
            actor_id: Some(ctx.owner_id),
            token_id: None,
            action: "vault.item.read".to_owned(),
            subject_kind: Some("item".to_owned()),
            subject_id: None,
            outcome: AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: None,
            created_at: ctx.now,
        })
        .await
        .expect("append audit 1");
    let e2 = store
        .append_audit(VaultAuditInput {
            id: Id::now_v7(),
            tenant_id: Some(ctx.tenant_id),
            vault_id: Some(ctx.vault_id),
            actor_kind: ActorKind::User,
            actor_id: Some(ctx.owner_id),
            token_id: None,
            action: "vault.item.purge".to_owned(),
            subject_kind: Some("item".to_owned()),
            subject_id: None,
            outcome: AuditOutcome::Denied,
            ip: None,
            user_agent: None,
            detail_code: Some("acl_denied".to_owned()),
            created_at: ctx.now + Duration::seconds(1),
        })
        .await
        .expect("append audit 2");
    assert!(e2.chain_seq > e1.chain_seq);

    let chain = store
        .list_audit(ctx.tenant_id, None, 0, 50)
        .await
        .expect("list audit");
    let vault_chain = store
        .list_audit(ctx.tenant_id, Some(ctx.vault_id), 0, 50)
        .await
        .expect("list vault audit");
    assert!(vault_chain.iter().all(|e| e.vault_id == Some(ctx.vault_id)));
    let mut prev = [0u8; 32];
    for entry in &chain {
        entry.verify_hash(&prev).expect("audit hash chain valid");
        prev = entry.entry_hash;
    }

    let changes = store
        .list_changes(ctx.tenant_id, ctx.vault_id, 0, 100)
        .await
        .expect("list changes");
    assert_ne!(changes.len(), 0);
    assert!(changes.windows(2).all(|w| w[0].sync_seq < w[1].sync_seq));
    assert!(
        changes
            .iter()
            .any(|c| c.entity_kind == ChangeEntityKind::Item && c.op == ChangeOp::Upsert)
    );
}

async fn test_sentinel_redaction<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    const SENTINEL: &str = "SYNTHETIC_SENTINEL_NEVER_LOG_9F3A";
    let sb = SecretBytes::from_slice(SENTINEL.as_bytes());
    let kb = KeyBytes::new(*b"SYNTHETIC_SENTINEL_NEVER_LOG_32B");
    let payload = Payload::Secret(SecretBody::KvFields(vec![SecretField {
        name: "api_key".to_owned(),
        value: SecretBytes::from_slice(SENTINEL.as_bytes()),
    }]));
    assert!(!format!("{sb:?}").contains(SENTINEL));
    assert!(!format!("{kb:?}").contains("SYNTHETIC_SENTINEL"));
    assert!(!format!("{payload:?}").contains(SENTINEL));

    let bad_path = format!("bad/{SENTINEL}\0byte");
    let path_err = VaultPath::parse(&bad_path).expect_err("control byte rejected");
    assert!(!format!("{path_err:?}").contains(SENTINEL));
    assert!(!format!("{path_err}").contains(SENTINEL));

    let miss_err = store
        .get_secret(ctx.tenant_id, ctx.vault_id, Id::now_v7())
        .await
        .expect_err("missing secret");
    assert!(!format!("{miss_err:?}").contains(SENTINEL));
    assert!(!format!("{miss_err}").contains(SENTINEL));
}

async fn test_cross_tenant_isolation_and_missing_item_eval<S: VaultStore + Sync>(
    store: &S,
    ctx: &TestCtx,
    ssh_key_id: Id,
    existing_slot_id: Id,
) {
    // Cross-tenant upsert_key_slot collision on primary key must fail with Conflict.
    let mut foreign_ctx = TestCtx::new(1_780_000_050);
    foreign_ctx.tenant_id = Id::now_v7();
    foreign_ctx.vault_id = Id::now_v7();
    let foreign_slot = seal_vault_dek_slot(
        &foreign_ctx,
        existing_slot_id,
        PrincipalKind::ServerKek,
        foreign_ctx.owner_id,
        CipherId::XChaCha20Poly1305,
    );
    assert_eq!(
        store
            .upsert_key_slot(&foreign_slot, None)
            .await
            .expect_err("cross-tenant upsert_key_slot must fail"),
        StoreError::Conflict
    );

    // Cross-tenant write_aux_meta mismatch must fail with Invalid (and revoked key refuses put).
    let (other_secret, other_vid) = make_secret_header(
        ctx,
        None,
        VaultSecretKind::Key,
        "ssh/aux-isolation",
        Some("Aux Isolation"),
    );
    let ed_pub = [
        23u8, 203, 121, 251, 43, 65, 32, 242, 177, 236, 101, 228, 25, 141, 110, 8, 178, 142, 129,
        63, 235, 1, 228, 164, 0, 131, 155, 133, 225, 128, 128, 206,
    ];
    let mut pub_blob = Vec::with_capacity(51);
    pub_blob.extend_from_slice(&11u32.to_be_bytes());
    pub_blob.extend_from_slice(b"ssh-ed25519");
    pub_blob.extend_from_slice(&32u32.to_be_bytes());
    pub_blob.extend_from_slice(&ed_pub);
    let key_ver = make_secret_version(
        ctx,
        &other_secret,
        other_vid,
        1,
        &Payload::Key(KeyBody {
            key_usage: KeyUsage::Ssh,
            visibility: KeyVisibility::Public,
            algorithm: "ssh-ed25519".to_owned(),
            format: KeyBodyFormat::SshParsed {
                alg: SshKeyAlg::Ed25519,
                pub_blob: pub_blob.clone(),
                comment: String::new(),
                private: None,
            },
        }),
        CipherId::XChaCha20Poly1305,
    );
    let bad_aux_err = store
        .create_secret(CreateSecretRequest {
            secret: other_secret.clone(),
            version: key_ver,
            key_meta: Some(VaultKeyMeta {
                secret_id: other_secret.id,
                tenant_id: Id::now_v7(),
                vault_id: ctx.vault_id,
                key_usage: KeyUsage::Ssh,
                key_kind: None,
                visibility: KeyVisibility::Public,
                algorithm: "ssh-ed25519".to_owned(),
                fingerprint: "c".repeat(64),
                public_blob: Some(pub_blob),
                comment: None,
                revoked_at: None,
                updated_at: ctx.now,
                row_version: 1,
            }),
            cert_meta: None,
            login_index: vec![],
            audit: None,
        })
        .await
        .expect_err("mismatched key_meta.tenant_id must fail");
    assert_eq!(bad_aux_err, StoreError::Invalid);

    // Revoked key refuses appending new version.
    assert_revoked_key_refuses_new_version(store, ctx, ssh_key_id, &other_secret).await;

    // eval_grants with missing secret_id must return NotFound.
    let missing_eval = store
        .evaluate_permissions(&EvalGrantRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            folder_id: None,
            secret_id: Some(Id::now_v7()),
            principal_kind: ActorKind::User,
            principal_id: ctx.user_id,
            group_ids: vec![],
            now: ctx.now,
        })
        .await
        .expect_err("missing secret_id in eval_grants must return NotFound");
    assert_eq!(missing_eval, StoreError::NotFound);
}

async fn assert_revoked_key_refuses_new_version<S: VaultStore + Sync>(
    store: &S,
    ctx: &TestCtx,
    ssh_key_id: Id,
    other_secret: &VaultSecret,
) {
    let revoked_put_err = store
        .put_secret_version(PutSecretVersionRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            secret_id: ssh_key_id,
            new_version: make_secret_version(
                ctx,
                other_secret,
                Id::now_v7(),
                2,
                &Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"x"))),
                CipherId::XChaCha20Poly1305,
            ),
            new_folder_id: None,
            new_path: VaultPath::parse("ssh/deploy").expect("path"),
            new_title: Some("x".to_owned()),
            new_metadata_cipher: other_secret.metadata_cipher.clone(),
            key_meta: None,
            cert_meta: None,
            login_index: vec![],
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            expected_row_version: 1,
            now: ctx.now + Duration::seconds(1),
            audit: None,
        })
        .await
        .expect_err("revoked key cannot append version");
    assert!(matches!(
        revoked_put_err,
        StoreError::Revoked | StoreError::Conflict
    ));
}

fn seal_x25519_escrow_slot(
    ctx: &TestCtx,
    slot_id: Id,
    escrow_key_id: Id,
    escrow_pub: &[u8; 32],
    dek_id: Id,
    dek_epoch: u32,
    dek: &KeyBytes,
) -> VaultKeySlot {
    let body = PayloadCodec::encode(&Payload::WrappedDek(WrappedDekBody {
        dek: KeyBytes::new(*dek.expose()),
    }))
    .expect("encode dek");
    let ext = HeaderExt {
        dek_id: Some(dek_id),
        dek_epoch: Some(dek_epoch),
        slot_id: Some(slot_id),
        recipient_key_id: Some(escrow_key_id),
        ..HeaderExt::default()
    };
    let aad = ContextAad::key_slot(
        ctx.tenant_id,
        ctx.vault_id,
        SlotLayer::VaultDek,
        slot_id,
        dek_id,
        dek_epoch,
        PrincipalKind::OrgEscrow,
        ctx.tenant_id,
        Some(escrow_key_id),
    )
    .expect("escrow aad");
    let wrapped = VgEnvelope::seal(
        &SealConfig::x25519_default(),
        KeyMaterial::X25519RecipientPub(escrow_pub),
        &ext,
        &aad,
        body.expose(),
    )
    .expect("seal escrow slot");
    VaultKeySlot {
        id: slot_id,
        tenant_id: ctx.tenant_id,
        vault_id: ctx.vault_id,
        slot_layer: SlotLayer::VaultDek,
        dek_id,
        dek_epoch,
        principal_kind: PrincipalKind::OrgEscrow,
        principal_id: ctx.tenant_id,
        recipient_key_id: Some(escrow_key_id),
        wrapped_dek: wrapped,
        status: KeyStatus::Active,
        expires_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 1,
    }
}

async fn seed_org_ca_and_crl<S: VaultStore + Sync>(store: &S, base_ctx: &TestCtx) {
    let ca_id = Id::now_v7();
    store
        .insert_org_ca(&VaultOrgCa {
            id: ca_id,
            tenant_id: base_ctx.tenant_id,
            ca_level: CaLevel::Root,
            parent_ca_id: None,
            ca_pub_ed25519: [0x11; 32],
            cert_der: vec![0x30; 96],
            cert_sha256: [0x22; 32],
            serial: "01ab".to_owned(),
            subject: "CN=Fixture Org Root".to_owned(),
            not_before: base_ctx.now,
            not_after: base_ctx.now + Duration::days(3650),
            cross_signed_by_ca_id: None,
            cross_cert_der: None,
            latest_crl_seq: 0,
            status: KeyStatus::Active,
            created_by_kind: ActorKind::System,
            created_by_id: None,
            created_at: base_ctx.now,
            updated_at: base_ctx.now,
            revoked_at: None,
            row_version: 1,
        })
        .await
        .expect("insert org ca");
    store
        .insert_org_ca_crl(&VaultOrgCaCrl {
            id: Id::now_v7(),
            tenant_id: base_ctx.tenant_id,
            ca_id,
            crl_seq: 1,
            crl_der: vec![0x30; 96],
            crl_sha256: [0x33; 32],
            this_update: base_ctx.now,
            next_update: base_ctx.now + Duration::days(7),
            created_at: base_ctx.now,
        })
        .await
        .expect("insert org ca crl");
}

async fn seed_pki_and_escrow_key<S: VaultStore + Sync>(
    store: &S,
    base_ctx: &TestCtx,
    escrow_pub: [u8; 32],
) -> Id {
    seed_org_ca_and_crl(store, base_ctx).await;

    let escrow_key_id = Id::now_v7();
    store
        .insert_principal_key(&VaultPrincipalKey {
            id: escrow_key_id,
            tenant_id: base_ctx.tenant_id,
            principal_kind: PrincipalKind::OrgEscrow,
            principal_id: base_ctx.tenant_id,
            key_epoch: 1,
            device_label: None,
            identity_pub: [0x44; 32],
            encryption_pub: escrow_pub,
            self_sig: [0x66; 64],
            prev_key_id: None,
            prev_key_sig: None,
            delegating_key_id: None,
            delegating_sig: None,
            ca_id: None,
            cert_serial: None,
            cert_der: None,
            cert_sha256: None,
            cert_not_before: None,
            cert_not_after: None,
            encrypted_private_bundle: None,
            expires_at: None,
            status: KeyStatus::Active,
            created_at: base_ctx.now,
            updated_at: base_ctx.now,
            revoked_at: None,
            revoked_reason: None,
            row_version: 1,
        })
        .await
        .expect("insert escrow principal key");

    let user_key_id = Id::now_v7();
    store
        .insert_principal_key(&VaultPrincipalKey {
            id: user_key_id,
            tenant_id: base_ctx.tenant_id,
            principal_kind: PrincipalKind::User,
            principal_id: base_ctx.user_id,
            key_epoch: 1,
            device_label: Some("workstation".to_owned()),
            identity_pub: [0x77; 32],
            encryption_pub: [0x88; 32],
            self_sig: [0x99; 64],
            prev_key_id: None,
            prev_key_sig: None,
            delegating_key_id: None,
            delegating_sig: None,
            ca_id: None,
            cert_serial: None,
            cert_der: None,
            cert_sha256: None,
            cert_not_before: None,
            cert_not_after: None,
            encrypted_private_bundle: None,
            expires_at: None,
            status: KeyStatus::Active,
            created_at: base_ctx.now,
            updated_at: base_ctx.now,
            revoked_at: None,
            revoked_reason: None,
            row_version: 1,
        })
        .await
        .expect("insert user principal key");
    store
        .revoke_principal_key(
            base_ctx.tenant_id,
            user_key_id,
            Some("device_lost"),
            base_ctx.now + Duration::seconds(1),
        )
        .await
        .expect("revoke user principal key");
    escrow_key_id
}

async fn test_pki_and_escrow_dek_rotation<S: VaultStore + Sync>(store: &S, base_ctx: &TestCtx) {
    let escrow_pub = [0x55; 32];
    let escrow_key_id = seed_pki_and_escrow_key(store, base_ctx, escrow_pub).await;

    // Enforce require_org_escrow = true on tenant policy and rotate DEK cleanly.
    store
        .upsert_encryption_policy(&VaultEncryptionPolicy {
            id: Id::now_v7(),
            tenant_id: base_ctx.tenant_id,
            scope_kind: PolicyScopeKind::Tenant,
            scope_id: base_ctx.tenant_id,
            mode_policy: ModePolicy::RequireClientE2ee,
            default_mode: EncryptionMode::ClientE2eeDouble,
            enforce_on_user_vaults: false,
            require_org_escrow: true,
            require_escrow_on_user_vaults: false,
            block_unmigrated_writes: false,
            block_dirty_epoch_writes: true,
            updated_by_kind: ActorKind::System,
            updated_by_id: None,
            created_at: base_ctx.now,
            updated_at: base_ctx.now,
            row_version: 1,
        })
        .await
        .expect("upsert escrow policy");

    let mut ctx = TestCtx::new(1_780_000_200);
    ctx.tenant_id = base_ctx.tenant_id;
    ctx.owner_id = base_ctx.tenant_id;
    let mut vault = make_vault(&ctx, "escrow-rotated", EncryptionMode::ClientE2eeDouble);
    vault.owner_kind = VaultOwnerKind::Tenant;
    vault.owner_id = ctx.tenant_id;
    if store.store_kind() == StoreKind::Server {
        vault.outer_dek_id = Some(Id::now_v7());
        vault.outer_dek_epoch = Some(1);
    }
    let initial_escrow = seal_x25519_escrow_slot(
        &ctx,
        Id::now_v7(),
        escrow_key_id,
        &escrow_pub,
        ctx.dek_id,
        1,
        &ctx.dek,
    );
    store
        .create_vault(&vault, &[initial_escrow], None)
        .await
        .expect("create escrow-enforced vault");

    let new_dek_id = Id::now_v7();
    let new_dek = KeyBytes::new([0xA1; 32]);
    let rotated_escrow = seal_x25519_escrow_slot(
        &ctx,
        Id::now_v7(),
        escrow_key_id,
        &escrow_pub,
        new_dek_id,
        2,
        &new_dek,
    );
    let sync_seq = store
        .rotate_vault_dek(RotateVaultDekRequest {
            tenant_id: ctx.tenant_id,
            vault_id: ctx.vault_id,
            new_dek_id,
            new_dek_epoch: 2,
            new_slots: vec![rotated_escrow],
            expected_row_version: 1,
            now: ctx.now + Duration::seconds(5),
            audit: None,
        })
        .await
        .expect("rotate DEK with active org_escrow");
    assert_eq!(sync_seq, 1);

    let slots = store
        .list_key_slots(ctx.tenant_id, ctx.vault_id)
        .await
        .expect("list rotated slots");
    assert_eq!(slots.len(), 2);
    assert!(
        slots
            .iter()
            .any(|s| s.dek_epoch == 1 && s.status == KeyStatus::Rotated)
    );
    assert!(
        slots
            .iter()
            .any(|s| s.dek_epoch == 2 && s.status == KeyStatus::Active)
    );
}
