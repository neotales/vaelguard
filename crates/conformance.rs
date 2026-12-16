//! Backend-agnostic conformance suite for the Mark 2 [`VaultStore`].
//!
//! Included via `#[path = "../../conformance.rs"] mod shared;` inside each
//! store backend's integration test crate so every SQLite/PostgreSQL driver
//! satisfies identical Mark 2 store invariants: format/schema isolation,
//! group/KV addressing, fields/tags/attachments/history, standalone
//! certs/keys, templates, members/grants/shares, DEK reseal batches, KEK
//! rewrap, and the `ext/` stores.

#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::assert_is_empty
)]

use std::sync::Arc;

use neotales_dbapi::{Dialect, Pool};
use sha2::{Digest, Sha256};
use time::Duration;
use vaelguard_core::{
    ActorKind, AttachmentKey, AuditOutcome, CertEncoding, CertificateBody, ChangeEntityKind,
    ChangeOp, CreateSecretRequest, EncryptionMode, EvalGrantRequest, FieldKey, FieldStorage,
    FieldTypeHint, GrantEffect, GrantPrincipalKind, GrantScopeKind, GroupPrefix, Id,
    InstanceFlavor, KeyBody, KeyBodyFormat, KeyBytes, KeyEpochLayer, KeyKind, KeyStatus, KeyUsage,
    KeyVisibility, MemberRole, MemberState, PathSegment, PrincipalKind, ROOT_UUID,
    RedeemMemberShareRequest, ScopeStatus, SecretAddressWrite, SecretBytes, SecretKey, SecretText,
    ShareDomain, SlotLayer, SshKeyAlg, SshPrivateKey, StatefulFieldAdvanceRequest, StoreError,
    StoreFormat, TemplateState, Timestamp, UpdateSecretMetadataRequest, UpdateSecretRequest, Vault,
    VaultAttachment, VaultAuditInput, VaultCapability, VaultCert, VaultChangeLog, VaultGrant,
    VaultGroup, VaultKey, VaultKeyEpoch, VaultKeySlot, VaultMember, VaultMemberGroup,
    VaultMemberShare, VaultScope, VaultSecret, VaultSecretField, VaultSecretTag, VaultSlug,
    VaultStore, Vgpm2Codec, Vgpm2Payload, WrappedDekBody, floor_micros, slot_for_optional,
};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind as SealKeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
};
use vaelguard_store::ext::kek::{CaKeyRewrap, KekRewrap, KekRewrapError, WrappedResponseRewrap};
use vaelguard_store::{DekEpochReseal, MAX_DEK_RESEAL_BATCH};

/// Deterministic synthetic test timestamp rounded to microsecond precision.
pub fn ts(unix_secs: i64) -> Timestamp {
    floor_micros(Timestamp::from_unix_timestamp(unix_secs).expect("valid unix timestamp"))
        .expect("floor micros")
}

/// Wall-clock instant floored to microseconds (for APIs that sample real time).
pub fn wall_now() -> Timestamp {
    floor_micros(Timestamp::now_utc()).expect("floor micros")
}

/// Deterministic test context bound to one scope/vault/inner epoch.
pub struct TestCtx {
    /// Owning single-instance scope.
    pub scope_id: Id,
    /// Vault identifier.
    pub vault_id: Id,
    /// Inner DEK epoch row identifier (`vault_key_epoch.id`).
    pub epoch_id: Id,
    /// Inner DEK epoch number.
    pub epoch_num: u32,
    /// Owner/member principal identifier.
    pub owner_id: Id,
    /// Inner DEK bytes (epoch 1).
    pub dek: KeyBytes,
    /// Second inner DEK bytes (epoch 2, rotation target).
    pub dek2: KeyBytes,
    /// Server KEK bytes (key-slot wrapping).
    pub kek: KeyBytes,
    /// Replacement server KEK bytes.
    pub kek2: KeyBytes,
    /// Base instant for all fixture timestamps.
    pub now: Timestamp,
}

impl TestCtx {
    /// Fresh context with generated identifiers.
    #[must_use]
    pub fn new(now_secs: i64) -> Self {
        Self {
            scope_id: Id::now_v7(),
            vault_id: Id::now_v7(),
            epoch_id: Id::now_v7(),
            epoch_num: 1,
            owner_id: Id::now_v7(),
            dek: KeyBytes::new([0x42u8; 32]),
            dek2: KeyBytes::new([0x43u8; 32]),
            kek: KeyBytes::new([0x7Au8; 32]),
            kek2: KeyBytes::new([0x7Bu8; 32]),
            now: ts(now_secs),
        }
    }

    /// Base instant plus `secs` seconds.
    #[must_use]
    pub fn plus(&self, secs: i64) -> Timestamp {
        self.now + Duration::seconds(secs)
    }
}

/// Backend capability beyond the [`VaultStore`] trait: bounded DEK reseal
/// batches and coordinated KEK rewrap (inherent methods on the concrete
/// SQLite/PostgreSQL wrappers).
#[async_trait::async_trait]
pub trait ResealKekStore: VaultStore + 'static {
    /// Apply one bounded DEK reseal batch.
    async fn reseal_batch(
        &self,
        scope_id: Id,
        vault_id: Id,
        old_key_id: Id,
        replacements: &[DekEpochReseal],
        now: Timestamp,
        audit: Option<VaultAuditInput>,
    ) -> Result<u64, StoreError>;

    /// Rewrap all server-KEK tables atomically (slots, PKI CAs, SSH CAs,
    /// KDBX blobs, and optionally active wrapped responses).
    async fn kek_rewrap_all(
        &self,
        scope_id: Id,
        kek_id: &str,
        plan: &KekRewrap,
        wrapped: &[WrappedResponseRewrap],
        now: Timestamp,
        audit: VaultAuditInput,
    ) -> Result<u64, KekRewrapError>;

    /// Settle any prior in-flight KEK transaction.
    async fn kek_barrier(&self) -> Result<(), StoreError>;
}

/// Build the single-instance scope row for `ctx`.
#[must_use]
pub fn make_scope(ctx: &TestCtx, flavor: InstanceFlavor) -> VaultScope {
    VaultScope {
        id: ctx.scope_id,
        flavor,
        status: ScopeStatus::Active,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 0,
    }
}

/// Build a vault row bound to `ctx` (inner epoch `ctx.epoch_id`).
#[must_use]
pub fn make_vault(ctx: &TestCtx, slug: &str, mode: EncryptionMode) -> Vault {
    Vault {
        id: ctx.vault_id,
        scope_id: ctx.scope_id,
        slug: VaultSlug::parse(slug).expect("valid slug"),
        name: format!("Vault {slug}"),
        description: Some("Conformance fixture vault".to_owned()),
        vault_kind: vaelguard_core::VaultKind::Personal,
        encryption_mode: mode,
        current_inner_key_id: ctx.epoch_id,
        current_outer_key_id: None,
        rekey_required: false,
        sync_seq: 0,
        created_at: ctx.now,
        updated_at: ctx.now,
        deleted_at: None,
        row_version: 1,
    }
}

/// Build an inner DEK epoch row for `ctx`.
#[must_use]
pub fn make_epoch(ctx: &TestCtx, epoch: u64) -> VaultKeyEpoch {
    VaultKeyEpoch {
        vault_id: ctx.vault_id,
        id: if epoch == 1 {
            ctx.epoch_id
        } else {
            Id::now_v7()
        },
        layer: KeyEpochLayer::Inner,
        epoch,
        created_at: ctx.now,
        retired_at: None,
    }
}

fn seal_symmetric(
    dek: &KeyBytes,
    key_id: Id,
    epoch_num: u32,
    aad: &ContextAad,
    plaintext: &[u8],
) -> Vec<u8> {
    let ext = HeaderExt {
        dek_id: Some(key_id),
        dek_epoch: Some(epoch_num),
        ..HeaderExt::default()
    };
    VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(dek),
        &ext,
        aad,
        plaintext,
    )
    .expect("seal cell")
}

fn open_symmetric(dek: &KeyBytes, aad: &ContextAad, cipher: &[u8]) -> SecretBytes {
    let (_hdr, pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(dek),
        SealKeyKind::SymmetricKey,
        &OpenLimits::default(),
        aad,
        cipher,
    )
    .expect("open cell");
    pt
}

/// Wrap the fixture DEK into a key slot for `principal`.
#[must_use]
pub fn make_slot(
    ctx: &TestCtx,
    slot_id: Id,
    principal_kind: PrincipalKind,
    principal_id: Id,
) -> VaultKeySlot {
    let body = WrappedDekBody {
        dek: KeyBytes::new(*ctx.dek.expose()),
    }
    .encode();
    let aad = ContextAad::key_slot(
        ctx.scope_id,
        ctx.vault_id,
        SlotLayer::VaultDek,
        slot_id,
        ctx.epoch_id,
        ctx.epoch_num,
        principal_kind,
        principal_id,
        None,
    )
    .expect("slot aad");
    let kek_id = matches!(
        principal_kind,
        PrincipalKind::ServerKek | PrincipalKind::LocalMk
    )
    .then(|| "fixture-kek-v1".to_owned());
    let ext = HeaderExt {
        kek_id,
        dek_id: Some(ctx.epoch_id),
        dek_epoch: Some(ctx.epoch_num),
        slot_id: Some(slot_id),
        ..HeaderExt::default()
    };
    let wrapped_key = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&ctx.kek),
        &ext,
        &aad,
        body.expose(),
    )
    .expect("seal slot");
    VaultKeySlot {
        vault_id: ctx.vault_id,
        id: slot_id,
        key_id: ctx.epoch_id,
        layer: KeyEpochLayer::Inner,
        epoch: u64::from(ctx.epoch_num),
        principal_kind,
        principal_id,
        recipient_key_id: None,
        wrapped_key,
        status: KeyStatus::Active,
        expires_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 1,
    }
}

/// Seal a primary `value` cell (VGPM2 tag 1) under epoch 1.
#[must_use]
pub fn seal_value(ctx: &TestCtx, secret_id: Id, seal_id: Id, value: &[u8]) -> Vec<u8> {
    let encoded =
        Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(value))).expect("encode");
    let aad = ContextAad::secret_value(
        ctx.scope_id,
        ctx.vault_id,
        secret_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("value aad");
    seal_symmetric(
        &ctx.dek,
        ctx.epoch_id,
        ctx.epoch_num,
        &aad,
        encoded.expose(),
    )
}

/// Open a primary `value` cell sealed by [`seal_value`].
#[must_use]
pub fn open_value(ctx: &TestCtx, secret_id: Id, seal_id: Id, cipher: &[u8]) -> Vec<u8> {
    let aad = ContextAad::secret_value(
        ctx.scope_id,
        ctx.vault_id,
        secret_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("value aad");
    let pt = open_symmetric(&ctx.dek, &aad, cipher);
    match Vgpm2Codec::decode(pt.expose()).expect("decode value") {
        Vgpm2Payload::Value(bytes) => bytes.expose().to_vec(),
        _ => panic!("expected value payload"),
    }
}

/// Seal a `notes` cell (VGPM2 tag 2) under epoch 1.
#[must_use]
pub fn seal_notes(ctx: &TestCtx, secret_id: Id, seal_id: Id, text: &str) -> Vec<u8> {
    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Notes(SecretText::new(text))).expect("encode");
    let aad = ContextAad::secret_notes(
        ctx.scope_id,
        ctx.vault_id,
        secret_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("notes aad");
    seal_symmetric(
        &ctx.dek,
        ctx.epoch_id,
        ctx.epoch_num,
        &aad,
        encoded.expose(),
    )
}

/// Seal one custom `field` cell (VGPM2 tag 3) under epoch 1.
#[must_use]
pub fn seal_field_text(
    ctx: &TestCtx,
    secret_id: Id,
    field_id: Id,
    seal_id: Id,
    text: &str,
) -> Vec<u8> {
    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Field(SecretText::new(text))).expect("encode");
    let aad = ContextAad::secret_field(
        ctx.scope_id,
        ctx.vault_id,
        secret_id,
        field_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("field aad");
    seal_symmetric(
        &ctx.dek,
        ctx.epoch_id,
        ctx.epoch_num,
        &aad,
        encoded.expose(),
    )
}

/// Open one custom `field` cell sealed by [`seal_field_text`].
#[must_use]
pub fn open_field_text(
    ctx: &TestCtx,
    secret_id: Id,
    field_id: Id,
    seal_id: Id,
    cipher: &[u8],
) -> String {
    let aad = ContextAad::secret_field(
        ctx.scope_id,
        ctx.vault_id,
        secret_id,
        field_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("field aad");
    let pt = open_symmetric(&ctx.dek, &aad, cipher);
    match Vgpm2Codec::decode(pt.expose()).expect("decode field") {
        Vgpm2Payload::Field(text) => text.as_str().to_owned(),
        _ => panic!("expected field payload"),
    }
}

/// Seal raw attachment bytes (VG01 attachment envelope, no VGPM2 framing).
#[must_use]
pub fn seal_attachment(
    ctx: &TestCtx,
    secret_id: Id,
    attachment_id: Id,
    seal_id: Id,
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = ContextAad::secret_attachment(
        ctx.scope_id,
        ctx.vault_id,
        secret_id,
        attachment_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("attachment aad");
    seal_symmetric(&ctx.dek, ctx.epoch_id, ctx.epoch_num, &aad, plaintext)
}

/// Seal a standalone certificate cell (VGPM2 tag 4) under epoch 1.
#[must_use]
pub fn seal_cert(ctx: &TestCtx, item_id: Id, seal_id: Id, body: CertificateBody) -> Vec<u8> {
    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Certificate(body)).expect("encode cert");
    let aad = ContextAad::vault_cert(
        ctx.scope_id,
        ctx.vault_id,
        item_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("cert aad");
    seal_symmetric(
        &ctx.dek,
        ctx.epoch_id,
        ctx.epoch_num,
        &aad,
        encoded.expose(),
    )
}

/// Seal a standalone key cell (VGPM2 tag 5) under epoch 1.
#[must_use]
pub fn seal_key(ctx: &TestCtx, item_id: Id, seal_id: Id, body: KeyBody) -> Vec<u8> {
    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Key(body)).expect("encode key");
    let aad = ContextAad::vault_key(
        ctx.scope_id,
        ctx.vault_id,
        item_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("key aad");
    seal_symmetric(
        &ctx.dek,
        ctx.epoch_id,
        ctx.epoch_num,
        &aad,
        encoded.expose(),
    )
}

/// Fresh symmetric key body fixture (rebuildable: `KeyBody` is not `Clone`).
#[must_use]
pub fn fixture_sym_key_body() -> KeyBody {
    KeyBody {
        key_usage: KeyUsage::Symmetric,
        visibility: KeyVisibility::Private,
        algorithm: "symmetric-256".to_owned(),
        format: KeyBodyFormat::Unified(vaelguard_core::UnifiedKeyMaterial {
            key_kind: KeyKind::Symmetric256,
            public_key: None,
            private_key: Some(SecretBytes::from_slice(&[0x5Au8; 32])),
            comment: String::new(),
        }),
    }
}

/// Fresh DER certificate body fixture (rebuildable: not `Clone`).
#[must_use]
pub fn fixture_cert_body() -> CertificateBody {
    CertificateBody {
        encoding: CertEncoding::Der,
        leaf: vec![
            0x30, 0x0E, 0x30, 0x03, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x01, 0x03, 0x02,
            0x00, 0xAB,
        ],
        chain: vec![],
    }
}

/// Seal arbitrary bytes under an explicit KEK (ext-store fixtures).
#[must_use]
pub fn seal_bytes(kek: &KeyBytes, aad: &ContextAad, plaintext: &[u8]) -> Vec<u8> {
    VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(kek),
        &HeaderExt::default(),
        aad,
        plaintext,
    )
    .expect("seal bytes")
}

/// SHA-256 digest helper for field/tag/share fixtures.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Build a secret header with a freshly sealed primary value. Returns the
/// header and its `value_seal_id`.
#[must_use]
pub fn make_secret(
    ctx: &TestCtx,
    group_id: Option<Id>,
    leaf: &str,
    secret_type: &str,
    revision: i64,
    value: &[u8],
) -> (VaultSecret, Id) {
    let id = Id::now_v7();
    let seal_id = Id::now_v7();
    let secret = VaultSecret {
        id,
        vault_id: ctx.vault_id,
        group_id,
        group_slot: slot_for_optional(group_id),
        leaf_key: PathSegment::parse(leaf).expect("valid leaf"),
        secret_type: secret_type.to_owned(),
        template_revision: revision,
        url: None,
        url_origin: None,
        username: None,
        sort_order: 0,
        icon_id: None,
        row_version: 1,
        created_at: ctx.now,
        updated_at: ctx.now,
        deleted_at: None,
        expires_at: None,
        disabled: false,
        created_by_kind: ActorKind::User,
        created_by_id: Some(ctx.owner_id),
        updated_by_kind: ActorKind::User,
        updated_by_id: Some(ctx.owner_id),
        value_cipher: seal_value(ctx, id, seal_id, value),
        value_seal_id: seal_id,
        value_key_id: ctx.epoch_id,
        value_outer_key_id: None,
        notes_cipher: None,
        notes_seal_id: None,
        notes_key_id: None,
        notes_outer_key_id: None,
    };
    (secret, seal_id)
}

/// Attach a sealed notes cell to a secret header built by [`make_secret`].
pub fn with_notes(ctx: &TestCtx, secret: &mut VaultSecret, text: &str) {
    let seal_id = Id::now_v7();
    secret.notes_cipher = Some(seal_notes(ctx, secret.id, seal_id, text));
    secret.notes_seal_id = Some(seal_id);
    secret.notes_key_id = Some(ctx.epoch_id);
    secret.notes_outer_key_id = None;
}

/// Build a group row under `parent` (`None` = root) with canonical prefix.
#[must_use]
pub fn make_group(ctx: &TestCtx, parent: Option<&VaultGroup>, slug: &str) -> VaultGroup {
    let segment = PathSegment::parse(slug).expect("valid slug segment");
    let full_prefix = match parent {
        None => GroupPrefix::from_segments(std::slice::from_ref(&segment)).expect("prefix"),
        Some(parent) => {
            let mut segments = parent.full_prefix.segments().to_vec();
            segments.push(segment.clone());
            GroupPrefix::from_segments(&segments).expect("prefix")
        }
    };
    VaultGroup {
        id: Id::now_v7(),
        vault_id: ctx.vault_id,
        parent_id: parent.map(|g| g.id),
        parent_slot: slot_for_optional(parent.map(|g| g.id)),
        name: slug.to_owned(),
        slug: segment,
        icon_id: None,
        sort_order: 0,
        full_prefix,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    }
}

/// Build a `plain` custom field row (digest assigned by the helper).
#[must_use]
pub fn plain_field(
    ctx: &TestCtx,
    secret_id: Id,
    field_id: Id,
    key: &str,
    hint: FieldTypeHint,
    value: &str,
) -> VaultSecretField {
    VaultSecretField::plain(
        ctx.vault_id,
        secret_id,
        field_id,
        FieldKey::parse(key).expect("valid field key"),
        None,
        hint,
        0,
        value.to_owned(),
    )
}

/// Build a `sealed` custom field row carrying a `Keep`/stub-compatible cell.
#[must_use]
pub fn sealed_field(
    ctx: &TestCtx,
    secret_id: Id,
    field_id: Id,
    key: &str,
    hint: FieldTypeHint,
    plain_text: &str,
) -> (VaultSecretField, Id) {
    let seal_id = Id::now_v7();
    let cipher = seal_field_text(ctx, secret_id, field_id, seal_id, plain_text);
    (
        VaultSecretField::sealed(
            ctx.vault_id,
            secret_id,
            field_id,
            FieldKey::parse(key).expect("valid field key"),
            None,
            hint,
            0,
            cipher,
            seal_id,
            ctx.epoch_id,
            None,
        ),
        seal_id,
    )
}

/// Build an unrevealed sealed-field stub (Keep semantics): sealed columns
/// cleared so the store must preserve the stored cell byte-for-byte.
#[must_use]
pub fn sealed_field_stub(
    ctx: &TestCtx,
    secret_id: Id,
    field_id: Id,
    key: &str,
    hint: FieldTypeHint,
) -> VaultSecretField {
    VaultSecretField {
        vault_id: ctx.vault_id,
        secret_id,
        field_id,
        field_key: FieldKey::parse(key).expect("valid field key"),
        label: None,
        type_hint: hint,
        sort_order: 0,
        storage: FieldStorage::Sealed,
        plain_value: None,
        plain_digest: None,
        sealed_value: None,
        seal_id: None,
        key_id: None,
        outer_key_id: None,
    }
}

/// Scoped tag pair via the strict parser.
#[must_use]
pub fn tag(ctx: &TestCtx, secret_id: Id, raw: &str) -> VaultSecretTag {
    VaultSecretTag::parse_scoped_pair(ctx.vault_id, secret_id, raw).expect("valid tag")
}

/// Redacted audit input bound to `ctx`.
#[must_use]
pub fn audit(ctx: &TestCtx, action: &str, at: Timestamp) -> VaultAuditInput {
    VaultAuditInput {
        id: Id::now_v7(),
        scope_id: Some(ctx.scope_id),
        vault_id: Some(ctx.vault_id),
        actor_kind: ActorKind::User,
        actor_id: Some(ctx.owner_id),
        token_id: None,
        action: action.to_owned(),
        subject_kind: Some("secret".to_owned()),
        subject_id: None,
        outcome: AuditOutcome::Ok,
        ip: None,
        user_agent: None,
        detail_code: None,
        created_at: at,
    }
}

/// Create the scope, vault, initial epoch, and a server-KEK slot (remote flow).
pub async fn setup_remote_vault<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    store
        .create_scope(&make_scope(ctx, InstanceFlavor::Business), None)
        .await
        .expect("create scope");
    let epoch = make_epoch(ctx, 1);
    let slot = make_slot(ctx, Id::now_v7(), PrincipalKind::ServerKek, ctx.owner_id);
    store
        .create_vault(
            &make_vault(ctx, "team-prod", EncryptionMode::ServerSealed),
            &[epoch],
            &[slot],
            None,
        )
        .await
        .expect("create vault");
}

/// Create one secret via `ByGroup` addressing and fetch it back.
pub async fn create_secret_by_group<S: VaultStore + Sync>(
    store: &S,
    ctx: &TestCtx,
    group_id: Option<Id>,
    leaf: &str,
    secret_type: &str,
    value: &[u8],
    fields: Vec<VaultSecretField>,
    tags: Vec<VaultSecretTag>,
) -> VaultSecret {
    let (secret, _seal) = make_secret(ctx, group_id, leaf, secret_type, 1, value);
    let secret_id = secret.id;
    store
        .create_secret(CreateSecretRequest {
            scope_id: ctx.scope_id,
            secret,
            address: SecretAddressWrite::ByGroup {
                group_id,
                leaf_key: PathSegment::parse(leaf).expect("leaf"),
            },
            fields,
            tags,
            audit: None,
        })
        .await
        .expect("create secret");
    store
        .get_secret(ctx.scope_id, ctx.vault_id, secret_id)
        .await
        .expect("fetch created secret")
}

/// Produce a replacement secret header carrying a fresh value seal.
#[must_use]
pub fn resealed_secret(ctx: &TestCtx, base: &VaultSecret, value: &[u8]) -> VaultSecret {
    let mut next = base.clone();
    let seal_id = Id::now_v7();
    next.value_cipher = seal_value(ctx, base.id, seal_id, value);
    next.value_seal_id = seal_id;
    next
}

// --- Remote-server conformance ------------------------------------------------

/// Run the full Mark 2 remote-server conformance suite against a fresh store
/// (empty database: no scope/vault yet) bound to `pool`/`dialect` for the
/// `ext/` stores.
#[allow(clippy::too_many_lines)]
pub async fn run_remote_conformance<S: ResealKekStore>(
    store: Arc<S>,
    pool: Arc<dyn Pool>,
    dialect: Dialect,
) {
    let ctx = TestCtx::new(1_780_000_000);
    setup_remote_vault(store.as_ref(), &ctx).await;
    test_scope_vault_lifecycle(&*store, &ctx).await;
    test_templates(&*store, &ctx).await;
    let ids = test_groups_and_secrets(&*store, &ctx).await;
    test_fields_tags(&*store, &ctx).await;
    test_attachments_history(&*store, &ctx).await;
    test_certs_keys(&*store, &ctx).await;
    test_members_grants_shares(&store, &ctx).await;
    test_audit_changes(&*store, &ctx).await;
    test_dek_reseal(&*store, &ctx).await;
    test_ext_stores(&*store, &ctx, &pool, dialect).await;
    test_kek_rewrap(&store, &ctx, &pool, dialect).await;
    test_sentinel_redaction(&*store, &ctx).await;
    let _ = ids;
}

async fn test_scope_vault_lifecycle<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    // Single-instance scope: a second scope row is a Conflict.
    let second = VaultScope {
        id: Id::now_v7(),
        ..make_scope(ctx, InstanceFlavor::User)
    };
    assert_eq!(
        store.create_scope(&second, None).await,
        Err(StoreError::Conflict)
    );
    let scopes = store.list_scopes().await.expect("list scopes");
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].id, ctx.scope_id);

    // Multiple vaults in the sole scope (remote server).
    let mut ctx2 = TestCtx::new(1_780_000_100);
    ctx2.scope_id = ctx.scope_id;
    let epoch2 = make_epoch(&ctx2, 1);
    let slot2 = make_slot(&ctx2, Id::now_v7(), PrincipalKind::ServerKek, ctx2.owner_id);
    store
        .create_vault(
            &make_vault(&ctx2, "second-vault", EncryptionMode::ServerSealed),
            std::slice::from_ref(&epoch2),
            &[slot2],
            None,
        )
        .await
        .expect("second vault in same scope");
    let vaults = store.list_vaults(ctx.scope_id).await.expect("list vaults");
    assert_eq!(vaults.len(), 2);
    let by_slug = store
        .get_vault_by_slug(
            ctx.scope_id,
            &VaultSlug::parse("second-vault").expect("slug"),
        )
        .await
        .expect("vault by slug");
    assert_eq!(by_slug.id, ctx2.vault_id);

    // Vault trash/restore round-trip on the second vault.
    store
        .trash_vault(ctx.scope_id, ctx2.vault_id, 1, ctx.plus(5_000), None)
        .await
        .expect("trash second vault");
    assert_eq!(
        store
            .get_vault_by_slug(
                ctx.scope_id,
                &VaultSlug::parse("second-vault").expect("slug")
            )
            .await,
        Err(StoreError::NotFound)
    );
    store
        .restore_vault(ctx.scope_id, ctx2.vault_id, 2, ctx.plus(5_001), None)
        .await
        .expect("restore second vault");

    // Duplicate live slug conflicts.
    let mut dup_ctx = TestCtx::new(1_780_000_200);
    dup_ctx.scope_id = ctx.scope_id;
    let dup_vault = make_vault(&dup_ctx, "team-prod", EncryptionMode::ServerSealed);
    assert_eq!(
        store
            .create_vault(
                &dup_vault,
                &[],
                &[make_slot(
                    &dup_ctx,
                    Id::now_v7(),
                    PrincipalKind::ServerKek,
                    dup_ctx.owner_id
                )],
                None
            )
            .await,
        Err(StoreError::Conflict)
    );
}

struct GroupIds {
    prod: Id,
    api: Id,
    secret_in_api: Id,
    root_secret: Id,
}

#[allow(clippy::too_many_lines)]
async fn test_groups_and_secrets<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) -> GroupIds {
    let prod = make_group(ctx, None, "prod");
    store
        .create_group(ctx.scope_id, &prod, None)
        .await
        .expect("create prod group");
    // Bytewise NFC case-sensitive uniqueness: "Prod" is a distinct group.
    let prod_caps = make_group(ctx, None, "Prod");
    store
        .create_group(ctx.scope_id, &prod_caps, None)
        .await
        .expect("create Prod group (case-sensitive)");
    // Duplicate slug under the same parent slot conflicts.
    let dup = make_group(ctx, None, "prod");
    assert_eq!(
        store.create_group(ctx.scope_id, &dup, None).await,
        Err(StoreError::Conflict)
    );

    let api = make_group(ctx, Some(&prod), "api");
    store
        .create_group(ctx.scope_id, &api, None)
        .await
        .expect("create prod/api group");

    // Root-level duplicate keys conflict via the ROOT slot; case differs.
    let root_secret = create_secret_by_group(
        store,
        ctx,
        None,
        "Prod",
        "api_key",
        b"root-prod-value",
        vec![],
        vec![],
    )
    .await;
    assert_eq!(
        open_value(
            ctx,
            root_secret.id,
            root_secret.value_seal_id,
            &root_secret.value_cipher
        ),
        b"root-prod-value"
    );
    create_secret_by_group(
        store,
        ctx,
        None,
        "prod",
        "api_key",
        b"root-lower-value",
        vec![],
        vec![],
    )
    .await;
    let (dup_secret, _) = make_secret(ctx, None, "Prod", "api_key", 1, b"dup");
    assert_eq!(
        store
            .create_secret(CreateSecretRequest {
                scope_id: ctx.scope_id,
                secret: dup_secret,
                address: SecretAddressWrite::ByGroup {
                    group_id: None,
                    leaf_key: PathSegment::parse("Prod").expect("leaf"),
                },
                fields: vec![],
                tags: vec![],
                audit: None,
            })
            .await,
        Err(StoreError::Conflict)
    );

    // Grouped secret + 2-seek lookup by SecretKey.
    let grouped = create_secret_by_group(
        store,
        ctx,
        Some(api.id),
        "stripe-key",
        "api_key",
        b"sk-live-fixture",
        vec![],
        vec![],
    )
    .await;
    let found = store
        .get_secret_by_key(
            ctx.scope_id,
            ctx.vault_id,
            &SecretKey::parse("prod/api/stripe-key").expect("key"),
        )
        .await
        .expect("grouped lookup");
    assert_eq!(found.id, grouped.id);
    let root_found = store
        .get_secret_by_key(
            ctx.scope_id,
            ctx.vault_id,
            &SecretKey::parse("Prod").expect("key"),
        )
        .await
        .expect("root lookup");
    assert_eq!(root_found.id, root_secret.id);
    assert_eq!(
        store
            .get_secret_by_key(
                ctx.scope_id,
                ctx.vault_id,
                &SecretKey::parse("prod/api/missing").expect("key")
            )
            .await,
        Err(StoreError::NotFound)
    );

    // O(subgroups) rename: zero secret row_version bumps, zero reseals.
    let before = store
        .get_secret(ctx.scope_id, ctx.vault_id, grouped.id)
        .await
        .expect("before rename");
    let mut renamed = prod.clone();
    renamed.slug = PathSegment::parse("production").expect("slug");
    renamed.full_prefix = GroupPrefix::parse("production").expect("prefix");
    renamed.updated_at = ctx.plus(100);
    store
        .update_group(ctx.scope_id, &renamed, prod.row_version, None)
        .await
        .expect("rename prod group");
    let after = store
        .get_secret(ctx.scope_id, ctx.vault_id, grouped.id)
        .await
        .expect("after rename");
    assert_eq!(after.row_version, before.row_version);
    assert_eq!(after.value_cipher, before.value_cipher);
    assert_eq!(after.value_seal_id, before.value_seal_id);
    let moved_lookup = store
        .get_secret_by_key(
            ctx.scope_id,
            ctx.vault_id,
            &SecretKey::parse("production/api/stripe-key").expect("key"),
        )
        .await
        .expect("lookup after rename");
    assert_eq!(moved_lookup.id, grouped.id);

    // Stale CAS on update_group fails the precondition.
    let stale = store
        .get_group(ctx.scope_id, ctx.vault_id, prod.id)
        .await
        .expect("renamed group");
    assert_eq!(
        store
            .update_group(ctx.scope_id, &stale, prod.row_version, None)
            .await,
        Err(StoreError::PreconditionFailed)
    );

    // Move api group under Prod (case-distinct root group).
    let api_now = store
        .get_group(ctx.scope_id, ctx.vault_id, api.id)
        .await
        .expect("api group");
    assert_eq!(api_now.full_prefix.as_str(), "production/api");
    store
        .move_group(
            ctx.scope_id,
            ctx.vault_id,
            api.id,
            Some(prod_caps.id),
            api_now.row_version,
            ctx.plus(110),
            None,
        )
        .await
        .expect("move api group");
    let after_move = store
        .get_secret(ctx.scope_id, ctx.vault_id, grouped.id)
        .await
        .expect("after move");
    assert_eq!(after_move.row_version, before.row_version);
    assert_eq!(after_move.value_cipher, before.value_cipher);
    let api_moved = store
        .get_group(ctx.scope_id, ctx.vault_id, api.id)
        .await
        .expect("moved group");
    assert_eq!(api_moved.full_prefix.as_str(), "Prod/api");

    // Cycle rejection: move Prod under its own descendant api.
    let prod_now = store
        .get_group(ctx.scope_id, ctx.vault_id, prod_caps.id)
        .await
        .expect("Prod group");
    assert_eq!(
        store
            .move_group(
                ctx.scope_id,
                ctx.vault_id,
                prod_caps.id,
                Some(api.id),
                prod_now.row_version,
                ctx.plus(111),
                None,
            )
            .await,
        Err(StoreError::Conflict)
    );

    // Cycle rejection via update_group reparenting: moving Prod under its
    // own descendant api through a plain group update must also fail.
    let prod_caps_now = store
        .get_group(ctx.scope_id, ctx.vault_id, prod_caps.id)
        .await
        .expect("Prod group for update cycle");
    let mut reparented = prod_caps_now.clone();
    reparented.parent_id = Some(api.id);
    reparented.parent_slot = slot_for_optional(Some(api.id));
    reparented.full_prefix = GroupPrefix::parse("Prod/api/Prod").expect("reparent prefix");
    reparented.updated_at = ctx.plus(112);
    assert_eq!(
        store
            .update_group(ctx.scope_id, &reparented, prod_caps_now.row_version, None)
            .await,
        Err(StoreError::Conflict)
    );

    // Depth bound: a 9-deep core prefix cannot even be constructed, and a
    // move that would exceed depth 8 / the 1024-byte key bound is rejected.
    let nine = (0..9)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/");
    assert!(GroupPrefix::parse(&nine).is_err());

    // 1024-byte full-key bound on move: an 8-deep chain of 120-byte slugs
    // (deepest prefix 967 bytes) holding a 120-byte leaf cannot move under
    // any additional parent without breaching len(prefix)+1+leaf <= 1024.
    let slug120 = |ch: char| ch.to_string().repeat(120);
    let mut chain_parent: Option<VaultGroup> = None;
    let mut chain_root_id = Id::nil();
    for depth in 0..8 {
        let group = make_group(
            ctx,
            chain_parent.as_ref(),
            &slug120(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'][depth]),
        );
        if depth == 0 {
            chain_root_id = group.id;
        }
        store
            .create_group(ctx.scope_id, &group, None)
            .await
            .expect("create 120-byte chain group");
        chain_parent = Some(group);
    }
    let deepest = chain_parent.expect("deepest chain group");
    create_secret_by_group(
        store,
        ctx,
        Some(deepest.id),
        &slug120('x'),
        "api_key",
        b"deep-leaf",
        vec![],
        vec![],
    )
    .await;
    let carrier = make_group(ctx, None, &slug120('z'));
    store
        .create_group(ctx.scope_id, &carrier, None)
        .await
        .expect("create carrier group");
    let chain_root = store
        .get_group(ctx.scope_id, ctx.vault_id, chain_root_id)
        .await
        .expect("chain root");
    let move_result = store
        .move_group(
            ctx.scope_id,
            ctx.vault_id,
            chain_root_id,
            Some(carrier.id),
            chain_root.row_version,
            ctx.plus(115),
            None,
        )
        .await;
    assert!(
        matches!(move_result, Err(StoreError::Invalid | StoreError::Conflict)),
        "1024-byte bound move must be rejected, got {move_result:?}"
    );

    // Sibling reorder (groups): input order wins, sparse sort orders assigned.
    let g_b = make_group(ctx, None, "reorder-b");
    let g_a = make_group(ctx, None, "reorder-a");
    store
        .create_group(ctx.scope_id, &g_b, None)
        .await
        .expect("g_b");
    store
        .create_group(ctx.scope_id, &g_a, None)
        .await
        .expect("g_a");
    store
        .reorder_groups(
            ctx.scope_id,
            ctx.vault_id,
            None,
            &[prod.id, g_a.id, g_b.id, prod_caps.id],
            ctx.plus(120),
            None,
        )
        .await
        .expect("reorder root groups");
    let children = store
        .list_group_children(ctx.scope_id, ctx.vault_id, None)
        .await
        .expect("root children");
    let pos = |id: Id| {
        children
            .iter()
            .position(|g| g.id == id)
            .expect("child present")
    };
    assert!(
        pos(prod.id) < pos(g_a.id) && pos(g_a.id) < pos(g_b.id) && pos(g_b.id) < pos(prod_caps.id)
    );
    assert_eq!(
        store
            .reorder_groups(
                ctx.scope_id,
                ctx.vault_id,
                None,
                &[prod.id, prod.id],
                ctx.plus(121),
                None
            )
            .await,
        Err(StoreError::Invalid)
    );
    assert_eq!(
        store
            .reorder_groups(
                ctx.scope_id,
                ctx.vault_id,
                None,
                &[Id::now_v7()],
                ctx.plus(122),
                None
            )
            .await,
        Err(StoreError::NotFound)
    );

    // Sibling reorder (secrets) + CAS-guarded metadata sort patch.
    let s1 = create_secret_by_group(
        store,
        ctx,
        None,
        "order-1",
        "api_key",
        b"one",
        vec![],
        vec![],
    )
    .await;
    let s2 = create_secret_by_group(
        store,
        ctx,
        None,
        "order-2",
        "api_key",
        b"two",
        vec![],
        vec![],
    )
    .await;
    store
        .reorder_secrets(
            ctx.scope_id,
            ctx.vault_id,
            None,
            &[s2.id, s1.id],
            ctx.plus(130),
            None,
        )
        .await
        .expect("reorder root secrets");
    let root_secrets = store
        .list_secrets_in_group(ctx.scope_id, ctx.vault_id, None, false)
        .await
        .expect("root secrets");
    let spos = |id: Id| {
        root_secrets
            .iter()
            .position(|s| s.id == id)
            .expect("secret present")
    };
    assert!(spos(s2.id) < spos(s1.id));
    let meta_req = UpdateSecretMetadataRequest {
        scope_id: ctx.scope_id,
        vault_id: ctx.vault_id,
        secret_id: s1.id,
        address: None,
        url: vaelguard_core::PatchField::Unchanged,
        username: vaelguard_core::PatchField::Unchanged,
        icon_id: vaelguard_core::PatchField::Unchanged,
        sort_order: Some(999_999),
        disabled: None,
        expires_at: vaelguard_core::PatchField::Unchanged,
        expected_row_version: s1.row_version,
        now: ctx.plus(131),
        audit: None,
    };
    assert_eq!(
        store.update_secret_metadata(meta_req.clone()).await,
        Err(StoreError::PreconditionFailed)
    );
    let s1_now = store
        .get_secret(ctx.scope_id, ctx.vault_id, s1.id)
        .await
        .expect("s1");
    let mut meta_now = meta_req;
    meta_now.expected_row_version = s1_now.row_version;
    store
        .update_secret_metadata(meta_now)
        .await
        .expect("metadata sort patch with fresh CAS");
    let s1_after = store
        .get_secret(ctx.scope_id, ctx.vault_id, s1.id)
        .await
        .expect("s1 after");
    assert_eq!(s1_after.sort_order, 999_999);
    assert_eq!(s1_after.row_version, s1_now.row_version + 1);

    // Flat K/V write auto-creates missing ancestor groups atomically.
    let (flat, _) = make_secret(ctx, None, "deep-leaf", "api_key", 1, b"flat-value");
    let flat_id = flat.id;
    store
        .create_secret(CreateSecretRequest {
            scope_id: ctx.scope_id,
            secret: flat,
            address: SecretAddressWrite::ByKey {
                key: SecretKey::parse("flat/a/b/deep-leaf").expect("key"),
                create_missing_groups: true,
            },
            fields: vec![],
            tags: vec![],
            audit: None,
        })
        .await
        .expect("flat create with auto groups");
    let auto = store
        .get_group_by_prefix(
            ctx.scope_id,
            ctx.vault_id,
            &GroupPrefix::parse("flat/a/b").expect("prefix"),
        )
        .await
        .expect("auto-created deepest group");
    assert_eq!(auto.name, "b");
    let flat_found = store
        .get_secret_by_key(
            ctx.scope_id,
            ctx.vault_id,
            &SecretKey::parse("flat/a/b/deep-leaf").expect("key"),
        )
        .await
        .expect("flat lookup");
    assert_eq!(flat_found.id, flat_id);

    // Rollback: a validation failure leaves zero empty groups behind.
    let groups_before = store
        .list_groups(ctx.scope_id, ctx.vault_id)
        .await
        .expect("groups before rollback probe")
        .len();
    let bad_field = VaultSecretField::plain(
        ctx.vault_id,
        Id::now_v7(),
        Id::now_v7(),
        FieldKey::parse("api_token").expect("key"),
        None,
        FieldTypeHint::Password,
        0,
        "must-not-persist".to_owned(),
    );
    let (bad, _) = make_secret(ctx, None, "rollback-leaf", "api_key", 1, b"bad");
    let mut bad_field = bad_field;
    bad_field.secret_id = bad.id;
    assert_eq!(
        store
            .create_secret(CreateSecretRequest {
                scope_id: ctx.scope_id,
                secret: bad,
                address: SecretAddressWrite::ByKey {
                    key: SecretKey::parse("ghost/x/y/rollback-leaf").expect("key"),
                    create_missing_groups: true,
                },
                fields: vec![bad_field],
                tags: vec![],
                audit: None,
            })
            .await,
        Err(StoreError::Invalid)
    );
    let groups_after = store
        .list_groups(ctx.scope_id, ctx.vault_id)
        .await
        .expect("groups after rollback probe");
    assert_eq!(groups_after.len(), groups_before);
    assert!(
        store
            .get_group_by_prefix(
                ctx.scope_id,
                ctx.vault_id,
                &GroupPrefix::parse("ghost/x/y").expect("prefix")
            )
            .await
            .is_err()
    );

    // ByKey without auto-create refuses missing groups.
    let (strict, _) = make_secret(ctx, None, "strict-leaf", "api_key", 1, b"strict");
    assert_eq!(
        store
            .create_secret(CreateSecretRequest {
                scope_id: ctx.scope_id,
                secret: strict,
                address: SecretAddressWrite::ByKey {
                    key: SecretKey::parse("nope/nope/strict-leaf").expect("key"),
                    create_missing_groups: false,
                },
                fields: vec![],
                tags: vec![],
                audit: None,
            })
            .await,
        Err(StoreError::NotFound)
    );

    GroupIds {
        prod: prod.id,
        api: api.id,
        secret_in_api: grouped.id,
        root_secret: root_secret.id,
    }
}

#[allow(clippy::too_many_lines)]
async fn test_templates<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    let builtins = store
        .list_templates(None, false)
        .await
        .expect("list built-in templates");
    assert_eq!(builtins.len(), 9);
    let types: Vec<&str> = builtins.iter().map(|m| m.secret_type.as_str()).collect();
    for expected in [
        "login",
        "api_key",
        "ssh",
        "device",
        "wifi",
        "database",
        "credit_card",
        "bank_account",
        "ssn",
    ] {
        assert!(types.contains(&expected), "missing built-in {expected}");
    }
    let login = store
        .get_template("login", 1)
        .await
        .expect("login template");
    assert!(
        login
            .fields
            .iter()
            .any(|f| f.field_key.as_str() == "password"
                && f.target == vaelguard_core::TemplateFieldTarget::Value)
    );
    // Persisted value_rule round-trips through the DB: credit_card.exp
    // keeps DateMonthOnly and database.port keeps its integer range.
    let credit_card = store
        .get_template("credit_card", 1)
        .await
        .expect("credit_card template");
    let exp = credit_card
        .fields
        .iter()
        .find(|f| f.field_key.as_str() == "exp")
        .expect("credit_card exp field");
    assert_eq!(
        exp.value_rule,
        Some(vaelguard_core::FieldValueRule::DateMonthOnly)
    );
    let database = store
        .get_template("database", 1)
        .await
        .expect("database template");
    let port = database
        .fields
        .iter()
        .find(|f| f.field_key.as_str() == "port")
        .expect("database port field");
    assert_eq!(
        port.value_rule,
        Some(vaelguard_core::FieldValueRule::IntegerRange {
            min: 1,
            max: 65_535
        })
    );

    // Custom template publish under a custom_<32hex> type owned by the scope.
    let mut custom = vaelguard_core::builtin_templates()
        .into_iter()
        .find(|m| m.secret_type == "api_key")
        .expect("api_key builtin");
    "custom_0123456789abcdef0123456789abcdef".clone_into(&mut custom.secret_type);
    custom.owner_scope_id = Some(ctx.scope_id);
    store
        .publish_template(&custom, None)
        .await
        .expect("publish custom template");
    assert_eq!(
        store.publish_template(&custom, None).await,
        Err(StoreError::Conflict)
    );

    let secret = create_secret_by_group(
        store,
        ctx,
        None,
        "custom-item",
        &custom.secret_type.clone(),
        b"custom-value",
        vec![],
        vec![],
    )
    .await;

    // Retire: new writes refused, pinned secret stays readable and editable.
    store
        .retire_template(&custom.secret_type, 1, ctx.plus(200), None)
        .await
        .expect("retire custom template");
    let (blocked, _) = make_secret(
        ctx,
        None,
        "custom-blocked",
        &custom.secret_type.clone(),
        1,
        b"x",
    );
    assert_eq!(
        store
            .create_secret(CreateSecretRequest {
                scope_id: ctx.scope_id,
                secret: blocked,
                address: SecretAddressWrite::ByGroup {
                    group_id: None,
                    leaf_key: PathSegment::parse("custom-blocked").expect("leaf"),
                },
                fields: vec![],
                tags: vec![],
                audit: None,
            })
            .await,
        Err(StoreError::Refused)
    );
    let current = store
        .get_secret(ctx.scope_id, ctx.vault_id, secret.id)
        .await
        .expect("retired-pinned secret readable");
    store
        .update_secret(UpdateSecretRequest {
            scope_id: ctx.scope_id,
            vault_id: ctx.vault_id,
            secret_id: current.id,
            secret: resealed_secret(ctx, &current, b"custom-value-v2"),
            address: None,
            fields: None,
            tags: None,
            expected_row_version: current.row_version,
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            now: ctx.plus(201),
            audit: None,
        })
        .await
        .expect("retired-pinned secret editable");
    let listed = store
        .list_templates(Some(ctx.scope_id), true)
        .await
        .expect("list custom templates");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, TemplateState::Retired);
    let published_only = store
        .list_templates(Some(ctx.scope_id), false)
        .await
        .expect("list live custom templates");
    assert!(published_only.is_empty());
}

#[allow(clippy::too_many_lines)]
async fn test_fields_tags<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    let host_id = Id::now_v7();
    let pw_id = Id::now_v7();
    let hotp_id = Id::now_v7();
    let recovery_id = Id::now_v7();
    // Sealed fields bind to the real secret id, so build the secret first.
    let (mut secret, _) = make_secret(ctx, None, "fielded-2", "api_key", 1, b"primary");
    let sid = secret.id;
    with_notes(ctx, &mut secret, "fixture notes");
    let (pw_field, pw_seal) = sealed_field(
        ctx,
        sid,
        pw_id,
        "api_token",
        FieldTypeHint::Secret,
        "sealed-token-value",
    );
    let (hotp_field, hotp_seal) = sealed_field(
        ctx,
        sid,
        hotp_id,
        "hotp",
        FieldTypeHint::Hotp,
        "hotp-counter-0",
    );
    let (recovery_field, _recovery_seal) = sealed_field(
        ctx,
        sid,
        recovery_id,
        "recovery_codes",
        FieldTypeHint::RecoveryCodes,
        "REC-0001",
    );
    let host_field = plain_field(
        ctx,
        sid,
        host_id,
        "host",
        FieldTypeHint::Text,
        "db.internal",
    );
    let tags = vec![
        tag(ctx, sid, "env=prod"),
        tag(ctx, sid, "env=prod"),
        tag(ctx, sid, "team=a=b"),
    ];
    store
        .create_secret(CreateSecretRequest {
            scope_id: ctx.scope_id,
            secret,
            address: SecretAddressWrite::ByGroup {
                group_id: None,
                leaf_key: PathSegment::parse("fielded-2").expect("leaf"),
            },
            fields: vec![host_field, pw_field, hotp_field, recovery_field],
            tags,
            audit: None,
        })
        .await
        .expect("create fielded secret");
    let _ = (pw_seal, hotp_seal);

    // Plain exact lookup via digest; sealed rows are never digest-indexed.
    let digest = sha256(b"db.internal");
    let found = store
        .find_secret_ids_by_field(
            ctx.scope_id,
            ctx.vault_id,
            &FieldKey::parse("host").expect("key"),
            &digest,
        )
        .await
        .expect("find by plain digest");
    assert_eq!(found, vec![sid]);
    let sealed_digest = sha256(b"sealed-token-value");
    let not_found = store
        .find_secret_ids_by_field(
            ctx.scope_id,
            ctx.vault_id,
            &FieldKey::parse("api_token").expect("key"),
            &sealed_digest,
        )
        .await
        .expect("find sealed by digest");
    assert!(not_found.is_empty());

    let host_row = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("host").expect("key"),
        )
        .await
        .expect("get plain field");
    assert_eq!(host_row.plain_value.as_deref(), Some("db.internal"));
    assert_eq!(host_row.plain_digest, Some(digest));
    let pw_row = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("api_token").expect("key"),
        )
        .await
        .expect("get sealed field");
    assert_eq!(pw_row.plain_digest, None);
    assert_eq!(pw_row.plain_value, None);
    assert_eq!(
        open_field_text(
            ctx,
            sid,
            pw_id,
            pw_row.seal_id.expect("seal"),
            pw_row.sealed_value.as_deref().expect("cipher")
        ),
        "sealed-token-value"
    );

    // Mandatory-sealed rejection: plain storage for a password hint.
    let current = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("fielded");
    let bad_plain = VaultSecretField::plain(
        ctx.vault_id,
        sid,
        Id::now_v7(),
        FieldKey::parse("login_pw").expect("key"),
        None,
        FieldTypeHint::Password,
        0,
        "plain-password".to_owned(),
    );
    assert_eq!(
        store
            .put_secret_field(
                ctx.scope_id,
                ctx.vault_id,
                sid,
                &bad_plain,
                current.row_version,
                ctx.plus(300),
                None,
            )
            .await,
        Err(StoreError::Invalid)
    );

    // Keep/Unchanged partial update preserves the unrevealed sealed cells.
    let pw_before = pw_row.clone();
    let stub = sealed_field_stub(ctx, sid, pw_id, "api_token", FieldTypeHint::Secret);
    let hotp_stub = sealed_field_stub(ctx, sid, hotp_id, "hotp", FieldTypeHint::Hotp);
    let recovery_stub = sealed_field_stub(
        ctx,
        sid,
        recovery_id,
        "recovery_codes",
        FieldTypeHint::RecoveryCodes,
    );
    let new_host = plain_field(
        ctx,
        sid,
        host_id,
        "host",
        FieldTypeHint::Text,
        "db2.internal",
    );
    store
        .update_secret(UpdateSecretRequest {
            scope_id: ctx.scope_id,
            vault_id: ctx.vault_id,
            secret_id: sid,
            secret: current.clone(),
            address: None,
            fields: Some(vec![new_host, stub, hotp_stub, recovery_stub]),
            tags: None,
            expected_row_version: current.row_version,
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            now: ctx.plus(301),
            audit: None,
        })
        .await
        .expect("partial field update");
    let pw_after = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("api_token").expect("key"),
        )
        .await
        .expect("sealed field after keep");
    assert_eq!(pw_after.sealed_value, pw_before.sealed_value);
    assert_eq!(pw_after.seal_id, pw_before.seal_id);
    let host_after = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("host").expect("key"),
        )
        .await
        .expect("plain field after update");
    assert_eq!(host_after.plain_value.as_deref(), Some("db2.internal"));
    assert_eq!(host_after.plain_digest, Some(sha256(b"db2.internal")));

    // Stateful CAS advance (hotp): sealed replacement under CAS.
    let cur2 = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("fielded v3");
    let advance_seal = Id::now_v7();
    let advance_cipher = seal_field_text(ctx, sid, hotp_id, advance_seal, "hotp-counter-1");
    let advance = StatefulFieldAdvanceRequest {
        scope_id: ctx.scope_id,
        vault_id: ctx.vault_id,
        secret_id: sid,
        field_id: hotp_id,
        plain_value: None,
        plain_digest: None,
        sealed_value: Some(advance_cipher.clone()),
        seal_id: Some(advance_seal),
        key_id: Some(ctx.epoch_id),
        outer_key_id: None,
        expected_row_version: cur2.row_version,
        now: ctx.plus(302),
        audit: None,
    };
    assert_eq!(
        store
            .cas_update_stateful_field(advance.clone())
            .await
            .map(|_| ()),
        Ok(())
    );
    // Stale CAS fails the precondition on replay.
    assert_eq!(
        store.cas_update_stateful_field(advance).await,
        Err(StoreError::PreconditionFailed)
    );
    let hotp_row = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("hotp").expect("key"),
        )
        .await
        .expect("hotp after advance");
    assert_eq!(
        open_field_text(
            ctx,
            sid,
            hotp_id,
            hotp_row.seal_id.expect("seal"),
            hotp_row.sealed_value.as_deref().expect("cipher")
        ),
        "hotp-counter-1"
    );
    // Non-stateful fields refuse advance.
    let bad_advance = StatefulFieldAdvanceRequest {
        scope_id: ctx.scope_id,
        vault_id: ctx.vault_id,
        secret_id: sid,
        field_id: host_id,
        plain_value: Some("never".to_owned()),
        plain_digest: None,
        sealed_value: None,
        seal_id: None,
        key_id: None,
        outer_key_id: None,
        expected_row_version: cur2.row_version + 1,
        now: ctx.plus(303),
        audit: None,
    };
    assert_eq!(
        store.cas_update_stateful_field(bad_advance).await,
        Err(StoreError::Invalid)
    );

    // Tags: strict pairs, dedup, replace, reverse lookup.
    let by_tag = store
        .find_secret_ids_by_tag(ctx.scope_id, ctx.vault_id, "env", Some("prod"))
        .await
        .expect("find by tag");
    assert!(by_tag.contains(&sid));
    let tags_now = store
        .list_secret_tags(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("list tags");
    assert_eq!(
        tags_now.len(),
        2,
        "duplicate env=prod must dedup: {tags_now:?}"
    );
    assert!(
        tags_now
            .iter()
            .any(|t| t.tag_key == "team" && t.tag_value == "a=b")
    );
    let cur3 = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("fielded v4");
    assert_eq!(
        store
            .set_secret_tags(
                ctx.scope_id,
                ctx.vault_id,
                sid,
                &[VaultSecretTag {
                    vault_id: ctx.vault_id,
                    secret_id: sid,
                    tag_key: "Env".to_owned(),
                    tag_value: "prod".to_owned(),
                }],
                cur3.row_version,
                ctx.plus(304),
                None,
            )
            .await,
        Err(StoreError::Invalid)
    );
    assert!(VaultSecretTag::parse_pair("baretag").is_err());
    let cur4 = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("fielded still");
    store
        .set_secret_tags(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &[tag(ctx, sid, "env=staging")],
            cur4.row_version,
            ctx.plus(305),
            None,
        )
        .await
        .expect("replace tags");
    let by_tag_none = store
        .find_secret_ids_by_tag(ctx.scope_id, ctx.vault_id, "env", None)
        .await
        .expect("find by tag key");
    assert!(by_tag_none.contains(&sid));
    let gone = store
        .find_secret_ids_by_tag(ctx.scope_id, ctx.vault_id, "env", Some("prod"))
        .await
        .expect("find removed tag value");
    assert!(!gone.contains(&sid));

    // History restore keeps the advanced HOTP counter (never rewound) while
    // other fields return to the pinned snapshot.
    let cur5 = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("fielded pre-restore");
    store
        .restore_secret_version(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            1,
            cur5.row_version,
            ActorKind::User,
            Some(ctx.owner_id),
            ctx.plus(306),
            None,
        )
        .await
        .expect("restore v1");
    let hotp_after_restore = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("hotp").expect("key"),
        )
        .await
        .expect("hotp after restore");
    assert_eq!(
        open_field_text(
            ctx,
            sid,
            hotp_id,
            hotp_after_restore.seal_id.expect("seal"),
            hotp_after_restore.sealed_value.as_deref().expect("cipher")
        ),
        "hotp-counter-1",
        "restore must not rewind HOTP state"
    );
    let host_restored = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("host").expect("key"),
        )
        .await
        .expect("host after restore");
    assert_eq!(host_restored.plain_value.as_deref(), Some("db.internal"));
    let restored = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("restored secret");
    assert_eq!(restored.row_version, cur5.row_version + 1);
}

#[allow(clippy::too_many_lines)]
async fn test_attachments_history<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    let secret = create_secret_by_group(
        store,
        ctx,
        None,
        "attach-fixture",
        "api_key",
        b"v1",
        vec![],
        vec![],
    )
    .await;
    let sid = secret.id;
    let attachment_id = Id::now_v7();
    let seal_id = Id::now_v7();
    let plaintext = b"attachment-bytes-0123456789";
    let attachment = VaultAttachment {
        meta: vaelguard_core::VaultAttachmentMeta {
            vault_id: ctx.vault_id,
            secret_id: sid,
            attachment_id,
            name: AttachmentKey::parse("notes-txt").expect("name"),
            filename: Some("notes.txt".to_owned()),
            media_type: Some("text/plain".to_owned()),
            sort_order: 0,
            byte_len: u64::try_from(plaintext.len()).expect("len"),
            seal_id,
        },
        blob: vaelguard_core::VaultAttachmentBlob {
            vault_id: ctx.vault_id,
            secret_id: sid,
            attachment_id,
            seal_id,
            key_id: ctx.epoch_id,
            outer_key_id: None,
            ciphertext: seal_attachment(ctx, sid, attachment_id, seal_id, plaintext),
        },
    };
    store
        .put_secret_attachment(
            ctx.scope_id,
            ctx.vault_id,
            &attachment,
            secret.row_version,
            None,
        )
        .await
        .expect("put attachment");
    let fetched = store
        .get_secret_attachment_by_name(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &AttachmentKey::parse("notes-txt").expect("name"),
        )
        .await
        .expect("get attachment by name");
    assert_eq!(fetched.ciphertext(), attachment.ciphertext());
    let aad = ContextAad::secret_attachment(
        ctx.scope_id,
        ctx.vault_id,
        sid,
        attachment_id,
        seal_id,
        ctx.epoch_id,
        ctx.epoch_num,
    )
    .expect("attachment aad");
    let opened = open_symmetric(&ctx.dek, &aad, fetched.ciphertext());
    assert_eq!(opened.expose(), plaintext);

    // Dedup: re-putting the identical seal/cipher succeeds without conflict.
    let cur = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("after put");
    store
        .put_secret_attachment(
            ctx.scope_id,
            ctx.vault_id,
            &attachment,
            cur.row_version,
            None,
        )
        .await
        .expect("dedup re-put same seal");

    // Delete: manifest goes, but history still references the blob, so a
    // version restore brings the attachment back (blob purge only at zero refs).
    let cur = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("after dedup");
    let pre_delete_version = cur.row_version;
    store
        .delete_secret_attachment(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            attachment_id,
            cur.row_version,
            ctx.plus(400),
            None,
        )
        .await
        .expect("delete attachment");
    assert_eq!(
        store
            .get_secret_attachment(ctx.scope_id, ctx.vault_id, sid, attachment_id)
            .await,
        Err(StoreError::NotFound)
    );
    let cur = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("after delete");
    store
        .restore_secret_version(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            pre_delete_version,
            cur.row_version,
            ActorKind::User,
            Some(ctx.owner_id),
            ctx.plus(401),
            None,
        )
        .await
        .expect("restore pre-delete version");
    let restored_att = store
        .get_secret_attachment(ctx.scope_id, ctx.vault_id, sid, attachment_id)
        .await
        .expect("attachment readable after restore (blob retained by history)");
    assert_eq!(restored_att.ciphertext(), attachment.ciphertext());

    // History on create/edit/trash/restore; snapshots are newest-first.
    let hist_secret = create_secret_by_group(
        store,
        ctx,
        None,
        "history-fixture",
        "api_key",
        b"h1",
        vec![],
        vec![],
    )
    .await;
    let hid = hist_secret.id;
    store
        .update_secret(UpdateSecretRequest {
            scope_id: ctx.scope_id,
            vault_id: ctx.vault_id,
            secret_id: hid,
            secret: resealed_secret(ctx, &hist_secret, b"h2"),
            address: None,
            fields: None,
            tags: None,
            expected_row_version: 1,
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            now: ctx.plus(410),
            audit: None,
        })
        .await
        .expect("edit to v2");
    assert_eq!(
        store
            .update_secret(UpdateSecretRequest {
                scope_id: ctx.scope_id,
                vault_id: ctx.vault_id,
                secret_id: hid,
                secret: resealed_secret(ctx, &hist_secret, b"h3-stale"),
                address: None,
                fields: None,
                tags: None,
                expected_row_version: 1,
                updated_by_kind: ActorKind::User,
                updated_by_id: Some(ctx.owner_id),
                now: ctx.plus(411),
                audit: None,
            })
            .await,
        Err(StoreError::PreconditionFailed)
    );
    store
        .trash_secret(ctx.scope_id, ctx.vault_id, hid, 2, ctx.plus(412), None)
        .await
        .expect("trash");
    assert_eq!(
        store
            .get_secret_by_key(
                ctx.scope_id,
                ctx.vault_id,
                &SecretKey::parse("history-fixture").expect("key")
            )
            .await,
        Err(StoreError::NotFound)
    );
    store
        .restore_secret(ctx.scope_id, ctx.vault_id, hid, 3, ctx.plus(413), None)
        .await
        .expect("restore from trash");
    let versions = store
        .list_secret_versions(ctx.scope_id, ctx.vault_id, hid)
        .await
        .expect("list versions");
    let nums: Vec<u64> = versions.iter().map(|v| v.row_version).collect();
    assert_eq!(nums, vec![4, 3, 2, 1]);
    assert!(
        versions[1].deleted_at.is_some(),
        "trash snapshot records deleted_at"
    );
    let v2 = store
        .get_secret_version(ctx.scope_id, ctx.vault_id, hid, 2)
        .await
        .expect("get v2");
    assert_eq!(
        open_value(ctx, hid, v2.value_seal_id, &v2.value_cipher),
        b"h2"
    );

    // Purge removes the secret and every snapshot.
    let cur = store
        .get_secret(ctx.scope_id, ctx.vault_id, hid)
        .await
        .expect("pre-purge");
    store
        .purge_secret(
            ctx.scope_id,
            ctx.vault_id,
            hid,
            cur.row_version,
            ctx.plus(414),
            None,
        )
        .await
        .expect("purge secret");
    assert_eq!(
        store.get_secret(ctx.scope_id, ctx.vault_id, hid).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        store
            .list_secret_versions(ctx.scope_id, ctx.vault_id, hid)
            .await,
        Err(StoreError::NotFound)
    );
}

#[allow(clippy::too_many_lines)]
async fn test_certs_keys<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    let ed_pub = [
        23u8, 203, 121, 251, 43, 65, 32, 242, 177, 236, 101, 228, 25, 141, 110, 8, 178, 142, 129,
        63, 235, 1, 228, 164, 0, 131, 155, 133, 225, 128, 128, 206,
    ];
    let mut pub_blob = Vec::with_capacity(51);
    pub_blob.extend_from_slice(&11u32.to_be_bytes());
    pub_blob.extend_from_slice(b"ssh-ed25519");
    pub_blob.extend_from_slice(&32u32.to_be_bytes());
    pub_blob.extend_from_slice(&ed_pub);

    let key_id = Id::now_v7();
    let key_seal = Id::now_v7();
    let key_body = KeyBody {
        key_usage: KeyUsage::Ssh,
        visibility: KeyVisibility::Private,
        algorithm: "ssh-ed25519".to_owned(),
        format: KeyBodyFormat::SshParsed {
            alg: SshKeyAlg::Ed25519,
            pub_blob: pub_blob.clone(),
            comment: "deploy@example.test".to_owned(),
            private: Some(SshPrivateKey::Ed25519 {
                seed: KeyBytes::new([0x33u8; 32]),
            }),
        },
    };
    let key = VaultKey {
        vault_id: ctx.vault_id,
        id: key_id,
        name: "deploy-key".to_owned(),
        description: None,
        key_usage: KeyUsage::Ssh,
        key_kind: Some(KeyKind::Ed25519),
        visibility: KeyVisibility::Private,
        algorithm: "ssh-ed25519".to_owned(),
        fingerprint: "b".repeat(64),
        public_blob: Some(pub_blob.clone()),
        comment: Some("deploy@example.test".to_owned()),
        private_cipher: Some(seal_key(ctx, key_id, key_seal, key_body)),
        seal_id: Some(key_seal),
        key_id_dek: Some(ctx.epoch_id),
        outer_key_id: None,
        revoked_at: None,
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    store
        .create_key(ctx.scope_id, &key, None)
        .await
        .expect("create private key");
    let fetched_key = store
        .get_key(ctx.scope_id, ctx.vault_id, key_id)
        .await
        .expect("get private key");
    assert_eq!(fetched_key.private_cipher, key.private_cipher);

    // Public visibility rejects private columns.
    let bad_public = VaultKey {
        id: Id::now_v7(),
        name: "bad-public".to_owned(),
        visibility: KeyVisibility::Public,
        private_cipher: Some(vec![0xAA; 80]),
        seal_id: Some(Id::now_v7()),
        key_id_dek: Some(ctx.epoch_id),
        ..key.clone()
    };
    assert_eq!(
        store.create_key(ctx.scope_id, &bad_public, None).await,
        Err(StoreError::Invalid)
    );
    let public_id = Id::now_v7();
    let public_key = VaultKey {
        id: public_id,
        name: "host-public".to_owned(),
        visibility: KeyVisibility::Public,
        private_cipher: None,
        seal_id: None,
        key_id_dek: None,
        ..key.clone()
    };
    store
        .create_key(ctx.scope_id, &public_key, None)
        .await
        .expect("create public key");

    // Standalone cert bound to the same-vault key (FK by (vault_id, key_id)).
    let cert_id = Id::now_v7();
    let cert_seal = Id::now_v7();
    let cert_body = CertificateBody {
        encoding: CertEncoding::Der,
        leaf: vec![
            0x30, 0x0E, 0x30, 0x03, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x01, 0x03, 0x02,
            0x00, 0xAB,
        ],
        chain: vec![],
    };
    let cert = VaultCert {
        vault_id: ctx.vault_id,
        id: cert_id,
        name: "wildcard-cert".to_owned(),
        description: None,
        encoding: CertEncoding::Der,
        fingerprint: "a".repeat(64),
        subject: "CN=*.example.test".to_owned(),
        issuer: "CN=Fixture CA".to_owned(),
        serial: "01".to_owned(),
        not_before: ctx.now,
        not_after: ctx.now + Duration::days(365),
        key_id: Some(key_id),
        cert_cipher: seal_cert(ctx, cert_id, cert_seal, cert_body),
        seal_id: cert_seal,
        key_id_dek: ctx.epoch_id,
        outer_key_id: None,
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    store
        .create_cert(ctx.scope_id, &cert, None)
        .await
        .expect("create cert bound to key");
    let fetched_cert = store
        .get_cert(ctx.scope_id, ctx.vault_id, cert_id)
        .await
        .expect("get cert");
    assert_eq!(fetched_cert.cert_cipher, cert.cert_cipher);
    let cert_meta = store
        .get_cert_meta(ctx.scope_id, ctx.vault_id, cert_id)
        .await
        .expect("cert meta");
    assert_eq!(cert_meta.key_id, Some(key_id));

    let orphan = VaultCert {
        id: Id::now_v7(),
        name: "orphan-cert".to_owned(),
        key_id: Some(Id::now_v7()),
        ..cert.clone()
    };
    assert_eq!(
        store.create_cert(ctx.scope_id, &orphan, None).await,
        Err(StoreError::NotFound)
    );

    // Revocation barrier: private reads fail Revoked, metadata stays readable.
    store
        .revoke_key(ctx.scope_id, ctx.vault_id, key_id, 1, ctx.plus(500), None)
        .await
        .expect("revoke private key");
    assert_eq!(
        store.get_key(ctx.scope_id, ctx.vault_id, key_id).await,
        Err(StoreError::Revoked)
    );
    let meta = store
        .get_key_meta(ctx.scope_id, ctx.vault_id, key_id)
        .await
        .expect("key meta after revoke");
    assert!(meta.revoked_at.is_some());
    // Public keys remain readable after revocation (no private material).
    store
        .revoke_key(
            ctx.scope_id,
            ctx.vault_id,
            public_id,
            1,
            ctx.plus(501),
            None,
        )
        .await
        .expect("revoke public key");
    let public_after = store
        .get_key(ctx.scope_id, ctx.vault_id, public_id)
        .await
        .expect("public key readable after revoke");
    assert_eq!(public_after.visibility, KeyVisibility::Public);

    // Cert trash/purge lifecycle.
    let cert_now = store
        .get_cert(ctx.scope_id, ctx.vault_id, cert_id)
        .await
        .expect("cert before trash");
    store
        .trash_cert(
            ctx.scope_id,
            ctx.vault_id,
            cert_id,
            cert_now.row_version,
            ctx.plus(502),
            None,
        )
        .await
        .expect("trash cert");
    let listed = store
        .list_certs(ctx.scope_id, ctx.vault_id, false)
        .await
        .expect("list live certs");
    assert!(!listed.iter().any(|c| c.id == cert_id));
    let listed_all = store
        .list_certs(ctx.scope_id, ctx.vault_id, true)
        .await
        .expect("list all certs");
    assert!(listed_all.iter().any(|c| c.id == cert_id));
}

fn member(ctx: &TestCtx, principal_id: Id, role: MemberRole, state: MemberState) -> VaultMember {
    VaultMember {
        scope_id: ctx.scope_id,
        principal_id,
        role,
        state,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    }
}

fn grant(
    ctx: &TestCtx,
    scope: GrantScopeKind,
    group_id: Option<Id>,
    secret_id: Option<Id>,
    principal_kind: GrantPrincipalKind,
    principal_id: Id,
    effect: GrantEffect,
    permissions: Vec<VaultCapability>,
    expires_at: Option<Timestamp>,
) -> VaultGrant {
    VaultGrant {
        scope_id: ctx.scope_id,
        vault_id: ctx.vault_id,
        id: Id::now_v7(),
        grant_scope: scope,
        group_id,
        secret_id,
        principal_kind,
        principal_id,
        effect,
        permissions,
        expires_at,
        granted_by_kind: ActorKind::User,
        granted_by_id: Some(ctx.owner_id),
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 1,
    }
}

fn share(
    ctx: &TestCtx,
    token: &[u8],
    issuer: Id,
    recipient: Id,
    domain: ShareDomain,
    item_id: Id,
    pinned: u64,
    max_views: Option<u64>,
    expires_at: Timestamp,
) -> VaultMemberShare {
    // Anchor the validity window to the wall clock: redemption samples
    // authoritative wall time after the write barrier (effective now is
    // the max of caller and wall time), so a window straddling
    // `wall_now` preserves deterministic relative-expiry semantics — a
    // 30-second window is already expired at redeem, a 3600-second
    // window is live.
    let window = expires_at - ctx.now;
    let created_at = wall_now() - Duration::seconds(60);
    VaultMemberShare {
        scope_id: ctx.scope_id,
        id: Id::now_v7(),
        token_digest: sha256(token),
        issuer_principal_id: issuer,
        recipient_principal_id: recipient,
        vault_id: ctx.vault_id,
        domain,
        item_id,
        pinned_row_version: pinned,
        projection_json: "{\"value\":true}".to_owned(),
        created_at,
        expires_at: created_at + window,
        max_views,
        view_count: 0,
        revoked_at: None,
    }
}

#[allow(clippy::too_many_lines)]
async fn test_members_grants_shares<S: ResealKekStore>(store_arc: &Arc<S>, ctx: &TestCtx) {
    let store: &S = store_arc;
    let owner_member = member(ctx, ctx.owner_id, MemberRole::Owner, MemberState::Active);
    let member_id = Id::now_v7();
    let recipient_id = Id::now_v7();
    store
        .upsert_member(&owner_member, None)
        .await
        .expect("upsert owner");
    store
        .upsert_member(
            &member(ctx, member_id, MemberRole::Member, MemberState::Active),
            None,
        )
        .await
        .expect("upsert member");
    store
        .upsert_member(
            &member(ctx, recipient_id, MemberRole::Member, MemberState::Active),
            None,
        )
        .await
        .expect("upsert recipient");
    let members = store
        .list_members(ctx.scope_id, false)
        .await
        .expect("list members");
    assert_eq!(members.len(), 3);

    let group = VaultMemberGroup {
        scope_id: ctx.scope_id,
        id: Id::now_v7(),
        name: "family".to_owned(),
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    store
        .upsert_member_group(&group, None)
        .await
        .expect("upsert member group");
    store
        .add_member_group_member(ctx.scope_id, group.id, member_id, None)
        .await
        .expect("add group member");
    let group_members = store
        .list_member_group_members(ctx.scope_id, group.id)
        .await
        .expect("list group members");
    assert_eq!(group_members, vec![member_id]);

    // Directory nesting for grant inheritance: vault_group parent/child.
    let parent = make_group(ctx, None, "grant-parent");
    store
        .create_group(ctx.scope_id, &parent, None)
        .await
        .expect("parent group");
    let child = make_group(ctx, Some(&parent), "grant-child");
    store
        .create_group(ctx.scope_id, &child, None)
        .await
        .expect("child group");
    let secret = create_secret_by_group(
        store,
        ctx,
        Some(child.id),
        "grant-secret",
        "api_key",
        b"grant-value",
        vec![],
        vec![],
    )
    .await;

    let vault_allow = grant(
        ctx,
        GrantScopeKind::Vault,
        None,
        None,
        GrantPrincipalKind::User,
        member_id,
        GrantEffect::Allow,
        vec![VaultCapability::ReadMetadata, VaultCapability::Write],
        None,
    );
    store
        .create_grant(ctx.scope_id, &vault_allow, None)
        .await
        .expect("vault allow grant");
    store
        .create_grant(
            ctx.scope_id,
            &grant(
                ctx,
                GrantScopeKind::Group,
                Some(parent.id),
                None,
                GrantPrincipalKind::Group,
                group.id,
                GrantEffect::Deny,
                vec![VaultCapability::Write],
                None,
            ),
            None,
        )
        .await
        .expect("parent deny grant");
    store
        .create_grant(
            ctx.scope_id,
            &grant(
                ctx,
                GrantScopeKind::Group,
                Some(parent.id),
                None,
                GrantPrincipalKind::Group,
                group.id,
                GrantEffect::Allow,
                vec![VaultCapability::RevealField],
                None,
            ),
            None,
        )
        .await
        .expect("parent reveal grant");
    // Expired grants are ignored.
    store
        .create_grant(
            ctx.scope_id,
            &grant(
                ctx,
                GrantScopeKind::Vault,
                None,
                None,
                GrantPrincipalKind::User,
                member_id,
                GrantEffect::Allow,
                vec![VaultCapability::Admin],
                Some(ctx.now - Duration::seconds(1)),
            ),
            None,
        )
        .await
        .expect("expired grant");

    let eval_req = EvalGrantRequest {
        scope_id: ctx.scope_id,
        vault_id: ctx.vault_id,
        group_id: None,
        secret_id: Some(secret.id),
        principal_kind: GrantPrincipalKind::User,
        principal_id: member_id,
        group_ids: vec![group.id],
        now: ctx.now,
    };
    let (allowed, denied) = store
        .evaluate_effective_grants(&eval_req)
        .await
        .expect("evaluate effective grants");
    assert_eq!(
        allowed,
        vec![VaultCapability::ReadMetadata, VaultCapability::RevealField]
    );
    assert_eq!(denied, vec![VaultCapability::Write]);
    let plain = store
        .evaluate_permissions(&eval_req)
        .await
        .expect("evaluate permissions");
    assert_eq!(plain, allowed);
    // Missing secret fails closed with NotFound.
    let mut missing_req = eval_req.clone();
    missing_req.secret_id = Some(Id::now_v7());
    assert_eq!(
        store.evaluate_permissions(&missing_req).await,
        Err(StoreError::NotFound)
    );

    // Grant revoke removes the allowance.
    store
        .revoke_grant(
            ctx.scope_id,
            ctx.vault_id,
            vault_allow.id,
            1,
            ctx.plus(600),
            None,
        )
        .await
        .expect("revoke vault grant");
    let after_revoke = store
        .evaluate_permissions(&eval_req)
        .await
        .expect("evaluate after revoke");
    assert_eq!(after_revoke, vec![VaultCapability::RevealField]);

    // Active-member revocation barrier: CAS state transitions, then shares
    // involving the revoked member fail closed.
    let recipient_row = store
        .get_member(ctx.scope_id, recipient_id)
        .await
        .expect("recipient member");
    assert_eq!(
        store
            .set_member_role_state(
                ctx.scope_id,
                recipient_id,
                MemberRole::Member,
                MemberState::Revoked,
                recipient_row.row_version + 9,
                ctx.plus(601),
                None,
            )
            .await,
        Err(StoreError::PreconditionFailed)
    );
    store
        .set_member_role_state(
            ctx.scope_id,
            recipient_id,
            MemberRole::Member,
            MemberState::Revoked,
            recipient_row.row_version,
            ctx.plus(601),
            None,
        )
        .await
        .expect("revoke recipient");
    let revoked_share = share(
        ctx,
        b"revoked-recipient-token",
        ctx.owner_id,
        recipient_id,
        ShareDomain::Secret,
        secret.id,
        secret.row_version,
        None,
        ctx.plus(3600),
    );
    assert_eq!(
        store.create_member_share(&revoked_share, None).await,
        Err(StoreError::Denied)
    );
    // Restore active; shares work again.
    let recipient_now = store
        .get_member(ctx.scope_id, recipient_id)
        .await
        .expect("recipient after revoke");
    store
        .set_member_role_state(
            ctx.scope_id,
            recipient_id,
            MemberRole::Member,
            MemberState::Active,
            recipient_now.row_version,
            ctx.plus(602),
            None,
        )
        .await
        .expect("reactivate recipient");

    // Happy-path redemption increments view_count exactly once per redeem.
    let good_share = share(
        ctx,
        b"good-token-1",
        ctx.owner_id,
        recipient_id,
        ShareDomain::Secret,
        secret.id,
        secret.row_version,
        None,
        ctx.plus(3600),
    );
    store
        .create_member_share(&good_share, None)
        .await
        .expect("create share");
    let redeemed = store
        .redeem_member_share(&RedeemMemberShareRequest {
            scope_id: ctx.scope_id,
            token_digest: KeyBytes::new(sha256(b"good-token-1")),
            recipient_principal_id: recipient_id,
            actor_kind: ActorKind::User,
            now: ctx.plus(10),
            audit: None,
            issuer_extra_group_ids: Vec::new(),
            recipient_extra_group_ids: Vec::new(),
            recipient_external_groups: Vec::new(),
            issuer_is_admin: false,
            recipient_is_admin: false,
            enforce_live_policy: false,
        })
        .await
        .expect("redeem share");
    assert_eq!(redeemed.share.view_count, 1);
    // Non-User actors can never redeem, even with the right recipient.
    assert_eq!(
        store
            .redeem_member_share(&RedeemMemberShareRequest {
                scope_id: ctx.scope_id,
                token_digest: KeyBytes::new(sha256(b"good-token-1")),
                recipient_principal_id: recipient_id,
                actor_kind: ActorKind::ServiceAccount,
                now: ctx.plus(10),
                audit: None,
                issuer_extra_group_ids: Vec::new(),
                recipient_extra_group_ids: Vec::new(),
                recipient_external_groups: Vec::new(),
                issuer_is_admin: false,
                recipient_is_admin: false,
                enforce_live_policy: false,
            })
            .await
            .map(|_| ()),
        Err(StoreError::Denied)
    );
    // Wrong recipient and unknown digest fail closed.
    assert_eq!(
        store
            .redeem_member_share(&RedeemMemberShareRequest {
                scope_id: ctx.scope_id,
                token_digest: KeyBytes::new(sha256(b"good-token-1")),
                recipient_principal_id: member_id,
                actor_kind: ActorKind::User,
                now: ctx.plus(11),
                audit: None,
                issuer_extra_group_ids: Vec::new(),
                recipient_extra_group_ids: Vec::new(),
                recipient_external_groups: Vec::new(),
                issuer_is_admin: false,
                recipient_is_admin: false,
                enforce_live_policy: false,
            })
            .await
            .map(|_| ()),
        Err(StoreError::Denied)
    );
    assert_eq!(
        store
            .redeem_member_share(&RedeemMemberShareRequest {
                scope_id: ctx.scope_id,
                token_digest: KeyBytes::new(sha256(b"unknown-token")),
                recipient_principal_id: recipient_id,
                actor_kind: ActorKind::User,
                now: ctx.plus(11),
                audit: None,
                issuer_extra_group_ids: Vec::new(),
                recipient_extra_group_ids: Vec::new(),
                recipient_external_groups: Vec::new(),
                issuer_is_admin: false,
                recipient_is_admin: false,
                enforce_live_policy: false,
            })
            .await
            .map(|_| ()),
        Err(StoreError::NotFound)
    );

    // Serialized consume race: max_views = 1 admits exactly one winner.
    let race_share = share(
        ctx,
        b"race-token-1",
        ctx.owner_id,
        recipient_id,
        ShareDomain::Secret,
        secret.id,
        secret.row_version,
        Some(1),
        ctx.plus(3600),
    );
    store
        .create_member_share(&race_share, None)
        .await
        .expect("create race share");
    let race_scope = ctx.scope_id;
    let race_now = ctx.plus(20);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let store = Arc::clone(store_arc);
        handles.push(tokio::spawn(async move {
            store
                .redeem_member_share(&RedeemMemberShareRequest {
                    scope_id: race_scope,
                    token_digest: KeyBytes::new(sha256(b"race-token-1")),
                    recipient_principal_id: recipient_id,
                    actor_kind: ActorKind::User,
                    now: race_now,
                    audit: None,
                    issuer_extra_group_ids: Vec::new(),
                    recipient_extra_group_ids: Vec::new(),
                    recipient_external_groups: Vec::new(),
                    issuer_is_admin: false,
                    recipient_is_admin: false,
                    enforce_live_policy: false,
                })
                .await
        }));
    }
    let mut successes = 0u32;
    for handle in handles {
        match handle.await.expect("join race redeem") {
            Ok(_) => successes += 1,
            Err(err) => assert!(
                matches!(err, StoreError::Refused | StoreError::Conflict),
                "race loser must fail closed, got {err:?}"
            ),
        }
    }
    assert_eq!(
        successes, 1,
        "max_views=1 must admit exactly one redemption"
    );

    // Pinned row_version invalidation on edit.
    let pinned_share = share(
        ctx,
        b"pinned-token-1",
        ctx.owner_id,
        recipient_id,
        ShareDomain::Secret,
        secret.id,
        secret.row_version,
        None,
        ctx.plus(3600),
    );
    store
        .create_member_share(&pinned_share, None)
        .await
        .expect("create pinned share");
    let secret_now = store
        .get_secret(ctx.scope_id, ctx.vault_id, secret.id)
        .await
        .expect("secret now");
    store
        .update_secret(UpdateSecretRequest {
            scope_id: ctx.scope_id,
            vault_id: ctx.vault_id,
            secret_id: secret.id,
            secret: resealed_secret(ctx, &secret_now, b"grant-value-v2"),
            address: None,
            fields: None,
            tags: None,
            expected_row_version: secret_now.row_version,
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            now: ctx.plus(610),
            audit: None,
        })
        .await
        .expect("edit pinned secret");
    assert_eq!(
        store
            .redeem_member_share(&RedeemMemberShareRequest {
                scope_id: ctx.scope_id,
                token_digest: KeyBytes::new(sha256(b"pinned-token-1")),
                recipient_principal_id: recipient_id,
                actor_kind: ActorKind::User,
                now: ctx.plus(21),
                audit: None,
                issuer_extra_group_ids: Vec::new(),
                recipient_extra_group_ids: Vec::new(),
                recipient_external_groups: Vec::new(),
                issuer_is_admin: false,
                recipient_is_admin: false,
                enforce_live_policy: false,
            })
            .await
            .map(|_| ()),
        Err(StoreError::PreconditionFailed)
    );

    // Expiry and revocation refusal.
    let secret_v2 = store
        .get_secret(ctx.scope_id, ctx.vault_id, secret.id)
        .await
        .expect("secret v2");
    let expiring = share(
        ctx,
        b"expiring-token-1",
        ctx.owner_id,
        recipient_id,
        ShareDomain::Secret,
        secret.id,
        secret_v2.row_version,
        None,
        ctx.plus(30),
    );
    store
        .create_member_share(&expiring, None)
        .await
        .expect("create expiring share");
    assert_eq!(
        store
            .redeem_member_share(&RedeemMemberShareRequest {
                scope_id: ctx.scope_id,
                token_digest: KeyBytes::new(sha256(b"expiring-token-1")),
                recipient_principal_id: recipient_id,
                actor_kind: ActorKind::User,
                now: ctx.plus(31),
                audit: None,
                issuer_extra_group_ids: Vec::new(),
                recipient_extra_group_ids: Vec::new(),
                recipient_external_groups: Vec::new(),
                issuer_is_admin: false,
                recipient_is_admin: false,
                enforce_live_policy: false,
            })
            .await
            .map(|_| ()),
        Err(StoreError::Refused)
    );
    let revocable = share(
        ctx,
        b"revocable-token-1",
        ctx.owner_id,
        recipient_id,
        ShareDomain::Secret,
        secret.id,
        secret_v2.row_version,
        None,
        ctx.plus(3600),
    );
    store
        .create_member_share(&revocable, None)
        .await
        .expect("create revocable share");
    store
        .revoke_member_share(ctx.scope_id, revocable.id, ctx.plus(22), None)
        .await
        .expect("revoke share");
    assert_eq!(
        store
            .redeem_member_share(&RedeemMemberShareRequest {
                scope_id: ctx.scope_id,
                token_digest: KeyBytes::new(sha256(b"revocable-token-1")),
                recipient_principal_id: recipient_id,
                actor_kind: ActorKind::User,
                now: ctx.plus(23),
                audit: None,
                issuer_extra_group_ids: Vec::new(),
                recipient_extra_group_ids: Vec::new(),
                recipient_external_groups: Vec::new(),
                issuer_is_admin: false,
                recipient_is_admin: false,
                enforce_live_policy: false,
            })
            .await
            .map(|_| ()),
        Err(StoreError::Refused)
    );

    // Private-key shares are refused at creation.
    let private_key = {
        let key_id = Id::now_v7();
        let seal_id = Id::now_v7();
        let body = KeyBody {
            key_usage: KeyUsage::Symmetric,
            visibility: KeyVisibility::Private,
            algorithm: "symmetric-256".to_owned(),
            format: KeyBodyFormat::Unified(vaelguard_core::UnifiedKeyMaterial {
                key_kind: KeyKind::Symmetric256,
                public_key: None,
                private_key: Some(SecretBytes::from_slice(&[0x5Au8; 32])),
                comment: String::new(),
            }),
        };
        VaultKey {
            vault_id: ctx.vault_id,
            id: key_id,
            name: "share-private".to_owned(),
            description: None,
            key_usage: KeyUsage::Symmetric,
            key_kind: Some(KeyKind::Symmetric256),
            visibility: KeyVisibility::Private,
            algorithm: "symmetric-256".to_owned(),
            fingerprint: "d".repeat(64),
            public_blob: None,
            comment: None,
            private_cipher: Some(seal_key(ctx, key_id, seal_id, body)),
            seal_id: Some(seal_id),
            key_id_dek: Some(ctx.epoch_id),
            outer_key_id: None,
            revoked_at: None,
            disabled: false,
            expires_at: None,
            deleted_at: None,
            created_at: ctx.now,
            updated_at: ctx.now,
            row_version: 1,
        }
    };
    store
        .create_key(ctx.scope_id, &private_key, None)
        .await
        .expect("create private key for share refusal");
    let private_share = share(
        ctx,
        b"private-key-token",
        ctx.owner_id,
        recipient_id,
        ShareDomain::Key,
        private_key.id,
        1,
        None,
        ctx.plus(3600),
    );
    assert_eq!(
        store.create_member_share(&private_share, None).await,
        Err(StoreError::Refused)
    );
}

async fn test_audit_changes<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    let e1 = store
        .append_audit(audit(ctx, "vault.item.read", ctx.plus(700)))
        .await
        .expect("append audit 1");
    let mut second = audit(ctx, "vault.item.purge", ctx.plus(701));
    second.outcome = AuditOutcome::Denied;
    second.detail_code = Some("acl_denied".to_owned());
    let e2 = store.append_audit(second).await.expect("append audit 2");
    assert!(e2.chain_seq > e1.chain_seq);
    let chain = store
        .list_audit(ctx.scope_id, None, 0, 4096)
        .await
        .expect("list audit chain");
    let mut prev = [0u8; 32];
    for entry in &chain {
        entry.verify_hash(&prev).expect("audit hash chain valid");
        prev = entry.entry_hash;
    }
    assert!(chain.len() >= 2);
    let changes: Vec<VaultChangeLog> = store
        .list_changes(ctx.scope_id, ctx.vault_id, 0, 4096)
        .await
        .expect("list changes");
    assert!(!changes.is_empty());
    assert!(changes.windows(2).all(|w| w[0].sync_seq < w[1].sync_seq));
    assert!(
        changes
            .iter()
            .any(|c| c.entity_kind == ChangeEntityKind::Secret && c.op == ChangeOp::Upsert)
    );
}

#[allow(clippy::too_many_lines)]
async fn test_dek_reseal<S: ResealKekStore>(store: &S, ctx: &TestCtx) {
    // Epoch 2 row (the reseal target).
    let epoch2 = VaultKeyEpoch {
        vault_id: ctx.vault_id,
        id: Id::now_v7(),
        layer: KeyEpochLayer::Inner,
        epoch: 2,
        created_at: ctx.plus(800),
        retired_at: None,
    };
    let epoch2_id = epoch2.id;
    store
        .create_key_epoch(ctx.scope_id, &epoch2, None)
        .await
        .expect("create epoch 2");

    // One live cell of every kind under epoch 1.
    let field_id = Id::now_v7();
    let (header, value_seal) = make_secret(
        ctx,
        None,
        "reseal-fixture",
        "api_key",
        1,
        b"reseal-value-v1",
    );
    let sid = header.id;
    let (field, field_seal) = sealed_field(
        ctx,
        sid,
        field_id,
        "token",
        FieldTypeHint::Secret,
        "reseal-field-value",
    );
    store
        .create_secret(CreateSecretRequest {
            scope_id: ctx.scope_id,
            secret: header,
            address: SecretAddressWrite::ByGroup {
                group_id: None,
                leaf_key: PathSegment::parse("reseal-fixture").expect("leaf"),
            },
            fields: vec![field],
            tags: vec![],
            audit: None,
        })
        .await
        .expect("create reseal secret");
    let secret = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("fetch reseal secret");

    let attachment_id = Id::now_v7();
    let att_seal = Id::now_v7();
    let attachment = VaultAttachment {
        meta: vaelguard_core::VaultAttachmentMeta {
            vault_id: ctx.vault_id,
            secret_id: sid,
            attachment_id,
            name: AttachmentKey::parse("reseal-bin").expect("name"),
            filename: None,
            media_type: None,
            sort_order: 0,
            byte_len: 5,
            seal_id: att_seal,
        },
        blob: vaelguard_core::VaultAttachmentBlob {
            vault_id: ctx.vault_id,
            secret_id: sid,
            attachment_id,
            seal_id: att_seal,
            key_id: ctx.epoch_id,
            outer_key_id: None,
            ciphertext: seal_attachment(ctx, sid, attachment_id, att_seal, b"att-1"),
        },
    };
    store
        .put_secret_attachment(
            ctx.scope_id,
            ctx.vault_id,
            &attachment,
            secret.row_version,
            None,
        )
        .await
        .expect("put reseal attachment");
    let after_att = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("after attachment");

    // History copy: edit so v1 snapshot also carries the epoch-1 cells.
    store
        .update_secret(UpdateSecretRequest {
            scope_id: ctx.scope_id,
            vault_id: ctx.vault_id,
            secret_id: sid,
            secret: resealed_secret(ctx, &after_att, b"reseal-value-v2"),
            address: None,
            fields: None,
            tags: None,
            expected_row_version: after_att.row_version,
            updated_by_kind: ActorKind::User,
            updated_by_id: Some(ctx.owner_id),
            now: ctx.plus(801),
            audit: None,
        })
        .await
        .expect("edit reseal secret");
    let v2_seal = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("v2 secret")
        .value_seal_id;

    // Cert + key cells under epoch 1.
    let cert_id = Id::now_v7();
    let cert_seal = Id::now_v7();
    let cert_body = CertificateBody {
        encoding: CertEncoding::Der,
        leaf: vec![
            0x30, 0x0E, 0x30, 0x03, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x01, 0x03, 0x02,
            0x00, 0xAB,
        ],
        chain: vec![],
    };
    let cert = VaultCert {
        vault_id: ctx.vault_id,
        id: cert_id,
        name: "reseal-cert".to_owned(),
        description: None,
        encoding: CertEncoding::Der,
        fingerprint: "e".repeat(64),
        subject: "CN=reseal.example.test".to_owned(),
        issuer: "CN=Fixture CA".to_owned(),
        serial: "02".to_owned(),
        not_before: ctx.now,
        not_after: ctx.now + Duration::days(365),
        key_id: None,
        cert_cipher: seal_cert(ctx, cert_id, cert_seal, cert_body),
        seal_id: cert_seal,
        key_id_dek: ctx.epoch_id,
        outer_key_id: None,
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    store
        .create_cert(ctx.scope_id, &cert, None)
        .await
        .expect("create reseal cert");

    let key_id = Id::now_v7();
    let key_seal = Id::now_v7();
    let key_body = KeyBody {
        key_usage: KeyUsage::Symmetric,
        visibility: KeyVisibility::Private,
        algorithm: "symmetric-256".to_owned(),
        format: KeyBodyFormat::Unified(vaelguard_core::UnifiedKeyMaterial {
            key_kind: KeyKind::Symmetric256,
            public_key: None,
            private_key: Some(SecretBytes::from_slice(&[0x6Bu8; 32])),
            comment: String::new(),
        }),
    };
    let key = VaultKey {
        vault_id: ctx.vault_id,
        id: key_id,
        name: "reseal-key".to_owned(),
        description: None,
        key_usage: KeyUsage::Symmetric,
        key_kind: Some(KeyKind::Symmetric256),
        visibility: KeyVisibility::Private,
        algorithm: "symmetric-256".to_owned(),
        fingerprint: "f".repeat(64),
        public_blob: None,
        comment: None,
        private_cipher: Some(seal_key(ctx, key_id, key_seal, key_body)),
        seal_id: Some(key_seal),
        key_id_dek: Some(ctx.epoch_id),
        outer_key_id: None,
        revoked_at: None,
        disabled: false,
        expires_at: None,
        deleted_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    store
        .create_key(ctx.scope_id, &key, None)
        .await
        .expect("create reseal key");

    // Replacement seals under epoch 2 (same seal_ids, fresh envelopes).
    let reseal_value = |seal_id: Id, value: &[u8]| {
        let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(value)))
            .expect("encode");
        let aad = ContextAad::secret_value(ctx.scope_id, ctx.vault_id, sid, seal_id, epoch2_id, 2)
            .expect("value aad e2");
        DekEpochReseal {
            seal_id,
            cipher: seal_symmetric(&ctx.dek2, epoch2_id, 2, &aad, encoded.expose()),
            key_id: epoch2_id,
            outer_key_id: None,
        }
    };
    let reseal_field = DekEpochReseal {
        seal_id: field_seal,
        cipher: seal_field_text_epoch2(
            ctx,
            sid,
            field_id,
            field_seal,
            epoch2_id,
            "reseal-field-value",
        ),
        key_id: epoch2_id,
        outer_key_id: None,
    };
    let reseal_att = DekEpochReseal {
        seal_id: att_seal,
        cipher: {
            let aad = ContextAad::secret_attachment(
                ctx.scope_id,
                ctx.vault_id,
                sid,
                attachment_id,
                att_seal,
                epoch2_id,
                2,
            )
            .expect("attachment aad e2");
            seal_symmetric(&ctx.dek2, epoch2_id, 2, &aad, b"att-1")
        },
        key_id: epoch2_id,
        outer_key_id: None,
    };
    let reseal_cert = DekEpochReseal {
        seal_id: cert_seal,
        cipher: {
            let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Certificate(fixture_cert_body()))
                .expect("encode");
            let aad = ContextAad::vault_cert(
                ctx.scope_id,
                ctx.vault_id,
                cert_id,
                cert_seal,
                epoch2_id,
                2,
            )
            .expect("cert aad e2");
            seal_symmetric(&ctx.dek2, epoch2_id, 2, &aad, encoded.expose())
        },
        key_id: epoch2_id,
        outer_key_id: None,
    };
    let reseal_key = DekEpochReseal {
        seal_id: key_seal,
        cipher: {
            let encoded =
                Vgpm2Codec::encode(&Vgpm2Payload::Key(fixture_sym_key_body())).expect("encode");
            let aad =
                ContextAad::vault_key(ctx.scope_id, ctx.vault_id, key_id, key_seal, epoch2_id, 2)
                    .expect("key aad e2");
            seal_symmetric(&ctx.dek2, epoch2_id, 2, &aad, encoded.expose())
        },
        key_id: epoch2_id,
        outer_key_id: None,
    };

    // Batch validation: empty/duplicate/oversized batches are Invalid.
    assert_eq!(
        store
            .reseal_batch(
                ctx.scope_id,
                ctx.vault_id,
                ctx.epoch_id,
                &[],
                ctx.plus(802),
                None
            )
            .await,
        Err(StoreError::Invalid)
    );
    assert_eq!(
        store
            .reseal_batch(
                ctx.scope_id,
                ctx.vault_id,
                ctx.epoch_id,
                &[
                    reseal_value(value_seal, b"reseal-value-v1"),
                    reseal_value(value_seal, b"reseal-value-v1")
                ],
                ctx.plus(802),
                None,
            )
            .await,
        Err(StoreError::Invalid)
    );
    let oversized = vec![
        DekEpochReseal {
            seal_id: Id::now_v7(),
            cipher: vec![1u8; 80],
            key_id: epoch2_id,
            outer_key_id: None,
        };
        MAX_DEK_RESEAL_BATCH + 1
    ];
    assert_eq!(
        store
            .reseal_batch(
                ctx.scope_id,
                ctx.vault_id,
                ctx.epoch_id,
                &oversized,
                ctx.plus(802),
                None
            )
            .await,
        Err(StoreError::Invalid)
    );

    // Partial batch commits; the old epoch stays live while refs remain.
    let first = store
        .reseal_batch(
            ctx.scope_id,
            ctx.vault_id,
            ctx.epoch_id,
            &[reseal_value(value_seal, b"reseal-value-v1")],
            ctx.plus(803),
            None,
        )
        .await
        .expect("partial reseal batch");
    assert_eq!(first, 1);
    let epoch1 = store
        .get_key_epoch(ctx.scope_id, ctx.vault_id, ctx.epoch_id)
        .await
        .expect("epoch 1 after partial");
    assert_eq!(
        epoch1.retired_at, None,
        "partial batch must not retire old epoch"
    );

    // Unknown seal_id fails the whole batch with Conflict (nothing applied).
    let bogus = DekEpochReseal {
        seal_id: Id::now_v7(),
        cipher: vec![2u8; 90],
        key_id: epoch2_id,
        outer_key_id: None,
    };
    assert_eq!(
        store
            .reseal_batch(
                ctx.scope_id,
                ctx.vault_id,
                ctx.epoch_id,
                &[reseal_field.clone(), bogus],
                ctx.plus(804),
                None,
            )
            .await,
        Err(StoreError::Conflict)
    );
    let field_now = store
        .get_secret_field(
            ctx.scope_id,
            ctx.vault_id,
            sid,
            &FieldKey::parse("token").expect("key"),
        )
        .await
        .expect("field after failed batch");
    assert_eq!(
        field_now.key_id,
        Some(ctx.epoch_id),
        "failed batch must roll back"
    );

    // Resume the remaining batches; the last one retires epoch 1.
    store
        .reseal_batch(
            ctx.scope_id,
            ctx.vault_id,
            ctx.epoch_id,
            &[
                reseal_field,
                reseal_att,
                reseal_cert.clone(),
                reseal_key,
                reseal_value(v2_seal, b"reseal-value-v2"),
            ],
            ctx.plus(805),
            None,
        )
        .await
        .expect("resume reseal batch");
    // Other conformance sections still hold epoch-1 cells in this shared
    // vault, so the epoch correctly stays live here; retirement at zero
    // references is proven in the isolated vault below.
    let epoch1_shared = store
        .get_key_epoch(ctx.scope_id, ctx.vault_id, ctx.epoch_id)
        .await
        .expect("epoch 1 after shared-vault reseal");
    assert_eq!(epoch1_shared.retired_at, None);

    // Isolated vault: resealing its only cell retires the old epoch.
    let mut iso = TestCtx::new(1_780_001_700);
    iso.scope_id = ctx.scope_id;
    iso.dek = KeyBytes::new(*ctx.dek.expose());
    let iso_epoch_b = VaultKeyEpoch {
        vault_id: iso.vault_id,
        id: Id::now_v7(),
        layer: KeyEpochLayer::Inner,
        epoch: 2,
        created_at: iso.now,
        retired_at: None,
    };
    let iso_epoch_b_id = iso_epoch_b.id;
    store
        .create_vault(
            &make_vault(&iso, "reseal-vault", EncryptionMode::ServerSealed),
            &[make_epoch(&iso, 1)],
            &[make_slot(
                &iso,
                Id::now_v7(),
                PrincipalKind::ServerKek,
                iso.owner_id,
            )],
            None,
        )
        .await
        .expect("create isolated reseal vault");
    store
        .create_key_epoch(iso.scope_id, &iso_epoch_b, None)
        .await
        .expect("create isolated epoch 2");
    let (iso_secret, iso_seal) = make_secret(&iso, None, "iso-leaf", "api_key", 1, b"iso-value");
    let iso_sid = iso_secret.id;
    store
        .create_secret(CreateSecretRequest {
            scope_id: iso.scope_id,
            secret: iso_secret,
            address: SecretAddressWrite::ByGroup {
                group_id: None,
                leaf_key: PathSegment::parse("iso-leaf").expect("leaf"),
            },
            fields: vec![],
            tags: vec![],
            audit: None,
        })
        .await
        .expect("create isolated secret");
    let iso_cell = {
        let encoded =
            Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(b"iso-value")))
                .expect("encode iso");
        let aad = ContextAad::secret_value(
            iso.scope_id,
            iso.vault_id,
            iso_sid,
            iso_seal,
            iso_epoch_b_id,
            2,
        )
        .expect("iso value aad e2");
        DekEpochReseal {
            seal_id: iso_seal,
            cipher: seal_symmetric(&iso.dek2, iso_epoch_b_id, 2, &aad, encoded.expose()),
            key_id: iso_epoch_b_id,
            outer_key_id: None,
        }
    };
    // Resealing must not retire an epoch while the vault still points at it,
    // even after its ciphertext reference count reaches zero.
    store
        .reseal_batch(
            iso.scope_id,
            iso.vault_id,
            iso.epoch_id,
            std::slice::from_ref(&iso_cell),
            iso.plus(1),
            None,
        )
        .await
        .expect("reseal while epoch remains current");
    let iso_epoch1 = store
        .get_key_epoch(iso.scope_id, iso.vault_id, iso.epoch_id)
        .await
        .expect("current isolated epoch 1");
    assert_eq!(iso_epoch1.retired_at, None);

    let (iso_secret2, iso_seal2) =
        make_secret(&iso, None, "iso-leaf-2", "api_key", 1, b"iso-value-2");
    let iso_sid2 = iso_secret2.id;
    store
        .create_secret(CreateSecretRequest {
            scope_id: iso.scope_id,
            secret: iso_secret2,
            address: SecretAddressWrite::ByGroup {
                group_id: None,
                leaf_key: PathSegment::parse("iso-leaf-2").expect("leaf"),
            },
            fields: vec![],
            tags: vec![],
            audit: None,
        })
        .await
        .expect("create isolated secret 2");
    let iso_cell2 = {
        let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(
            b"iso-value-2",
        )))
        .expect("encode iso 2");
        let aad = ContextAad::secret_value(
            iso.scope_id,
            iso.vault_id,
            iso_sid2,
            iso_seal2,
            iso_epoch_b_id,
            2,
        )
        .expect("iso value 2 aad e2");
        DekEpochReseal {
            seal_id: iso_seal2,
            cipher: seal_symmetric(&iso.dek2, iso_epoch_b_id, 2, &aad, encoded.expose()),
            key_id: iso_epoch_b_id,
            outer_key_id: None,
        }
    };

    let mut iso_vault = store
        .get_vault(iso.scope_id, iso.vault_id)
        .await
        .expect("isolated vault");
    let iso_vault_version = iso_vault.row_version;
    iso_vault.current_inner_key_id = iso_epoch_b_id;
    store
        .update_vault(&iso_vault, iso_vault_version, None)
        .await
        .expect("advance isolated current inner epoch");
    store
        .reseal_batch(
            iso.scope_id,
            iso.vault_id,
            iso.epoch_id,
            std::slice::from_ref(&iso_cell2),
            iso.plus(2),
            None,
        )
        .await
        .expect("isolated reseal retires epoch");
    let iso_epoch1 = store
        .get_key_epoch(iso.scope_id, iso.vault_id, iso.epoch_id)
        .await
        .expect("isolated epoch 1");
    assert!(
        iso_epoch1.retired_at.is_some(),
        "old epoch retires once refs hit zero"
    );

    // Live and historical cells now sit under epoch 2 and decrypt with dek2.
    let live = store
        .get_secret(ctx.scope_id, ctx.vault_id, sid)
        .await
        .expect("live after reseal");
    assert_eq!(live.value_key_id, epoch2_id);
    let v1 = store
        .get_secret_version(ctx.scope_id, ctx.vault_id, sid, 1)
        .await
        .expect("v1 after reseal");
    assert_eq!(v1.value_key_id, epoch2_id);
    let aad = ContextAad::secret_value(
        ctx.scope_id,
        ctx.vault_id,
        sid,
        v1.value_seal_id,
        epoch2_id,
        2,
    )
    .expect("value aad e2");
    let pt = open_symmetric(&ctx.dek2, &aad, &v1.value_cipher);
    match Vgpm2Codec::decode(pt.expose()).expect("decode resealed v1") {
        Vgpm2Payload::Value(bytes) => assert_eq!(bytes.expose(), b"reseal-value-v1"),
        _ => panic!("expected value payload"),
    }
    let cert_after = store
        .get_cert(ctx.scope_id, ctx.vault_id, cert_id)
        .await
        .expect("cert after reseal");
    assert_eq!(cert_after.key_id_dek, epoch2_id);
    let key_after = store
        .get_key(ctx.scope_id, ctx.vault_id, key_id)
        .await
        .expect("key after reseal");
    assert_eq!(key_after.key_id_dek, Some(epoch2_id));
}

fn seal_field_text_epoch2(
    ctx: &TestCtx,
    secret_id: Id,
    field_id: Id,
    seal_id: Id,
    epoch2_id: Id,
    text: &str,
) -> Vec<u8> {
    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Field(SecretText::new(text))).expect("encode");
    let aad = ContextAad::secret_field(
        ctx.scope_id,
        ctx.vault_id,
        secret_id,
        field_id,
        seal_id,
        epoch2_id,
        2,
    )
    .expect("field aad e2");
    seal_symmetric(&ctx.dek2, epoch2_id, 2, &aad, encoded.expose())
}

#[allow(clippy::too_many_lines)]
async fn test_ext_stores<S: VaultStore + Sync>(
    _store: &S,
    ctx: &TestCtx,
    pool: &Arc<dyn Pool>,
    dialect: Dialect,
) {
    use vaelguard_store::ext::access::AccessStore;
    use vaelguard_store::ext::jit::{JitLease, JitRequest, JitStore, JitTarget};
    use vaelguard_store::ext::pki::{PkiCa, PkiCert, PkiCrl, PkiRole, PkiStore, SshCa, SshRole};
    use vaelguard_store::ext::remote::{KdbxBlob, RemoteBlobStore};
    use vaelguard_store::ext::wrap::{WrappedResponse, WrappedResponseStore};

    // Local format handles reject every ext operation before touching the DB.
    let local_access =
        AccessStore::with_store_format(Arc::clone(pool), dialect, StoreFormat::LocalSqlite);
    assert_eq!(local_access.store_format(), StoreFormat::LocalSqlite);
    assert!(matches!(
        local_access.get_policy(ctx.scope_id, Id::now_v7()).await,
        Err(StoreError::Unsupported)
    ));
    let local_pki =
        PkiStore::with_store_format(Arc::clone(pool), dialect, StoreFormat::LocalSqlite);
    assert_eq!(local_pki.has_ca_keys().await, Err(StoreError::Unsupported));
    let local_wrap = WrappedResponseStore::with_store_format(
        Arc::clone(pool),
        dialect,
        StoreFormat::LocalSqlite,
    );
    assert_eq!(
        local_wrap.lookup_by_digest(ctx.scope_id, &[0u8; 32]).await,
        Err(StoreError::Unsupported)
    );
    let local_remote =
        RemoteBlobStore::with_store_format(Arc::clone(pool), dialect, StoreFormat::LocalSqlite);
    assert!(matches!(
        local_remote.get(ctx.scope_id, "backend").await,
        Err(StoreError::Unsupported)
    ));
    let local_jit =
        JitStore::with_store_format(Arc::clone(pool), dialect, StoreFormat::LocalSqlite);
    assert!(matches!(
        local_jit.get::<JitTarget>(ctx.scope_id, Id::now_v7()).await,
        Err(StoreError::Unsupported)
    ));

    // --- access -------------------------------------------------------------
    let admin_id = ctx.owner_id;
    let principal = vaelguard_access::Principal {
        scope_id: ctx.scope_id,
        kind: vaelguard_access::PrincipalKind::User,
        id: admin_id,
        group_ids: vec![],
        external_group_names: vec![],
        token_id: None,
    };
    let document = vaelguard_access::PolicyDocument {
        version: 1,
        rules: vec![vaelguard_access::PolicyRule {
            effect: vaelguard_access::Effect::Allow,
            targets: vec!["*".to_owned()],
            kinds: vec![vaelguard_access::AccessKind::Any],
            capabilities: vec![vaelguard_access::AccessCapability::Admin],
            ..vaelguard_access::PolicyRule::default()
        }],
    }
    .canonical_json()
    .expect("canonical policy document");
    let policy_id = Id::now_v7();
    let binding_id = Id::now_v7();
    let access = AccessStore::new(Arc::clone(pool), dialect);
    let record = vaelguard_access::AccessPolicyRecord {
        id: policy_id,
        scope_id: ctx.scope_id,
        name: "admin-policy".to_owned(),
        description: None,
        document,
        priority: 10,
        status: "active".to_owned(),
        created_by_kind: ActorKind::User,
        created_by_id: Some(admin_id),
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    let binding = vaelguard_access::AccessPolicyBindingRecord {
        id: binding_id,
        scope_id: ctx.scope_id,
        policy_id,
        principal_kind: vaelguard_access::PrincipalKind::User,
        principal_id: Some(admin_id),
        external_name: None,
        created_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    access
        .create_policy(&record, Some(&binding), &principal)
        .await
        .expect("create access policy");
    let fetched = access
        .get_policy(ctx.scope_id, policy_id)
        .await
        .expect("get policy");
    assert_eq!(fetched.name, "admin-policy");
    let mut updated = fetched.clone();
    updated.priority = 20;
    access
        .update_policy(&updated, fetched.row_version, &principal)
        .await
        .expect("update policy priority");
    let (policies, bindings) = access
        .list_scope_policies_and_bindings(ctx.scope_id)
        .await
        .expect("list policies and bindings");
    assert_eq!(policies.len(), 1);
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].id, binding_id);
    let current = access
        .get_policy(ctx.scope_id, policy_id)
        .await
        .expect("policy again");
    access
        .revoke_policy(
            ctx.scope_id,
            policy_id,
            current.row_version,
            ctx.plus(900),
            &principal,
        )
        .await
        .expect("revoke policy");
    let revoked = access
        .get_policy(ctx.scope_id, policy_id)
        .await
        .expect("revoked policy readable");
    assert_eq!(revoked.status, "revoked");

    // --- pki ----------------------------------------------------------------
    let pki = PkiStore::new(Arc::clone(pool), dialect);
    assert!(!pki.has_ca_keys().await.expect("no CA keys yet"));
    let ca_id = Id::now_v7();
    let ca_cipher = seal_bytes(
        &ctx.kek,
        &ContextAad::pki_ca_key(ctx.scope_id, ca_id, "fixture").expect("ca aad"),
        b"ca-key-material-fixture-bytes-0123456789",
    );
    let ca = PkiCa {
        id: ca_id,
        scope_id: ctx.scope_id,
        name: "fixture-root".to_owned(),
        ca_level: "root".to_owned(),
        parent_ca_id: None,
        algorithm: "ed25519".to_owned(),
        cert_der: vec![0x30; 96],
        cert_sha256: [0x22; 32],
        serial: "01".to_owned(),
        subject: "CN=Fixture Root".to_owned(),
        not_before: ctx.now,
        not_after: ctx.now + Duration::days(3650),
        path_len: Some(1),
        ca_key_cipher: ca_cipher,
        kek_id: "fixture-kek-v1".to_owned(),
        status: "active".to_owned(),
        created_by_kind: "system".to_owned(),
        created_by_id: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    let crl = PkiCrl {
        id: Id::now_v7(),
        scope_id: ctx.scope_id,
        ca_id,
        crl_seq: 1,
        crl_der: vec![0x30; 128],
        crl_sha256: [0x33; 32],
        this_update: ctx.now,
        next_update: ctx.now + Duration::days(7),
        created_at: ctx.now,
    };
    pki.create_ca(&ca, &crl).await.expect("create pki ca + crl");
    assert!(pki.has_ca_keys().await.expect("has CA keys"));
    let fetched_ca: PkiCa = pki.get(ctx.scope_id, ca_id).await.expect("get pki ca");
    assert_eq!(fetched_ca.name, "fixture-root");

    let role_id = Id::now_v7();
    let role = PkiRole {
        id: role_id,
        scope_id: ctx.scope_id,
        ca_id,
        name: "web".to_owned(),
        ttl_secs: 3600,
        max_ttl_secs: 86_400,
        algorithms_json: "{}".to_owned(),
        allowed_domains_json: "{}".to_owned(),
        allow_any_name: false,
        server_flag: true,
        client_flag: false,
        status: "active".to_owned(),
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    pki.create::<PkiRole>(&role).await.expect("create pki role");
    let cert = PkiCert {
        id: Id::now_v7(),
        scope_id: ctx.scope_id,
        ca_id,
        role_id,
        serial: "1001".to_owned(),
        cert_der: vec![0x30; 96],
        cert_sha256: [0x44; 32],
        subject: "CN=leaf.example.test".to_owned(),
        sans_json: "{}".to_owned(),
        not_before: ctx.now,
        not_after: ctx.now + Duration::days(30),
        subject_key_cipher: None,
        kek_id: None,
        status: "good".to_owned(),
        revoked_at: None,
        revocation_reason: None,
        created_at: ctx.now,
        updated_at: ctx.now,
    };
    pki.issue(&cert, 0).await.expect("issue pki cert");
    assert_eq!(
        pki.pki_status(ctx.scope_id, ca_id, "1001")
            .await
            .expect("pki status"),
        "good"
    );
    let crl2 = pki
        .revoke_pki(ctx.scope_id, ca_id, "1001", None, |seq, now, _revoked| {
            Ok(PkiCrl {
                id: Id::now_v7(),
                scope_id: ctx.scope_id,
                ca_id,
                crl_seq: seq,
                crl_der: vec![0x30; 128],
                crl_sha256: [0x55; 32],
                this_update: now,
                next_update: now + Duration::days(7),
                created_at: now,
            })
        })
        .await
        .expect("revoke pki cert builds CRL");
    assert_eq!(crl2.crl_seq, 2);
    assert_eq!(
        pki.pki_status(ctx.scope_id, ca_id, "1001")
            .await
            .expect("pki status after revoke"),
        "revoked"
    );
    assert_eq!(
        pki.latest_crl(ctx.scope_id, ca_id)
            .await
            .expect("latest crl")
            .crl_seq,
        2
    );

    // SSH CA + role create; sign + revoke a certificate.
    let ssh_ca_id = Id::now_v7();
    let ssh_ca = SshCa {
        id: ssh_ca_id,
        scope_id: ctx.scope_id,
        name: "fixture-ssh-ca".to_owned(),
        algorithm: "ed25519".to_owned(),
        public_key_wire: vec![0xAB; 51],
        public_key_line: "ssh-ed25519 AAAAfixture".to_owned(),
        ca_key_cipher: seal_bytes(
            &ctx.kek,
            &ContextAad::pki_ca_key(ctx.scope_id, ssh_ca_id, "ssh-fixture").expect("ssh ca aad"),
            b"ssh-ca-key-material-fixture-0123456789",
        ),
        kek_id: "fixture-kek-v1".to_owned(),
        status: "active".to_owned(),
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    pki.create::<SshCa>(&ssh_ca).await.expect("create ssh ca");
    let ssh_role_id = Id::now_v7();
    let ssh_role = SshRole {
        id: ssh_role_id,
        scope_id: ctx.scope_id,
        ca_id: ssh_ca_id,
        name: "ssh-role".to_owned(),
        cert_type: "user".to_owned(),
        ttl_secs: 3600,
        max_ttl_secs: 86_400,
        allowed_principals_json: "{}".to_owned(),
        allowed_extensions_json: "{}".to_owned(),
        force_command: None,
        source_address: None,
        status: "active".to_owned(),
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    pki.create::<SshRole>(&ssh_role)
        .await
        .expect("create ssh role");
    let signed = pki
        .sign_ssh(ctx.scope_id, ssh_ca_id, ssh_role_id, 0, |serial| {
            Ok(vaelguard_store::ext::pki::SshCert {
                id: Id::now_v7(),
                scope_id: ctx.scope_id,
                ca_id: ssh_ca_id,
                role_id: ssh_role_id,
                serial,
                cert_type: "user".to_owned(),
                key_id: "fixture-key".to_owned(),
                principals_json: "{}".to_owned(),
                valid_after: 1,
                valid_before: 9_999_999_999,
                force_command: None,
                source_address: None,
                cert_blob: vec![0xCD; 64],
                status: "good".to_owned(),
                revoked_at: None,
                created_at: ctx.now,
                updated_at: ctx.now,
            })
        })
        .await
        .expect("sign ssh cert");
    assert_eq!(
        pki.ssh_status(ctx.scope_id, ssh_ca_id, signed.serial)
            .await
            .expect("ssh status"),
        "good"
    );
    pki.revoke_ssh(ctx.scope_id, ssh_ca_id, signed.serial, ctx.plus(901))
        .await
        .expect("revoke ssh cert");
    assert_eq!(
        pki.revoked_ssh_serials(ctx.scope_id, ssh_ca_id)
            .await
            .expect("revoked serials"),
        vec![signed.serial]
    );

    // --- jit ----------------------------------------------------------------
    let jit = JitStore::new(Arc::clone(pool), dialect);
    let target_id = Id::now_v7();
    let target = JitTarget {
        id: target_id,
        scope_id: ctx.scope_id,
        name: "appdb".to_owned(),
        target_kind: "postgres".to_owned(),
        config_json: r#"{"max_ttl_secs":3600,"provider":{"kind":"postgres","config":{"endpoint_id":"appdb","database":"appdb","grant_roles":["readonly"]}}}"#.to_owned(),
        credential_env: Some("JIT_DB_URL".to_owned()),
        approval_required: true,
        max_ttl_secs: 3600,
        status: "active".to_owned(),
        created_at: ctx.now,
        updated_at: ctx.now,
        revoked_at: None,
        row_version: 0,
    };
    jit.create_target(&target).await.expect("create jit target");
    let requester = Id::now_v7();
    let approver = Id::now_v7();
    let request_id = Id::now_v7();
    let request = JitRequest {
        id: request_id,
        scope_id: ctx.scope_id,
        target_id,
        requester_kind: "user".to_owned(),
        requester_id: requester,
        reason: "maintenance window".to_owned(),
        requested_ttl_secs: 600,
        status: "pending".to_owned(),
        approver_id: None,
        decided_at: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 0,
    };
    jit.create_request(&request)
        .await
        .expect("create jit request");
    // Self-approval is denied.
    assert_eq!(
        jit.decide(ctx.scope_id, request_id, requester, true, ctx.plus(910))
            .await,
        Err(StoreError::Denied)
    );
    jit.decide(ctx.scope_id, request_id, approver, true, ctx.plus(910))
        .await
        .expect("approve jit request");
    let lease_id = Id::now_v7();
    let lease = JitLease {
        id: lease_id,
        scope_id: ctx.scope_id,
        target_id,
        request_id: Some(request_id),
        endpoint_fingerprint: None,
        principal_kind: "user".to_owned(),
        principal_id: requester,
        external_username: "app".to_owned(),
        lease_kind: "postgres".to_owned(),
        ssh_ca_id: None,
        ssh_cert_serial: None,
        expires_at: ctx.plus(600),
        revoked_at: None,
        status: "pending".to_owned(),
        credential_hash: [0u8; 32],
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 0,
    };
    jit.reserve(&lease, 600).await.expect("reserve jit lease");
    let consumed_req: JitRequest = jit
        .get(ctx.scope_id, request_id)
        .await
        .expect("consumed request");
    assert_eq!(consumed_req.status, "consumed");
    jit.activate(&lease, [0x77u8; 32], ctx.plus(600), ctx.plus(10))
        .await
        .expect("activate jit lease");
    let active_lease: JitLease = jit.get(ctx.scope_id, lease_id).await.expect("active lease");
    assert_eq!(active_lease.status, "active");
    let overdue = jit
        .overdue(ctx.plus(601), None)
        .await
        .expect("overdue leases");
    assert!(overdue.iter().any(|l| l.id == lease_id));
    jit.revoke_target(ctx.scope_id, target_id, ctx.plus(920))
        .await
        .expect("revoke target");
    let revoked_target: JitTarget = jit
        .get(ctx.scope_id, target_id)
        .await
        .expect("revoked target");
    assert_eq!(revoked_target.status, "revoked");

    // --- remote (kdbx blobs) --------------------------------------------------
    let remote = RemoteBlobStore::new(Arc::clone(pool), dialect);
    let blob_cipher = seal_bytes(
        &ctx.kek,
        &ContextAad::kdbx_blob(ctx.scope_id, "fixture-backend", 0, "blob").expect("kdbx aad"),
        b"kdbx-blob-fixture-bytes-0123456789abcdef",
    );
    let blob = KdbxBlob {
        id: Id::now_v7(),
        scope_id: ctx.scope_id,
        backend_name: "fixture-backend".to_owned(),
        kek_id: "fixture-kek-v1".to_owned(),
        sha256: sha256(&blob_cipher),
        blob_cipher: blob_cipher.clone(),
        passphrase_cipher: seal_bytes(
            &ctx.kek,
            &ContextAad::kdbx_blob(ctx.scope_id, "fixture-backend", 0, "passphrase")
                .expect("kdbx pass aad"),
            b"passphrase-fixture-bytes-0123456789",
        ),
        keyfile_cipher: None,
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 0,
    };
    remote.insert(&blob).await.expect("insert kdbx blob");
    let fetched_blob = remote
        .get(ctx.scope_id, "fixture-backend")
        .await
        .expect("get kdbx blob");
    assert_eq!(fetched_blob.blob_cipher, blob_cipher);
    let mut blob_v2 = fetched_blob.clone();
    blob_v2.row_version = 1;
    blob_v2.updated_at = ctx.plus(930);
    remote.update(&blob_v2, 0).await.expect("update kdbx blob");
    assert_eq!(remote.update(&blob_v2, 0).await, Err(StoreError::Conflict));
    remote
        .delete(ctx.scope_id, "fixture-backend", 1, ctx.plus(931))
        .await
        .expect("delete kdbx blob");
    assert!(matches!(
        remote.get(ctx.scope_id, "fixture-backend").await,
        Err(StoreError::NotFound)
    ));

    // --- wrap -----------------------------------------------------------------
    let wrap = WrappedResponseStore::new(Arc::clone(pool), dialect);
    let wrap_id = Id::now_v7();
    let now_wall = wall_now();
    let payload_cipher = seal_bytes(
        &ctx.kek,
        &ContextAad::wrapped_response(ctx.scope_id, wrap_id, 0).expect("wrap aad"),
        b"{\"secret\":\"fixture\"}",
    );
    let row = WrappedResponse {
        id: wrap_id,
        scope_id: ctx.scope_id,
        token_digest: sha256(b"vgw_fixture_token_digest_material_0123456789"),
        kek_id: "fixture-kek-v1".to_owned(),
        payload_cipher: payload_cipher.clone(),
        created_by_kind: "user".to_owned(),
        created_by_id: Some(ctx.owner_id),
        created_at: now_wall,
        expires_at: now_wall + Duration::hours(1),
        consumed_at: None,
        row_version: 0,
    };
    wrap.insert_wrapped(&row)
        .await
        .expect("insert wrapped response");
    let meta = wrap
        .lookup_by_digest(ctx.scope_id, &row.token_digest)
        .await
        .expect("lookup wrapped meta");
    assert!(!meta.consumed);
    assert_eq!(meta.id, wrap_id);
    let active = wrap
        .list_active_page(ctx.scope_id, now_wall, None, 10)
        .await
        .expect("list active wrapped");
    assert!(active.iter().any(|r| r.id == wrap_id));
    let consumed = wrap
        .consume_by_digest(ctx.scope_id, &row.token_digest)
        .await
        .expect("consume wrapped response");
    assert_eq!(consumed.row_version, 0);
    assert_eq!(consumed.payload_cipher, payload_cipher);
    // Single-use: replay is indistinguishable from unknown.
    assert_eq!(
        wrap.consume_by_digest(ctx.scope_id, &row.token_digest)
            .await
            .map(|_| ()),
        Err(StoreError::NotFound)
    );
    let meta_after = wrap
        .lookup_by_digest(ctx.scope_id, &row.token_digest)
        .await
        .expect("lookup consumed meta");
    assert!(meta_after.consumed);
    let _ = (row, consumed);
}

#[allow(clippy::too_many_lines)]
async fn test_kek_rewrap<S: ResealKekStore>(
    store: &Arc<S>,
    ctx: &TestCtx,
    pool: &Arc<dyn Pool>,
    dialect: Dialect,
) {
    use vaelguard_store::ext::pki::{PkiCa, PkiStore, SshCa};
    use vaelguard_store::ext::remote::{KdbxBlob, RemoteBlobStore};
    use vaelguard_store::ext::wrap::{WrappedResponse, WrappedResponseStore};

    store.kek_barrier().await.expect("kek recovery barrier");

    // Current server-KEK population across all five KEK-backed tables.
    let slots = store
        .list_server_kek_slots(ctx.scope_id)
        .await
        .expect("list server kek slots");
    assert!(
        !slots.is_empty(),
        "fixture vault must carry a server_kek slot"
    );
    let pki = PkiStore::new(Arc::clone(pool), dialect);
    let cas: Vec<PkiCa> = pki.list(ctx.scope_id, None).await.expect("list pki cas");
    let ssh_cas: Vec<SshCa> = pki.list(ctx.scope_id, None).await.expect("list ssh cas");
    let remote = RemoteBlobStore::new(Arc::clone(pool), dialect);
    let kdbx_page = remote
        .list_live_page(ctx.scope_id, None)
        .await
        .expect("list kdbx page");
    let wrap = WrappedResponseStore::new(Arc::clone(pool), dialect);
    let now_wall = wall_now();
    // Fresh active wrapped row (the ext-suite row was consumed single-use).
    let fresh_wrap_id = Id::now_v7();
    wrap.insert_wrapped(&WrappedResponse {
        id: fresh_wrap_id,
        scope_id: ctx.scope_id,
        token_digest: sha256(b"vgw_kek_rewrap_fixture_token_digest_0123456789"),
        kek_id: "fixture-kek-v1".to_owned(),
        payload_cipher: seal_bytes(
            &ctx.kek,
            &ContextAad::wrapped_response(ctx.scope_id, fresh_wrap_id, 0).expect("wrap aad"),
            b"{\"secret\":\"kek-fixture\"}",
        ),
        created_by_kind: "user".to_owned(),
        created_by_id: Some(ctx.owner_id),
        created_at: now_wall,
        expires_at: now_wall + Duration::hours(1),
        consumed_at: None,
        row_version: 0,
    })
    .await
    .expect("insert fresh wrapped row for kek rewrap");
    let active_wrapped = wrap
        .list_active_page(ctx.scope_id, now_wall, None, 10)
        .await
        .expect("list active wrapped for kek");
    let active_wrap = active_wrapped
        .iter()
        .find(|r| r.kek_id == "fixture-kek-v1")
        .cloned()
        .expect("an active wrapped row under fixture kek");

    let fresh_cipher = |label: &str| {
        seal_bytes(
            &ctx.kek2,
            &ContextAad::pki_ca_key(ctx.scope_id, Id::now_v7(), label).expect("rewrap aad"),
            b"rewrapped-fixture-bytes-0123456789abcdef",
        )
    };
    let plan = KekRewrap {
        slots: slots
            .iter()
            .map(|s| (s.id, s.row_version, fresh_cipher("slot-rewrap")))
            .collect(),
        pki: cas
            .iter()
            .map(|c| CaKeyRewrap {
                id: c.id,
                row_version: c.row_version,
                cipher: fresh_cipher("pki-ca-rewrap"),
            })
            .collect(),
        ssh: ssh_cas
            .iter()
            .map(|c| CaKeyRewrap {
                id: c.id,
                row_version: c.row_version,
                cipher: fresh_cipher("ssh-ca-rewrap"),
            })
            .collect(),
        kdbx: kdbx_page
            .iter()
            .map(|b| KdbxBlob {
                kek_id: "fixture-kek-v2".to_owned(),
                blob_cipher: fresh_cipher("kdbx-blob-rewrap"),
                passphrase_cipher: fresh_cipher("kdbx-pass-rewrap"),
                row_version: b.row_version + 1,
                ..b.clone()
            })
            .collect(),
    };
    let wrapped_plan = vec![WrappedResponseRewrap {
        id: active_wrap.id,
        row_version: active_wrap.row_version + 1,
        payload_cipher: fresh_cipher("wrap-rewrap"),
    }];

    // Wrong-count plan (missing rows) conflicts atomically: nothing changes.
    let empty_plan = KekRewrap::default();
    assert_eq!(
        store
            .kek_rewrap_all(
                ctx.scope_id,
                "fixture-kek-v2",
                &empty_plan,
                &[],
                now_wall,
                audit(ctx, "kek.rotate", now_wall)
            )
            .await,
        Err(KekRewrapError::Store(StoreError::Conflict))
    );
    let slot_after_fail = store
        .get_key_slot(ctx.scope_id, ctx.vault_id, slots[0].id)
        .await
        .expect("slot after failed rewrap");
    assert_eq!(slot_after_fail.wrapped_key, slots[0].wrapped_key);

    // Correct plan rewraps all five tables in one transaction.
    let rewrapped = store
        .kek_rewrap_all(
            ctx.scope_id,
            "fixture-kek-v2",
            &plan,
            &wrapped_plan,
            now_wall,
            audit(ctx, "kek.rotate", now_wall),
        )
        .await
        .expect("atomic kek rewrap");
    assert_eq!(rewrapped, u64::try_from(slots.len()).expect("slot count"));
    let slot_after = store
        .get_key_slot(ctx.scope_id, ctx.vault_id, slots[0].id)
        .await
        .expect("slot after rewrap");
    assert_eq!(slot_after.wrapped_key, plan.slots[0].2);
    assert_eq!(slot_after.row_version, slots[0].row_version + 1);
    for ca in &cas {
        let after: PkiCa = pki
            .get(ctx.scope_id, ca.id)
            .await
            .expect("pki ca after rewrap");
        assert_eq!(after.kek_id, "fixture-kek-v2");
    }
    for ca in &ssh_cas {
        let after: SshCa = pki
            .get(ctx.scope_id, ca.id)
            .await
            .expect("ssh ca after rewrap");
        assert_eq!(after.kek_id, "fixture-kek-v2");
    }
    for blob in &kdbx_page {
        let after = remote
            .get(ctx.scope_id, &blob.backend_name)
            .await
            .expect("kdbx after rewrap");
        assert_eq!(after.kek_id, "fixture-kek-v2");
        assert_eq!(after.row_version, blob.row_version + 1);
    }
    let wrap_after = wrap
        .list_active_page(ctx.scope_id, now_wall, None, 10)
        .await
        .expect("wrapped after rewrap");
    let rewrapped_row = wrap_after
        .iter()
        .find(|r| r.id == active_wrap.id)
        .expect("rewrapped row active");
    assert_eq!(rewrapped_row.kek_id, "fixture-kek-v2");
    assert_eq!(rewrapped_row.payload_cipher, wrapped_plan[0].payload_cipher);
}

async fn test_sentinel_redaction<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    const SENTINEL: &str = "SYNTHETIC_SENTINEL_NEVER_LOG_9F3A";
    let sb = SecretBytes::from_slice(SENTINEL.as_bytes());
    let kb = KeyBytes::new(*b"SYNTHETIC_SENTINEL_NEVER_LOG_32B");
    assert!(!format!("{sb:?}").contains(SENTINEL));
    assert!(!format!("{kb:?}").contains("SYNTHETIC_SENTINEL"));
    let bad_path = format!("bad/{SENTINEL}\0byte");
    let path_err = PathSegment::parse(&bad_path).expect_err("control byte rejected");
    assert!(!format!("{path_err:?}").contains(SENTINEL));
    let miss_err = store
        .get_secret(ctx.scope_id, ctx.vault_id, Id::now_v7())
        .await
        .expect_err("missing secret");
    assert!(!format!("{miss_err:?}").contains(SENTINEL));
    assert!(!format!("{miss_err}").contains(SENTINEL));
}

/// Local-singleton restrictions: server-only operations fail with
/// [`StoreError::Unsupported`] while basic secret CRUD keeps working. The
/// caller bootstraps the sole scope/vault first (SQLite local flow).
pub async fn run_local_restrictions<S: VaultStore + Sync>(store: &S, ctx: &TestCtx) {
    assert_eq!(store.store_format(), StoreFormat::LocalSqlite);
    let vault = make_vault(ctx, "local-other", EncryptionMode::ServerSealed);
    let epoch = make_epoch(ctx, 1);
    assert_eq!(
        store.create_vault(&vault, &[epoch], &[], None).await,
        Err(StoreError::Unsupported)
    );
    assert_eq!(
        store
            .trash_vault(ctx.scope_id, ctx.vault_id, 1, ctx.now, None)
            .await,
        Err(StoreError::Unsupported)
    );
    assert_eq!(
        store
            .upsert_member(
                &member(ctx, Id::now_v7(), MemberRole::Member, MemberState::Active),
                None
            )
            .await,
        Err(StoreError::Unsupported)
    );
    let group = VaultMemberGroup {
        scope_id: ctx.scope_id,
        id: Id::now_v7(),
        name: "local-group".to_owned(),
        created_at: ctx.now,
        updated_at: ctx.now,
        row_version: 1,
    };
    assert_eq!(
        store.upsert_member_group(&group, None).await,
        Err(StoreError::Unsupported)
    );
    let grant_row = grant(
        ctx,
        GrantScopeKind::Vault,
        None,
        None,
        GrantPrincipalKind::User,
        ctx.owner_id,
        GrantEffect::Allow,
        vec![VaultCapability::ReadMetadata],
        None,
    );
    assert_eq!(
        store.create_grant(ctx.scope_id, &grant_row, None).await,
        Err(StoreError::Unsupported)
    );
    let share_row = share(
        ctx,
        b"local-token",
        ctx.owner_id,
        Id::now_v7(),
        ShareDomain::Secret,
        Id::now_v7(),
        1,
        None,
        ctx.plus(3600),
    );
    assert_eq!(
        store.create_member_share(&share_row, None).await,
        Err(StoreError::Unsupported)
    );
    assert_eq!(
        store
            .evaluate_permissions(&EvalGrantRequest {
                scope_id: ctx.scope_id,
                vault_id: ctx.vault_id,
                group_id: None,
                secret_id: None,
                principal_kind: GrantPrincipalKind::User,
                principal_id: ctx.owner_id,
                group_ids: vec![],
                now: ctx.now,
            })
            .await,
        Err(StoreError::Unsupported)
    );

    // Basic local CRUD still works against the bootstrapped singleton.
    let secret = create_secret_by_group(
        store,
        ctx,
        None,
        "local-leaf",
        "api_key",
        b"local-value",
        vec![],
        vec![],
    )
    .await;
    assert_eq!(
        open_value(ctx, secret.id, secret.value_seal_id, &secret.value_cipher),
        b"local-value"
    );
    let _ = ROOT_UUID;
}
