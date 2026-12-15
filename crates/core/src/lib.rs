//! Pure domain model, redacted secret buffers, Mark 2 `vg://` KV addressing, `VGPM2`
//! binary payload codec, data-driven secret templates, agent policy matcher, and the
//! async [`VaultStore`] persistence trait for `vaelguard`.
//!
//! This crate intentionally contains **no SQL**, **no HTTP**, and **no AEAD/KDF ciphers**.
//!
//! # Example
//! ```
//! use vaelguard_core::{SecretBytes, VgUri, Vgpm2Codec, Vgpm2Payload};
//!
//! let uri = VgUri::parse("vg://prod-infra/db/postgres#password").unwrap();
//! assert_eq!(uri.key().as_str(), "db/postgres");
//!
//! let encoded =
//!     Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(b"example-secret")))
//!         .unwrap();
//! match Vgpm2Codec::decode(encoded.expose()).unwrap() {
//!     Vgpm2Payload::Value(bytes) => assert_eq!(bytes.expose(), b"example-secret"),
//!     _ => panic!("expected a primary value payload"),
//! }
//! ```

pub mod api;
pub mod codec;
pub mod icon;
pub mod policy;
pub mod secret;
pub mod store;
pub mod templates;
pub mod types;
pub mod uri;

pub use api::{
    ApiKeyMetaDto, AttachmentMetaDto, AuditEntryDto, AuthChannelKind, Base64Bytes, CapabilitiesDto,
    CertDetailDto, CertSummaryDto, CertificateDetailDto, CertificateSummaryDto, ChangeLogEntryDto,
    CreateApiKeyRequestDto, CreateApiKeyResponseDto, CreateCertDto, CreateFolderRequestDto,
    CreateGrantDto, CreateGrantRequestDto, CreateGroupDto, CreateKeyDto, CreateKeySlotDto,
    CreateSecretDto, CreateSecretRequestDto, CreateVaultDto, CreateVaultRequestDto, DbModeDto,
    FolderDto, GrantDto, GroupDto, GroupReorderRequest, KeyDetailDto, KeySummaryDto,
    ListApiKeysResponseDto, ListAuditResponseDto, ListCertsResponseDto, ListChangesResponseDto,
    ListFoldersResponseDto, ListGrantsResponseDto, ListGroupsResponseDto, ListItemsResponseDto,
    ListKeysResponseDto, ListMembersResponseDto, ListRolesResponseDto,
    ListSecretVersionsResponseDto, ListSecretsResponseDto, ListTemplatesResponseDto,
    ListVaultsResponseDto, MAX_WIRE_BYTES, MeDto, MeResponseDto, MemberDto, MemberGroupDto,
    MemberShareCreateDto, MemberShareRedeemDto, MemberShareRedeemResponseDto, ParentIdPatch,
    ReorderRequest, RevealSecretRequestDto, RevealSecretResponseDto, RevealedSecretDto, RoleDto,
    RowVersionRequestDto, SearchHitDto, SecretDetailDto, SecretFieldDto, SecretFieldUpdateDto,
    SecretReorderRequest, SecretSummaryDto, SecretTagDto, SecretVersionMetaDto,
    SecretVersionSummaryDto, SshSignRequestDto, SshSignResponseDto, SyncSeqResponseDto,
    SystemStatusDto, TemplateAliasDto, TemplateDto, TemplateFieldDto, UnlockRequestDto,
    UpdateCertDto, UpdateFolderRequestDto, UpdateGroupDto, UpdateKeyDto, UpdateSecretDto,
    UpdateSecretRequestDto, UpdateVaultDto, VaultDto, VaultHealthDto, VgResolveRequest,
    VgResolveResponse, WireKeyBytes, WireSecretBytes, WireSecretText,
};
pub use codec::{
    CertificateBody, CodecError, HotpConfig, KeyBody, KeyBodyFormat, MAX_AGGREGATE_FIELDS_BYTES,
    MAX_ATTACHMENT_BYTES, MAX_FIELD_BYTES_EXTENDED, MAX_FIELD_BYTES_STANDARD, MAX_PAYLOAD_BYTES,
    MAX_RSA_PRIVATE_BYTES, PrincipalKeyBackupBody, SshKeyAlg, SshPrivateKey, TotpAlg, TotpConfig,
    UnifiedKeyMaterial, VGPM2_MAGIC, VGPM2_VERSION, Vgpm2Codec, Vgpm2Payload, WrappedDekBody,
    WrappedLocalMkBody, vgpm2_tag,
};
pub use icon::{
    BUILTIN_ICONS, IconError, MAX_ICON_BYTES, MAX_ICON_DIMENSION, NormalizedIcon, is_builtin_icon,
    validate_and_normalize_icon,
};
pub use policy::{
    AgentCapability, AgentPolicyDecision, AgentPolicyEvalContext, AgentPolicyMatcher,
    MAX_AGENT_ALLOWED_COMMANDS, MAX_AGENT_ALLOWED_FIELDS, MAX_AGENT_COMMAND_BYTES,
    MAX_AGENT_COMMANDS_JSON_BYTES, MAX_AGENT_FIELDS_JSON_BYTES, MAX_AGENT_PATH_PATTERN_BYTES,
    MAX_AGENT_POLICIES_PER_TOKEN, encode_agent_allowed_commands, encode_agent_allowed_fields,
    evaluate_agent_policies, parse_agent_allowed_commands, parse_agent_allowed_fields,
    validate_agent_policy, validate_allowed_commands_slice, validate_allowed_fields_slice,
};
pub use secret::{KeyBytes, SecretBytes, SecretText};
pub use store::{
    AgentTokenConsumeRequest, AgentTokenConsumeResult, AuditEvent, AuditSink, CreateSecretRequest,
    EvalGrantRequest, MemberShareRedemption, PatchField, PortalPublishEnvelope,
    PortalPublishReceipt, PortalPublisher, RedeemMemberShareRequest, SecretFieldPatch,
    StatefulFieldAdvanceRequest, StoreError, UpdateSecretMetadataRequest, UpdateSecretRequest,
    VaultRepository, VaultStore,
};
pub use templates::{
    BUILTIN_SECRET_TYPES, BUILTIN_TEMPLATE_COUNT, CanonicalSelector, FieldStorage, FieldTypeHint,
    FieldValueRule, MAX_FIELD_VALUE_BYTES, MAX_FIELD_VALUE_BYTES_EXTENDED, MAX_TEMPLATE_ALIASES,
    MAX_TEMPLATE_FIELDS, MAX_TEMPLATE_LABEL_BYTES, SecretTemplateManifest, TemplateAlias,
    TemplateError, TemplateFieldDef, TemplateFieldTarget, TemplateState, builtin_templates,
    resolve_selector, validate_field_value, validate_template_manifest,
};
pub use types::{
    ActorKind, AuditOutcome, CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode, GrantEffect,
    GrantPrincipalKind, GrantScopeKind, Id, InstanceFlavor, KeyEpochLayer, KeyKind, KeyStatus,
    KeyUsage, KeyVisibility, LocalFactorKind, MAX_ATTACHMENTS_PER_SECRET, MAX_FIELDS_PER_SECRET,
    MAX_FOLDER_DEPTH, MAX_GROUP_DEPTH, MAX_MEMBER_SHARE_TTL_SECS, MAX_MEMBER_SHARE_VIEWS,
    MAX_SUBGROUPS_PER_MOVE, MAX_TAG_KEY_BYTES, MAX_TAG_VALUE_BYTES, MAX_TAGS_PER_SECRET,
    MAX_USERNAME_BYTES, MemberRole, MemberState, PolicyScopeKind, PrincipalKind, ROOT_UUID,
    ScopeStatus, SecretAddressWrite, ShareDomain, SlotLayer, StoreFormat, Timestamp, Vault,
    VaultAgentPolicy, VaultAgentToken, VaultAttachment, VaultAttachmentBlob, VaultAttachmentMeta,
    VaultAudit, VaultAuditInput, VaultCapability, VaultCert, VaultCertMeta, VaultChangeLog,
    VaultGrant, VaultGroup, VaultIcon, VaultIconKind, VaultKey, VaultKeyEpoch, VaultKeyMeta,
    VaultKeySlot, VaultKind, VaultLocalUnlockSlot, VaultMember, VaultMemberGroup,
    VaultMemberGroupMember, VaultMemberShare, VaultScope, VaultSecret, VaultSecretField,
    VaultSecretTag, VaultSecretVersion, VaultSecretVersionAttachment, VaultSecretVersionField,
    VaultSecretVersionMeta, VaultSecretVersionTag, VaultSyncCursor, encode_agent_policy_ids,
    encode_canonical_permissions, floor_micros, format_rfc3339_micros, parse_agent_policy_ids,
    parse_canonical_permissions, parse_rfc3339_micros, parse_tag_pair,
    public_blob_has_private_markers, slot_for_optional, timestamp_to_unix_micros,
    validate_display_name, validate_domain_name, validate_icon_id, validate_local_factor_hint_json,
    validate_rp_id, validate_tag_key, validate_tag_value, validate_token_prefix, validate_uuid_v7,
};
pub use uri::{
    AttachmentKey, FieldKey, GroupPrefix, MAX_ATTACHMENT_KEY_BYTES, MAX_FIELD_KEY_BYTES,
    MAX_SECRET_KEY_BYTES, MAX_SEGMENT_BYTES, MAX_URL_BYTES, MAX_URL_ORIGIN_BYTES,
    MAX_VAULT_SLUG_BYTES, MAX_VG_URI_WIRE_BYTES, MountSlug, PathSegment, SecretKey, UriError,
    UrlOrigin, VaultSlug, VgAuthority, VgSelector, VgUri, validate_plaintext_url,
};
