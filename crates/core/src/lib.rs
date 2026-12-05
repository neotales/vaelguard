//! Pure domain model, redacted secret buffers, URI/path validation, binary payload codecs,
//! and the async [`VaultStore`] persistence trait for `vaelguard`.
//!
//! This crate intentionally contains **no SQL**, **no HTTP**, and **no AEAD/KDF ciphers**.
//!
//! # Example
//! ```
//! use vaelguard_core::{
//!     Payload, PayloadCodec, SecretBody, SecretBytes, VaultPath, VaultSecretKind, VgUri,
//! };
//!
//! let uri = VgUri::parse("vg://prod-infra/secrets/db/password#token").unwrap();
//! assert_eq!(uri.path, VaultPath::parse("db/password").unwrap());
//!
//! let encoded = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
//!     SecretBytes::from_slice(b"example-secret"),
//! )))
//! .unwrap();
//! assert!(PayloadCodec::decode_for_secret_kind(encoded.expose(), VaultSecretKind::Secret).is_ok());
//! ```

pub mod api;
pub mod codec;
pub mod icon;
pub mod policy;
pub mod secret;
pub mod store;
pub mod types;
pub mod uri;

pub use codec::{
    AttachmentMetaBody, CODEC_VERSION, CODEC_VERSION_V2, CODEC_VERSION_V3, CertificateBody,
    CodecError, CustomField, CustomFieldKind, FolderLabelBody, HotpConfig, KeyBody, KeyBodyFormat,
    LoginBody, MAX_ATTACHMENT_BYTES, MAX_COLLECTION_ITEMS, MAX_FIELD_NAME_BYTES, MAX_PAYLOAD_BYTES,
    MAX_RSA_PRIVATE_BYTES, NoteBody, PasskeyAlg, PasskeyBody, Payload, PayloadCodec,
    PrincipalKeyBackupBody, SecretBody, SecretField, SecretMetadataBody, SshKeyAlg, SshPrivateKey,
    TotpAlg, TotpConfig, UnifiedKeyMaterial, WrappedDekBody, WrappedLocalMkBody, profile_tag,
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
    AgentTokenConsumeRequest, AgentTokenConsumeResult, CascadeItemPathUpdate, CreateSecretRequest,
    EvalGrantRequest, ImportBundlePassphraseAction, ImportBundleRequest, ImportBundleResult,
    PutSecretVersionRequest, RotateVaultDekRequest, StoreError, UpdateFolderCascadeRequest,
    UpdateSecretMetadataRequest, VaultStore,
};
pub use types::{
    ActorKind, AuditOutcome, CaLevel, CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode,
    GrantEffect, GrantPrincipalKind, GrantScopeKind, Id, KeyKind, KeyStatus, KeyUsage,
    KeyVisibility, LocalFactorKind, LoginMatchKind, MAX_FOLDER_DEPTH, ModePolicy, PolicyError,
    PolicyScopeKind, PrincipalKind, SecretLinkKind, SlotLayer, StoreKind, Timestamp, Vault,
    VaultAgentPolicy, VaultAgentToken, VaultAttachment, VaultAttachmentMeta, VaultAudit,
    VaultAuditInput, VaultCapability, VaultCertMeta, VaultChangeLog, VaultEncryptionPolicy,
    VaultFolder, VaultGrant, VaultIcon, VaultIconKind, VaultKeyMeta, VaultKeySlot, VaultKind,
    VaultLocalFactorHint, VaultLocalUnlockSlot, VaultLoginIndex, VaultOrgCa, VaultOrgCaCrl,
    VaultOwnerKind, VaultPasskeyIndex, VaultPrincipalKey, VaultSecret, VaultSecretKind,
    VaultSecretLink, VaultSecretTag, VaultSecretVersion, VaultSecretVersionMeta, VaultSyncCursor,
    VaultSyncRemote, encode_agent_policy_ids, encode_canonical_permissions, encode_field_manifest,
    floor_micros, format_rfc3339_micros, parse_agent_policy_ids, parse_canonical_permissions,
    parse_field_manifest, parse_rfc3339_micros, public_blob_has_private_markers, resolve_mode,
    timestamp_to_unix_micros, validate_field_manifest, validate_icon_id,
    validate_local_factor_hint_json, validate_rp_id, validate_tag_key, validate_tag_value,
    validate_token_prefix, validate_uuid_v7,
};
pub use uri::{
    MAX_URI_FRAGMENT_BYTES, MAX_VAULT_PATH_BYTES, MAX_VAULT_SLUG_BYTES, UriError, VaultPath,
    VaultSlug, VgUri, derive_canonical_path, slugify_segment,
};
