//! Pure domain model, redacted secret buffers, URI/path validation, binary payload codecs,
//! and the async [`VaultStore`] persistence trait for `vaelsguard`.
//!
//! This crate intentionally contains **no SQL**, **no HTTP**, and **no AEAD/KDF ciphers**.
//!
//! # Example
//! ```
//! use vaelsguard_core::{
//!     Payload, PayloadCodec, SecretBody, SecretBytes, VaultItemKind, VaultPath, VgUri,
//! };
//!
//! let uri = VgUri::parse("vg://prod-infra/secrets/db/password#token").unwrap();
//! assert_eq!(uri.path, VaultPath::parse("db/password").unwrap());
//!
//! let encoded = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
//!     SecretBytes::from_slice(b"example-secret"),
//! )))
//! .unwrap();
//! assert!(PayloadCodec::decode_for_item_kind(encoded.expose(), VaultItemKind::Secret).is_ok());
//! ```

pub mod api;
pub mod codec;
pub mod secret;
pub mod store;
pub mod types;
pub mod uri;

pub use codec::{
    CODEC_VERSION, CertificateBody, CodecError, CustomField, CustomFieldKind, FolderLabelBody,
    ItemMetadataBody, KeyBody, KeyBodyFormat, LoginBody, MAX_COLLECTION_ITEMS,
    MAX_FIELD_NAME_BYTES, MAX_PAYLOAD_BYTES, MAX_RSA_PRIVATE_BYTES, NoteBody, Payload,
    PayloadCodec, PrincipalKeyBackupBody, SecretBody, SecretField, SshKeyAlg, SshPrivateKey,
    TotpAlg, TotpConfig, WrappedDekBody, WrappedLocalMkBody, profile_tag,
};
pub use secret::{KeyBytes, SecretBytes, SecretText};
pub use store::{
    CreateItemRequest, EvalGrantRequest, PutItemVersionRequest, RotateVaultDekRequest, StoreError,
    VaultStore,
};
pub use types::{
    ActorKind, AuditOutcome, CaLevel, CertEncoding, ChangeEntityKind, ChangeOp, EncryptionMode,
    GrantEffect, GrantPrincipalKind, GrantScopeKind, Id, ItemLinkKind, KeyStatus, KeyUsage,
    KeyVisibility, LocalFactorKind, LoginMatchKind, ModePolicy, PolicyError, PolicyScopeKind,
    PrincipalKind, SlotLayer, StoreKind, Timestamp, Vault, VaultAudit, VaultAuditInput,
    VaultCapability, VaultCertMeta, VaultChangeLog, VaultEncryptionPolicy, VaultFolder, VaultGrant,
    VaultItem, VaultItemKind, VaultItemLink, VaultItemVersion, VaultItemVersionMeta, VaultKeyMeta,
    VaultKeySlot, VaultKind, VaultLocalUnlockSlot, VaultLoginIndex, VaultOrgCa, VaultOrgCaCrl,
    VaultOwnerKind, VaultPrincipalKey, VaultSyncCursor, VaultSyncRemote,
    encode_canonical_permissions, encode_field_manifest, floor_micros, format_rfc3339_micros,
    parse_canonical_permissions, parse_field_manifest, parse_rfc3339_micros, resolve_mode,
    timestamp_to_unix_micros, validate_field_manifest, validate_uuid_v7,
};
pub use uri::{
    MAX_URI_FRAGMENT_BYTES, MAX_VAULT_PATH_BYTES, MAX_VAULT_SLUG_BYTES, UriError, VaultPath,
    VaultSlug, VgUri,
};
