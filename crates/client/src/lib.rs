//! Unified `vaelguard` Client SDK.
//!
//! Supports:
//! - [`RemoteClient`]: async HTTP client for `vaelguard-server` using session+CSRF or Bearer API key auth.
//! - [`LocalVaultClient`]: standalone 1-file SQLite singleton-vault client
//!   (`StoreFormat::LocalSqlite`, exactly one vault per `.vgdb`) with composite
//!   multi-factor unlock (`1..=8` AND-combined factors), rich local CRUD (groups,
//!   KV tags, icons, attachments, custom fields, passkeys, TOTP/HOTP, agent policies), `VACUUM INTO`
//!   backups, and [`generate_litestream_config`].
//! - [`config`]: non-secret XDG `config.json` and multi-`.vgdb` profile management.
//! - [`providers`]: hardware (`YubiKeyProvider`, `Fido2PrfProvider`) and OS keyring (`OsKeyringProvider`)
//!   factor providers + two-phase discovery/unlock.
//! - [`archive`]: `age` encrypted `VGA2` portable vault archive export/import.
//! - [`merge`]: non-destructive `.vgdb` and `VGA2` merge engine.
//! - [`clipboard`]: timed keyed-BLAKE3-verified clipboard manager.
//! - [`hibp`]: offline SHA-1 hashlist and strictly opt-in online HIBP k-anonymity range checks.
//! - [`sync_vault`]: bidirectional local ↔ remote vault sync with non-destructive conflict copies.

#![forbid(unsafe_code)]

pub mod archive;
pub mod clipboard;
pub mod config;
pub mod dotenv;
pub mod error;
pub mod hibp;
pub mod local;
pub mod merge;
pub mod providers;
pub mod remote;
pub mod shell_trust;
pub mod sync;
mod uri_extract;
pub mod vgdb1_io;

pub use archive::{
    AgeExportTarget, AgeImportIdentity, MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ITEMS,
    MAX_ARCHIVE_RECORD_BYTES, MAX_SCRYPT_WORK_FACTOR, VGA2_MAGIC, VGA2_VERSION, Vga2Archive,
    Vga2AttachmentRecord, Vga2CertRecord, Vga2FieldRecord, Vga2GroupRecord, Vga2IconRecord,
    Vga2KeyRecord, Vga2SecretRecord, Vga2Tag, Vga2TemplateRecord, Vga2VaultHeader,
    build_vga2_archive_from_vault, decode_vga2_archive, decrypt_age_bytes, encode_vga2_archive,
    encrypt_age_bytes, export_vault_age, import_vault_age,
};
pub use clipboard::{
    ClipboardBackend, ClipboardDigestMode, InMemoryClipboard, SystemClipboard, TimedClipboard,
};
pub use config::{
    DEFAULT_CLIPBOARD_TTL_SECS, DEFAULT_IDLE_LOCK_SECS, DbProfile, MAX_CLIPBOARD_TTL_SECS,
    MAX_CONFIG_BYTES, MAX_IDLE_LOCK_SECS, MIN_CLIPBOARD_TTL_SECS, MIN_IDLE_LOCK_SECS,
    VaelguardConfig, default_config_path, default_vgdb_path, ensure_secure_dir_0700, load_config,
    parse_config_json, save_config, validate_config, validate_config_path,
};
pub use dotenv::{
    DotenvEntry, DotenvValue, MAX_DOTENV_BYTES, MAX_DOTENV_ENTRIES, MAX_DOTENV_VALUE_BYTES,
    parse_dotenv_bytes, read_dotenv_file, validate_dotenv_key,
};
pub use error::ClientError;
pub use hibp::{
    check_password_offline, check_password_offline_for_mode, check_password_online_hibp,
    check_password_online_hibp_for_mode,
};
pub use local::agent::parse_and_hash_agent_token;
pub use local::{
    AttachmentMetaSummary, ImportBundleOutcome, ImportPassphraseSource, InitVgdbOptions,
    KeyOrCertExportFormat, LocalSecretMetadataPatch, LocalSshIdentity, LocalVaultClient,
    RevealedLocalField, RevealedLocalSecret, VgdbContainerMode, generate_litestream_config,
};
pub use merge::{
    MergeReport, MergeStrategy, build_conflict_key, build_conflict_path, merge_vga2_archive,
    merge_vgdb, merge_vgdb_with_options,
};
pub use providers::{
    FactorHintInfo, Fido2PrfProvider, Fido2TokenCliProvider, InMemoryKeyringProvider,
    KeyringPurpose, OsKeyringProvider, ProviderUnlockInputs, SoftwareFido2Provider,
    SoftwareYubiKeyProvider, SystemKeyringProvider, UnlockSlotHint, YkmanCliProvider,
    YubiKeyProvider, canonical_keyring_account, list_unlock_slot_hints,
    list_unlock_slot_hints_with_options, store_unlock_password_in_keyring, unlock_with_providers,
    unlock_with_required_providers, unlock_with_required_providers_with_options,
    upsert_slot_factor_hint,
};
pub use remote::{
    AuthModeDto, CreateVaultMemberDto, IconMetaDto, ListAttachmentsResponseDto,
    MemberShareCreatedDto, MemberShareSummaryDto, MembershipDto, RemoteClient, RemoteSearchFacets,
    RemoteSearchHit, RemoteSearchQuery, RemoteSearchResponse, RemoteSshIdentity,
    RetiredTemplateDto, SearchResponseDto, SecretVersionDetailDto, UpdateVaultMemberDto,
};
pub use shell_trust::{
    MAX_EXPORTED_VARS_BYTES, MAX_EXPORTED_VARS_COUNT, MAX_SHELL_CONFIG_BYTES,
    MAX_SHELL_TRUST_BYTES, MAX_SHELL_TRUST_ENTRIES, SHELL_CONFIG_FILENAME, SHELL_TRUST_FILENAME,
    ShellDirConfig, ShellTrustStatus, ShellTrustStore, TrustedShellDir, default_shell_trust_path,
    discover_shell_config, load_shell_trust_store, parse_exported_env_names,
    parse_shell_config_toml, parse_shell_trust_json, read_bounded_shell_config_bytes,
    save_shell_trust_store, validate_shell_env_var, validate_shell_trust_store,
};
pub use sync::{SyncConflict, SyncReport, sync_vault};
pub use uri_extract::extract_vg_field_from_payload;
pub use vgdb1_io::{
    DetectedContainer, read_vgdb1_header_unverified, sidecar_lock_path, sniff_container_format,
};
