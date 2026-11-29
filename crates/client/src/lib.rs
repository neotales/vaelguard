//! Unified `vaelsguard` Client SDK.
//!
//! Supports:
//! - [`RemoteClient`]: async HTTP client for `vaelsguard-server` using session+CSRF or Bearer API key auth.
//! - [`LocalVaultClient`]: standalone 1-file SQLite (`StoreKind::LocalSingleUser`) multi-vault client
//!   with composite multi-factor unlock (`1..=8` AND-combined factors), rich local CRUD (groups,
//!   KV tags, icons, attachments, custom fields, passkeys, TOTP/HOTP, agent policies), `VACUUM INTO`
//!   backups, and [`generate_litestream_config`].
//! - [`config`]: non-secret XDG `config.json` and multi-`.vgdb` profile management.
//! - [`providers`]: hardware (`YubiKeyProvider`, `Fido2PrfProvider`) and OS keyring (`OsKeyringProvider`)
//!   factor providers + two-phase discovery/unlock.
//! - [`archive`]: `age` encrypted `VGA1` portable vault archive export/import.
//! - [`merge`]: non-destructive `.vgdb` and `VGA1` merge engine.
//! - [`clipboard`]: timed keyed-BLAKE3-verified clipboard manager.
//! - [`hibp`]: offline SHA-1 hashlist and strictly opt-in online HIBP k-anonymity range checks.
//! - [`sync_vault`]: bidirectional local ↔ remote vault sync with non-destructive conflict copies.

pub mod archive;
pub mod clipboard;
pub mod config;
pub mod error;
pub mod hibp;
pub mod local;
pub mod merge;
pub mod providers;
pub mod remote;
pub mod sync;
mod uri_extract;

pub use archive::{
    AgeExportTarget, AgeImportIdentity, MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ITEMS,
    MAX_SCRYPT_WORK_FACTOR, Vga1Archive, Vga1AttachmentRecord, Vga1CertMeta, Vga1FolderRecord,
    Vga1IconRecord, Vga1ItemRecord, Vga1KeyMeta, Vga1LinkRecord, Vga1Tag, Vga1VaultHeader,
    build_vga1_archive_from_vault, decode_vga1_archive, decrypt_age_bytes, encode_vga1_archive,
    encrypt_age_bytes, export_vault_age, import_vault_age,
};
pub use clipboard::{ClipboardBackend, InMemoryClipboard, SystemClipboard, TimedClipboard};
pub use config::{
    DEFAULT_CLIPBOARD_TTL_SECS, DEFAULT_IDLE_LOCK_SECS, DbProfile, MAX_CLIPBOARD_TTL_SECS,
    MAX_CONFIG_BYTES, MAX_IDLE_LOCK_SECS, MIN_CLIPBOARD_TTL_SECS, MIN_IDLE_LOCK_SECS,
    VaelsguardConfig, default_config_path, default_vgdb_path, ensure_secure_dir_0700, load_config,
    parse_config_json, save_config, validate_config, validate_config_path,
};
pub use error::ClientError;
pub use hibp::{check_password_offline, check_password_online_hibp};
pub use local::{AttachmentMetaSummary, LocalVaultClient, generate_litestream_config};
pub use merge::{MergeReport, MergeStrategy, build_conflict_path, merge_vga1_archive, merge_vgdb};
pub use providers::{
    FactorHintInfo, Fido2PrfProvider, Fido2TokenCliProvider, InMemoryKeyringProvider,
    KeyringPurpose, OsKeyringProvider, ProviderUnlockInputs, SoftwareFido2Provider,
    SoftwareYubiKeyProvider, SystemKeyringProvider, UnlockSlotHint, YkmanCliProvider,
    YubiKeyProvider, canonical_keyring_account, list_unlock_slot_hints,
    store_unlock_password_in_keyring, unlock_with_providers, unlock_with_required_providers,
    upsert_slot_factor_hint,
};
pub use remote::RemoteClient;
pub use sync::{SyncConflict, SyncReport, sync_vault};
pub use uri_extract::extract_vg_field_from_payload;
