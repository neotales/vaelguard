//! Database opening, Unix permissions (`0700`/`0600`), symlink/URI rejection, PRAGMA verification,
//! migration execution, `vault_meta` checks, and crash-safe `VACUUM INTO` backups.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use neotales_dbapi::{
    DbError, ErrorKind, Pool as DbPool, QueryOptions, RowLimit, Session as DbSession, SqlitePool,
    Value,
};
use neotales_dbapi_sqlite::{SqliteConfig, SqliteDurability, SqlitePoolProvider};
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;
use vaelguard_core::{Id, StoreError, StoreKind};

use crate::store_impl::SqliteVaultStore;
use vaelguard_store_dbapi::params::{map_db_error, text};
use vaelguard_store_dbapi::rows::row_to_audit;

/// Embedded initial SQLite vault schema (`0001_vault.sql`).
pub const SCHEMA: &str = include_str!("../migrations/0001_vault.sql");
/// Embedded SQLite vault schema v2 migration (`0002_local_rich_features.sql`).
pub const SCHEMA_V2: &str = include_str!("../migrations/0002_local_rich_features.sql");
/// Embedded SQLite vault schema v3 migration (`0003_unified_keys_and_links.sql`).
pub const SCHEMA_V3: &str = include_str!("../migrations/0003_unified_keys_and_links.sql");
/// Highest `vault_meta.schema_version` supported by this binary.
pub const SUPPORTED_SCHEMA_VERSION: i64 = 3;

const MIGRATION_MODULE: &str = "vault";
const MIGRATION_FINGERPRINT: &str = "vaelguard-vault/sqlite/v1";
const MIGRATION_LEDGER: &str = "vault_schema_history";
const MIGRATION_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Every database object owned by the `"vault"` migration ledger.
const MANAGED_OBJECTS: [&str; 134] = [
    // Tables (27)
    "vault_meta",
    "vault_encryption_policy",
    "vault_org_ca",
    "vault_org_ca_crl",
    "vault_principal_key",
    "vault",
    "vault_folder",
    "vault_key_slot",
    "vault_secrets",
    "vault_secret_versions",
    "vault_key_meta",
    "vault_cert_meta",
    "vault_login_index",
    "vault_secret_links",
    "vault_grant",
    "vault_audit",
    "vault_change_log",
    "vault_sync_cursor",
    "vault_local_unlock_slot",
    "vault_sync_remote",
    "vault_icons",
    "vault_secret_tags",
    "vault_secret_files",
    "vault_passkey_index",
    "vault_agent_policy",
    "vault_agent_token",
    "vault_local_factor_hint",
    // Indexes (50)
    "vault_org_ca_active_root",
    "vault_principal_key_cert_serial_uniq",
    "vault_principal_key_prev_uniq",
    "vault_principal_key_lookup",
    "vault_slug_live",
    "vault_tenant_live",
    "vault_tenant_owner",
    "vault_folder_tree",
    "vault_folder_dek_epoch",
    "vault_folder_outer_dek_epoch",
    "vault_folder_icon",
    "vault_key_slot_active_keyed_uniq",
    "vault_key_slot_active_unkeyed_uniq",
    "vault_key_slot_epoch_lookup",
    "vault_key_slot_principal_lookup",
    "vault_secrets_path_live",
    "vault_secrets_folder_live",
    "vault_secrets_dek_epoch",
    "vault_secrets_outer_dek_epoch",
    "vault_secrets_updated",
    "vault_secrets_icon",
    "vault_secret_versions_history",
    "vault_secret_versions_dek_epoch",
    "vault_secret_versions_outer_dek_epoch",
    "vault_key_meta_fingerprint",
    "vault_cert_meta_fingerprint",
    "vault_cert_meta_expiry",
    "vault_login_index_lookup",
    "vault_login_index_dek_epoch",
    "vault_secret_links_cert_one_key",
    "vault_secret_links_one_passphrase",
    "vault_secret_links_target",
    "vault_grant_principal",
    "vault_grant_scope",
    "vault_audit_tenant_time",
    "vault_audit_vault_time",
    "vault_change_log_entity",
    "vault_local_unlock_slot_active",
    "vault_sync_remote_vault",
    "vault_secret_tags_lookup",
    "vault_secret_files_item",
    "vault_secret_files_dek_epoch",
    "vault_secret_files_outer_dek_epoch",
    "vault_passkey_index_lookup",
    "vault_passkey_index_dek_epoch",
    "vault_agent_policy_vault",
    "vault_agent_policy_item",
    "vault_agent_policy_folder",
    "vault_agent_policy_active_lookup",
    "vault_agent_token_prefix",
    "vault_agent_token_vault",
    // Triggers (56)
    "vault_org_ca_ins_refs",
    "vault_org_ca_immutable_fields",
    "vault_org_ca_crl_monotonic",
    "vault_org_ca_crl_advance_seq",
    "vault_org_ca_crl_no_update",
    "vault_org_ca_crl_no_delete",
    "vault_principal_key_chain_guard_ins",
    "vault_principal_key_immutable_fields",
    "vault_principal_key_no_unrevoke",
    "vault_owner_immutable",
    "vault_outer_dek_store_mode_ins",
    "vault_outer_dek_store_mode_upd",
    "vault_encryption_mode_no_downgrade",
    "vault_encryption_mode_upgrade_check",
    "vault_folder_outer_layer_ins",
    "vault_folder_outer_layer_upd",
    "vault_folder_icon_ref_ins",
    "vault_folder_icon_ref_upd",
    "vault_key_slot_no_server_kek_in_e2ee_ins",
    "vault_key_slot_no_server_kek_in_e2ee_upd",
    "vault_key_slot_outer_layer_guard_ins",
    "vault_key_slot_outer_layer_guard_upd",
    "vault_key_slot_no_unrevoke",
    "vault_key_slot_no_delete_revoked",
    "vault_key_slot_escrow_guard_upd",
    "vault_key_slot_escrow_guard_del",
    "vault_secrets_no_plaintext_title_in_e2ee_ins",
    "vault_secrets_no_plaintext_title_in_e2ee_upd",
    "vault_secrets_outer_layer_ins",
    "vault_secrets_outer_layer_upd",
    "vault_secrets_icon_ref_ins",
    "vault_secrets_icon_ref_upd",
    "vault_secret_versions_no_manifest_in_e2ee_ins",
    "vault_secret_versions_no_manifest_in_e2ee_upd",
    "vault_secret_versions_outer_layer_ins",
    "vault_secret_versions_outer_layer_upd",
    "vault_audit_chain_guard_ins",
    "vault_audit_no_update",
    "vault_audit_no_delete",
    "vault_local_unlock_slot_no_lockout_upd",
    "vault_local_unlock_slot_no_lockout_del",
    "vault_local_unlock_slot_no_unrevoke",
    "vault_local_unlock_slot_no_delete_revoked",
    "vault_icons_no_custom_in_e2ee_server_ins",
    "vault_icons_immutable_ids",
    "vault_icons_no_delete_in_use",
    "vault_secret_tags_no_e2ee_server_ins",
    "vault_secret_tags_no_e2ee_server_upd",
    "vault_secret_files_outer_layer_ins",
    "vault_secret_files_outer_layer_upd",
    "vault_agent_policy_immutable",
    "vault_agent_policy_no_unrevoke",
    "vault_agent_policy_no_delete",
    "vault_agent_token_immutable",
    "vault_agent_token_no_unrevoke",
    "vault_agent_token_no_delete",
];

/// Options controlling how [`open_with_options`] opens and manages a SQLite vault database.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Expected operating topology (`Server`, `OfflineReplica`, or `LocalSingleUser`).
    pub store_kind: StoreKind,
    /// When `true`, disables automatic `PRAGMA wal_checkpoint(TRUNCATE)` so Litestream manages WAL.
    pub litestream_managed: bool,
    /// Maximum pool connections (`5` default).
    pub max_connections: u32,
    /// SQLite busy-handler wait bound (`5s` default).
    pub busy_timeout: Duration,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            store_kind: StoreKind::Server,
            litestream_managed: false,
            max_connections: 5,
            busy_timeout: Duration::from_secs(5),
        }
    }
}

/// Sanitized error returned when opening, migrating, or backing up a vault SQLite store.
#[derive(Debug)]
pub enum OpenError {
    /// Driver-neutral database open/query failure (never retains raw driver strings).
    Database(DbError),
    /// Migration ledger mismatch or untracked conflicting objects.
    Migration(neotales_migration_sqlite::Error),
    /// `vault_meta` row is missing or malformed.
    CorruptSchema,
    /// Existing database `store_kind` does not match requested [`OpenOptions::store_kind`].
    StoreModeMismatch,
    /// Database schema version is newer than [`SUPPORTED_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Persisted `schema_version`.
        schema_version: i64,
        /// Persisted `min_reader_version`.
        min_reader_version: i64,
    },
    /// Supplied path is empty, uses a `file:` URI, or traverses a symlink.
    InvalidPath,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(e) => write!(f, "database error: {e}"),
            Self::Migration(e) => write!(f, "migration error: {e}"),
            Self::CorruptSchema => f.write_str("corrupt vault_meta schema header"),
            Self::StoreModeMismatch => f.write_str("vault store_kind mismatch"),
            Self::UnsupportedSchemaVersion {
                schema_version,
                min_reader_version,
            } => write!(
                f,
                "unsupported vault schema version (schema={schema_version}, min_reader={min_reader_version})"
            ),
            Self::InvalidPath => f.write_str("invalid or symlinked SQLite path"),
        }
    }
}

impl std::error::Error for OpenError {}

fn migrations() -> Result<Migrations, neotales_migration_sqlite::Error> {
    let v1 = Migration::new(1, "vault_schema", SCHEMA, None)
        .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    let v2 = Migration::new(2, "local_rich_features", SCHEMA_V2, None)
        .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    let v3 = Migration::new(3, "unified_keys_and_links", SCHEMA_V3, None)
        .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    Migrations::new(vec![v1, v2, v3]).map_err(|_| neotales_migration_sqlite::Error::Configuration)
}

/// Apply or verify the vault migration through an existing `neotales-dbapi` SQLite pool.
///
/// Uses the `"vault"` module in `vault_schema_history`, keeping it completely disjoint from
/// `"auth"` (`auth_schema_history`) so single-DB and split-DB deployments behave identically.
///
/// # Errors
/// Returns [`OpenError::Migration`] if the migration or ledger verification fails.
pub async fn migrate_with_pool(provider: &dyn SqlitePool) -> Result<(), OpenError> {
    let backend = SqliteBackend::new(MIGRATION_LEDGER, MIGRATION_BUSY_TIMEOUT_MS)
        .map_err(OpenError::Migration)?;
    let migrations = migrations().map_err(OpenError::Migration)?;
    backend
        .up_with_pool(
            provider,
            MIGRATION_MODULE,
            &migrations,
            MIGRATION_FINGERPRINT,
            &MANAGED_OBJECTS,
        )
        .await
        .map_err(OpenError::Migration)
}

/// Apply or verify the vault migration using the default `neotales-dbapi-sqlite` pool provider.
///
/// # Errors
/// Returns [`OpenError::Migration`] on failure.
pub async fn migrate(provider: &SqlitePoolProvider) -> Result<(), OpenError> {
    migrate_with_pool(provider).await
}

/// Validate a SQLite filesystem path, rejecting empty paths, NUL bytes, and `file:` URIs
/// (even on non-UTF-8 `OsStr` byte sequences).
///
/// Returns `Ok(true)` for disk-backed paths and `Ok(false)` for `:memory:`.
///
/// # Errors
/// Returns [`OpenError::InvalidPath`] for empty strings, NUL bytes, or `file:` URIs.
pub fn validate_sqlite_open_path(path: &Path) -> Result<bool, OpenError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(OpenError::InvalidPath);
    }
    if bytes == b":memory:" {
        return Ok(false);
    }
    if bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"file:") {
        return Err(OpenError::InvalidPath);
    }
    Ok(true)
}

#[cfg(unix)]
fn current_unix_uid() -> Result<u32, OpenError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }
    let probe = std::env::temp_dir().join(format!(".vaelguard-uid-probe-{}", Id::now_v7()));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
    let uid = file
        .metadata()
        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?
        .uid();
    drop(file);
    let _ = std::fs::remove_file(&probe);
    Ok(uid)
}

#[cfg(unix)]
fn verify_unix_dir_owner_and_0700(dir: &Path, expected_uid: u32) -> Result<(), OpenError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(dir).map_err(|_| OpenError::InvalidPath)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != expected_uid {
        return Err(OpenError::InvalidPath);
    }
    if (meta.mode() & 0o777) != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
    }
    Ok(())
}

#[cfg(unix)]
fn verify_unix_file_owner_and_0600(path: &Path, expected_uid: u32) -> Result<(), OpenError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path).map_err(|_| OpenError::InvalidPath)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != expected_uid {
        return Err(OpenError::InvalidPath);
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))
}

#[cfg(unix)]
pub(crate) fn prepare_unix_sqlite_path(path: &Path) -> Result<(), OpenError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    if !validate_sqlite_open_path(path)? {
        return Ok(());
    }
    let uid = current_unix_uid()?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut missing = Vec::new();
        let mut existing_parent = None;
        let mut cur = parent;
        while !cur.as_os_str().is_empty() {
            match std::fs::symlink_metadata(cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(OpenError::InvalidPath);
                    }
                    if existing_parent.is_none() {
                        existing_parent = Some(cur.to_path_buf());
                    }
                    let Some(next) = cur.parent() else {
                        break;
                    };
                    cur = next;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(cur.to_path_buf());
                    let Some(next) = cur.parent() else {
                        break;
                    };
                    cur = next;
                }
                Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
            }
        }
        if missing.is_empty()
            && let Some(existing) = existing_parent
        {
            verify_unix_dir_owner_and_0700(&existing, uid)?;
        }
        for dir in missing.into_iter().rev() {
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    verify_unix_dir_owner_and_0700(&dir, uid)?;
                }
                Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
            }
        }
    }

    match std::fs::symlink_metadata(path) {
        Ok(_) => verify_unix_file_owner_and_0600(path, uid)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(file) => {
                    let meta = file
                        .metadata()
                        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
                    if !meta.is_file() {
                        return Err(OpenError::InvalidPath);
                    }
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    verify_unix_file_owner_and_0600(path, uid)?;
                }
                Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
            }
        }
        Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn prepare_non_unix_sqlite_path(path: &Path) -> Result<(), OpenError> {
    if !validate_sqlite_open_path(path)? {
        return Ok(());
    }
    check_no_symlinks_on_existing(path).map_err(|_| OpenError::InvalidPath)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && std::fs::symlink_metadata(parent).is_err()
    {
        std::fs::create_dir_all(parent)
            .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
        let meta = std::fs::symlink_metadata(parent).map_err(|_| OpenError::InvalidPath)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OpenError::InvalidPath);
        }
    }
    Ok(())
}

/// Enforce mandatory session PRAGMAs (`foreign_keys`, `recursive_triggers`, `secure_delete`,
/// `journal_mode`, `synchronous`, `wal_autocheckpoint`, `busy_timeout`) and assert active enforcement
/// before returning a session.
pub(crate) async fn configure_session(
    session: &mut dyn DbSession,
    is_disk: bool,
    litestream_managed: bool,
) -> Result<(), DbError> {
    let mut fk = session
        .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new())
        .await?;
    if fk != Value::I64(1) {
        session
            .execute_async("PRAGMA foreign_keys = ON", QueryOptions::new())
            .await?;
        fk = session
            .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new())
            .await?;
    }
    if fk != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }

    let mut rt = session
        .fetch_scalar_async("PRAGMA recursive_triggers", QueryOptions::new())
        .await?;
    if rt != Value::I64(1) {
        session
            .execute_async("PRAGMA recursive_triggers = ON", QueryOptions::new())
            .await?;
        rt = session
            .fetch_scalar_async("PRAGMA recursive_triggers", QueryOptions::new())
            .await?;
    }
    if rt != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }

    let mut sd = session
        .fetch_scalar_async("PRAGMA secure_delete", QueryOptions::new())
        .await?;
    if sd != Value::I64(1) {
        sd = session
            .fetch_scalar_async("PRAGMA secure_delete = ON", QueryOptions::new())
            .await?;
    }
    if sd != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }

    if is_disk {
        let jm = session
            .fetch_scalar_async("PRAGMA journal_mode = WAL", QueryOptions::new())
            .await?;
        match jm {
            Value::Text(mode) if mode.eq_ignore_ascii_case("wal") => {}
            _ => return Err(DbError::new(ErrorKind::InvalidArgument)),
        }
        session
            .execute_async("PRAGMA synchronous = FULL", QueryOptions::new())
            .await?;
        let (wal_pragma, expected_wal) = if litestream_managed {
            ("PRAGMA wal_autocheckpoint = 0", 0_i64)
        } else {
            ("PRAGMA wal_autocheckpoint = 1000", 1000_i64)
        };
        let wal_val = session
            .fetch_scalar_async(wal_pragma, QueryOptions::new())
            .await?;
        if wal_val != Value::I64(expected_wal) {
            return Err(DbError::new(ErrorKind::InvalidArgument));
        }
    }

    let _ = session
        .fetch_first_async(
            "PRAGMA busy_timeout = 5000",
            QueryOptions::new().limit(RowLimit::new(1, 64)?),
        )
        .await?;
    Ok(())
}

/// Verify all hardened RAM-only PRAGMA invariants directly on a `rusqlite::Connection`.
pub(crate) fn verify_ram_pragmas_on_conn(conn: &rusqlite::Connection) -> Result<(), DbError> {
    let fk: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .map_err(|_| DbError::new(ErrorKind::InvalidArgument))?;
    let rt: i64 = conn
        .query_row("PRAGMA recursive_triggers", [], |r| r.get(0))
        .map_err(|_| DbError::new(ErrorKind::InvalidArgument))?;
    let sd: i64 = conn
        .query_row("PRAGMA secure_delete", [], |r| r.get(0))
        .map_err(|_| DbError::new(ErrorKind::InvalidArgument))?;
    let ts: i64 = conn
        .query_row("PRAGMA temp_store", [], |r| r.get(0))
        .map_err(|_| DbError::new(ErrorKind::InvalidArgument))?;
    let jm: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .map_err(|_| DbError::new(ErrorKind::InvalidArgument))?;
    let mmap: i64 = match conn.query_row("PRAGMA mmap_size", [], |r| r.get(0)) {
        Ok(v) => v,
        Err(rusqlite::Error::QueryReturnedNoRows) => 0,
        Err(_) => return Err(DbError::new(ErrorKind::InvalidArgument)),
    };
    let ps: i64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .map_err(|_| DbError::new(ErrorKind::InvalidArgument))?;
    let max_pc: i64 = conn
        .query_row("PRAGMA max_page_count", [], |r| r.get(0))
        .map_err(|_| DbError::new(ErrorKind::InvalidArgument))?;

    if fk != 1
        || rt != 1
        || sd != 1
        || ts != 2
        || (!jm.eq_ignore_ascii_case("memory") && !jm.eq_ignore_ascii_case("off"))
        || mmap != 0
        || ps != 4096
        || max_pc != 65_536
    {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    Ok(())
}

async fn vault_meta_table_exists(session: &mut dyn DbSession) -> Result<bool, OpenError> {
    let row = session
        .fetch_first_async(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta'",
            QueryOptions::new().limit(RowLimit::new(1, 64).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?;
    Ok(row.is_some())
}

pub(crate) async fn verify_and_init_vault_meta(
    pool: &dyn SqlitePool,
    requested_kind: StoreKind,
    is_disk: bool,
    litestream_managed: bool,
    allow_initial_mode_set: bool,
) -> Result<(), OpenError> {
    let mut session = pool
        .acquire_sqlite_async()
        .await
        .map_err(OpenError::Database)?;
    configure_session(&mut *session, is_disk, litestream_managed)
        .await
        .map_err(OpenError::Database)?;
    // Read-only check first so pure unlock / read opens never execute a write transaction.
    let row = session
        .fetch_first_async(
            "SELECT schema_version, min_reader_version, store_kind FROM vault_meta WHERE singleton = 1",
            QueryOptions::new().limit(RowLimit::new(1, 512).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?
        .ok_or(OpenError::CorruptSchema)?;

    let schema_version: i64 = row
        .read("schema_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    let min_reader_version: i64 = row
        .read("min_reader_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    let persisted_kind_str: String = row
        .read("store_kind")
        .map_err(|_| OpenError::CorruptSchema)?;
    let persisted_kind =
        StoreKind::parse(&persisted_kind_str).map_err(|_| OpenError::CorruptSchema)?;

    if schema_version > SUPPORTED_SCHEMA_VERSION || min_reader_version > SUPPORTED_SCHEMA_VERSION {
        return Err(OpenError::UnsupportedSchemaVersion {
            schema_version,
            min_reader_version,
        });
    }

    if persisted_kind != requested_kind {
        if !allow_initial_mode_set {
            return Err(OpenError::StoreModeMismatch);
        }
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(OpenError::Database)?;
        let count_row = tx
            .fetch_first_async(
                "SELECT count(*) AS cnt FROM vault",
                QueryOptions::new().limit(RowLimit::new(1, 128).map_err(OpenError::Database)?),
            )
            .await
            .map_err(OpenError::Database)?
            .ok_or(OpenError::CorruptSchema)?;
        let vault_count: i64 = count_row
            .read("cnt")
            .map_err(|_| OpenError::CorruptSchema)?;
        if vault_count > 0 {
            return Err(OpenError::StoreModeMismatch);
        }
        let params = [text(requested_kind.as_str())];
        tx.execute_async(
            "UPDATE vault_meta SET store_kind = ? WHERE singleton = 1",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(OpenError::Database)?;
        tx.commit_async().await.map_err(OpenError::Database)?;
    }

    Ok(())
}

/// Open or create a SQLite vault store at `path` with default [`OpenOptions`].
///
/// # Errors
/// Returns [`OpenError`] on invalid/symlinked paths, permission errors, migration conflicts,
/// or schema mismatches.
pub async fn open(path: impl Into<PathBuf>) -> Result<SqliteVaultStore, OpenError> {
    open_with_options(path, OpenOptions::default()).await
}

/// Open or create a SQLite vault store at `path` with explicit [`OpenOptions`].
///
/// # Errors
/// Returns [`OpenError`] on invalid/symlinked paths, permission errors, migration conflicts,
/// `vault_meta` mode mismatches, or unsupported schema versions.
pub async fn open_with_options(
    path: impl Into<PathBuf>,
    options: OpenOptions,
) -> Result<SqliteVaultStore, OpenError> {
    let path = path.into();
    let is_disk = validate_sqlite_open_path(&path)?;
    #[cfg(unix)]
    prepare_unix_sqlite_path(&path)?;
    #[cfg(not(unix))]
    prepare_non_unix_sqlite_path(&path)?;

    let max_connections = if is_disk {
        options.max_connections.max(1)
    } else {
        1
    };
    let mut cfg = SqliteConfig::new(&path)
        .max_connections(max_connections)
        .busy_timeout(options.busy_timeout);
    if is_disk {
        cfg = cfg.durability(SqliteDurability::Durable);
    }

    let provider = SqlitePoolProvider::connect(cfg)
        .await
        .map_err(OpenError::Database)?;
    let vault_meta_existed = {
        let mut session = provider
            .acquire_async()
            .await
            .map_err(OpenError::Database)?;
        configure_session(&mut *session, is_disk, options.litestream_managed)
            .await
            .map_err(OpenError::Database)?;
        vault_meta_table_exists(&mut *session).await?
    };
    migrate(&provider).await?;
    verify_and_init_vault_meta(
        &provider,
        options.store_kind,
        is_disk,
        options.litestream_managed,
        !vault_meta_existed,
    )
    .await?;

    Ok(SqliteVaultStore::with_options(
        provider,
        options.store_kind,
        is_disk,
        options.litestream_managed,
    ))
}

/// Adopt an already-connected SQLite pool (e.g., shared with `auth_*` in single-DB mode),
/// apply the `"vault"` migration, and initialize/verify `vault_meta`.
///
/// # Errors
/// Returns [`OpenError`] on migration, PRAGMA, or `vault_meta` errors.
pub async fn open_with_pool<P: SqlitePool>(
    pool: P,
    options: OpenOptions,
    is_disk: bool,
) -> Result<SqliteVaultStore<P>, OpenError> {
    let vault_meta_existed = {
        let mut session = pool.acquire_async().await.map_err(OpenError::Database)?;
        configure_session(&mut *session, is_disk, options.litestream_managed)
            .await
            .map_err(OpenError::Database)?;
        vault_meta_table_exists(&mut *session).await?
    };
    migrate_with_pool(&pool).await?;
    verify_and_init_vault_meta(
        &pool,
        options.store_kind,
        is_disk,
        options.litestream_managed,
        !vault_meta_existed,
    )
    .await?;
    Ok(SqliteVaultStore::with_options(
        pool,
        options.store_kind,
        is_disk,
        options.litestream_managed,
    ))
}

struct StagingCleanupGuard<'a>(&'a Path);

impl Drop for StagingCleanupGuard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0);
    }
}

fn dest_parent_dir(dest_path: &Path) -> &Path {
    dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Perform a crash-safe SQLite backup via `VACUUM INTO` inside a `0o700` staging directory,
/// enforce `0o600` file permissions, verify `PRAGMA integrity_check`, `PRAGMA foreign_key_check`,
/// and the `vault_audit` hash chain, `sync_all()` the backup file, atomically rename into
/// `dest_path`, and fsync the destination directory.
pub(crate) async fn backup_sqlite_to(
    pool: &dyn SqlitePool,
    dest_path: &Path,
    is_disk: bool,
    litestream_managed: bool,
) -> Result<(), StoreError> {
    if !validate_sqlite_open_path(dest_path).map_err(|_| StoreError::Invalid)? {
        return Err(StoreError::Invalid);
    }
    check_no_symlinks_on_existing(dest_path)?;

    let parent = dest_parent_dir(dest_path);
    ensure_dir_0700(parent)?;

    let staging_dir = parent.join(format!(".vaelguard-backup-{}", Id::now_v7()));
    create_dir_0700(&staging_dir)?;
    let _cleanup = StagingCleanupGuard(&staging_dir);
    let staging_file = staging_dir.join("backup.sqlite");

    run_staged_backup(pool, &staging_file, dest_path, is_disk, litestream_managed).await
}

async fn run_staged_backup(
    pool: &dyn SqlitePool,
    staging_file: &Path,
    dest_path: &Path,
    is_disk: bool,
    litestream_managed: bool,
) -> Result<(), StoreError> {
    let staging_str = staging_file.to_str().ok_or(StoreError::Invalid)?;
    if staging_str.contains('\0') {
        return Err(StoreError::Invalid);
    }

    let mut session = pool.acquire_sqlite_async().await.map_err(map_db_error)?;
    configure_session(&mut *session, is_disk, litestream_managed)
        .await
        .map_err(map_db_error)?;

    let params = [text(staging_str)];
    session
        .execute_async("VACUUM INTO ?", QueryOptions::new().bind_all(&params))
        .await
        .map_err(map_db_error)?;
    drop(session);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staging_file, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| StoreError::Store)?;
    }

    // Verify backup integrity, foreign keys, vault_meta, and vault_audit hash chains synchronously
    // on a dedicated read-only rusqlite handle and close it explicitly before renaming (avoids
    // sqlx::SqlitePool async-drop sharing violations on Windows).
    verify_staged_backup_sync(staging_file)?;

    std::fs::File::open(staging_file)
        .and_then(|f| f.sync_all())
        .map_err(|_| StoreError::Store)?;

    std::fs::rename(staging_file, dest_path).map_err(|_| StoreError::Store)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| StoreError::Store)?;
        let parent = dest_parent_dir(dest_path);
        std::fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|_| StoreError::Store)?;
    }
    Ok(())
}

fn verify_staged_backup_sync(staging_file: &Path) -> Result<(), StoreError> {
    let conn = rusqlite::Connection::open_with_flags(
        staging_file,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|_| StoreError::Store)?;

    let check_res = (|| -> Result<(), StoreError> {
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|_| StoreError::Corrupt)?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(StoreError::Corrupt);
        }
        {
            let mut fk_stmt = conn
                .prepare("PRAGMA foreign_key_check")
                .map_err(|_| StoreError::Store)?;
            let mut fk_rows = fk_stmt.query([]).map_err(|_| StoreError::Store)?;
            if fk_rows.next().map_err(|_| StoreError::Store)?.is_some() {
                return Err(StoreError::Corrupt);
            }
        }
        let meta_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM vault_meta WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::CorruptSchema)?;
        if meta_count != 1 {
            return Err(StoreError::CorruptSchema);
        }
        verify_backup_audit_chains_rusqlite(&conn)
    })();

    let close_res = conn.close();
    check_res?;
    close_res.map_err(|_| StoreError::Store)
}

fn verify_backup_audit_chains_rusqlite(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    let mut last_scope: Option<Vec<u8>> = None;
    let mut prev_hash = [0u8; 32];
    let mut expected_seq = 1u64;
    let mut after_seq = 0u64;
    let limit = RowLimit::new(1024, 8 * 1024 * 1024).map_err(map_db_error)?;

    loop {
        let rows = if let Some(scope) = &last_scope {
            let after_seq_i64 = i64::try_from(after_seq).map_err(|_| StoreError::Invalid)?;
            crate::ram_pool::query_rusqlite_rows(
                conn,
                "SELECT * FROM vault_audit \
                 WHERE (chain_scope = ? AND chain_seq > ?) OR chain_scope > ? \
                 ORDER BY chain_scope ASC, chain_seq ASC LIMIT 1024",
                &[scope, &after_seq_i64, scope],
                limit,
            )?
        } else {
            crate::ram_pool::query_rusqlite_rows(
                conn,
                "SELECT * FROM vault_audit ORDER BY chain_scope ASC, chain_seq ASC LIMIT 1024",
                &[],
                limit,
            )?
        };
        if rows.is_empty() {
            break;
        }
        for row in &rows {
            let entry = row_to_audit(row)?;
            let scope_bytes = entry.chain_scope.as_bytes().to_vec();
            if last_scope.as_ref() != Some(&scope_bytes) {
                last_scope = Some(scope_bytes);
                prev_hash = [0u8; 32];
                expected_seq = 1;
            }
            if entry.chain_seq != expected_seq {
                return Err(StoreError::Corrupt);
            }
            entry.verify_hash(&prev_hash)?;
            prev_hash = entry.entry_hash;
            expected_seq = expected_seq.checked_add(1).ok_or(StoreError::Corrupt)?;
            after_seq = entry.chain_seq;
        }
        if rows.len() < 1024 {
            break;
        }
    }
    Ok(())
}

/// Verify `PRAGMA integrity_check == "ok"`, `PRAGMA foreign_key_check` empty, `vault_meta`
/// singleton presence, and every `vault_audit` hash chain on `pool`.
///
/// # Errors
/// Returns [`StoreError::Corrupt`], [`StoreError::CorruptSchema`], or [`StoreError::Store`].
pub async fn verify_store_integrity_and_audit(
    pool: &dyn SqlitePool,
    is_disk: bool,
    litestream_managed: bool,
) -> Result<(), StoreError> {
    let mut check_sess = pool.acquire_sqlite_async().await.map_err(map_db_error)?;
    configure_session(&mut *check_sess, is_disk, litestream_managed)
        .await
        .map_err(map_db_error)?;
    verify_session_integrity_and_audit(&mut *check_sess).await
}

async fn verify_session_integrity_and_audit(
    check_sess: &mut dyn DbSession,
) -> Result<(), StoreError> {
    let integrity = check_sess
        .fetch_scalar_async("PRAGMA integrity_check", QueryOptions::new())
        .await
        .map_err(map_db_error)?;
    match integrity {
        Value::Text(s) if s.eq_ignore_ascii_case("ok") => {}
        _ => return Err(StoreError::Corrupt),
    }
    let fk_rows = check_sess
        .fetch_all_async(
            "PRAGMA foreign_key_check",
            QueryOptions::new().limit(RowLimit::new(1, 4096).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    if !fk_rows.is_empty() {
        return Err(StoreError::Corrupt);
    }
    let meta = check_sess
        .fetch_scalar_async(
            "SELECT count(*) FROM vault_meta WHERE singleton = 1",
            QueryOptions::new(),
        )
        .await
        .map_err(map_db_error)?;
    if meta != Value::I64(1) {
        return Err(StoreError::CorruptSchema);
    }
    verify_backup_audit_chains(check_sess).await
}

async fn verify_backup_audit_chains(session: &mut dyn DbSession) -> Result<(), StoreError> {
    let mut last_scope: Option<Vec<u8>> = None;
    let mut prev_hash = [0u8; 32];
    let mut expected_seq = 1u64;
    let mut after_seq = 0u64;

    loop {
        let rows = if let Some(scope) = &last_scope {
            let params = [
                vaelguard_store_dbapi::params::bytes(scope),
                vaelguard_store_dbapi::params::u64_p(after_seq)?,
                vaelguard_store_dbapi::params::bytes(scope),
            ];
            session
                .fetch_all_async(
                    "SELECT * FROM vault_audit \
                     WHERE (chain_scope = ? AND chain_seq > ?) OR chain_scope > ? \
                     ORDER BY chain_scope ASC, chain_seq ASC LIMIT 1024",
                    QueryOptions::new()
                        .bind_all(&params)
                        .limit(RowLimit::new(1024, 8 * 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
        } else {
            session
                .fetch_all_async(
                    "SELECT * FROM vault_audit ORDER BY chain_scope ASC, chain_seq ASC LIMIT 1024",
                    QueryOptions::new()
                        .limit(RowLimit::new(1024, 8 * 1024 * 1024).map_err(map_db_error)?),
                )
                .await
                .map_err(map_db_error)?
        };
        if rows.is_empty() {
            break;
        }
        for row in &rows {
            let entry = row_to_audit(row)?;
            let scope_bytes = entry.chain_scope.as_bytes().to_vec();
            if last_scope.as_ref() != Some(&scope_bytes) {
                last_scope = Some(scope_bytes);
                prev_hash = [0u8; 32];
                expected_seq = 1;
            }
            if entry.chain_seq != expected_seq {
                return Err(StoreError::Corrupt);
            }
            entry.verify_hash(&prev_hash)?;
            prev_hash = entry.entry_hash;
            expected_seq = expected_seq.checked_add(1).ok_or(StoreError::Corrupt)?;
            after_seq = entry.chain_seq;
        }
        if rows.len() < 1024 {
            break;
        }
    }
    Ok(())
}

/// Batch of re-sealed FIPS `VG01` envelopes applied atomically inside a single SQLite transaction
/// when upgrading a legacy plaintext `.vgdb` to `VGDB1` `FIPS_MODE`.
#[derive(Debug, Default)]
pub struct FipsResealBatch {
    /// Optional updated `(slot_id, factor_manifest, wrapped_local_mk)` for the active unlock slot.
    pub active_slot_seal: Option<(vaelguard_core::Id, Vec<u8>, Vec<u8>)>,
    /// Updated `(key_slot_id, wrapped_dek)` pairs.
    pub key_slot_updates: Vec<(vaelguard_core::Id, Vec<u8>)>,
    /// Updated `(folder_id, label_cipher)` pairs.
    pub folder_updates: Vec<(vaelguard_core::Id, Vec<u8>)>,
    /// Updated `(secret_id, metadata_cipher)` pairs.
    pub secret_meta_updates: Vec<(vaelguard_core::Id, Vec<u8>)>,
    /// Updated `(version_id, ciphertext)` pairs.
    pub version_updates: Vec<(vaelguard_core::Id, Vec<u8>)>,
    /// Updated `(attachment_id, meta_cipher, blob_cipher)` triples.
    pub attachment_updates: Vec<(vaelguard_core::Id, Vec<u8>, Vec<u8>)>,
}

/// Read all raw `vault_secret_versions` rows for `secret_id` (including revoked keys) strictly for
/// in-place `VG01` envelope re-sealing during `seal_plaintext_vgdb`.
///
/// # Errors
/// Returns [`StoreError::Store`] or [`StoreError::Corrupt`] on DB or row decode errors.
pub async fn list_raw_secret_versions_for_reseal(
    pool: &crate::ram_pool::VaultSqlitePool,
    tenant_id: vaelguard_core::Id,
    vault_id: vaelguard_core::Id,
    secret_id: vaelguard_core::Id,
) -> Result<Vec<vaelguard_core::VaultSecretVersion>, StoreError> {
    let mut session = pool
        .acquire_sqlite_async()
        .await
        .map_err(|_| StoreError::Store)?;
    let params = [
        vaelguard_store_dbapi::params::id(tenant_id),
        vaelguard_store_dbapi::params::id(vault_id),
        vaelguard_store_dbapi::params::id(secret_id),
    ];
    let rows = session
        .fetch_all_async(
            "SELECT * FROM vault_secret_versions WHERE tenant_id = ? AND vault_id = ? AND item_id = ? ORDER BY version_num ASC",
            QueryOptions::new()
                .bind_all(&params)
                .limit(RowLimit::new(4096, 64 * 1024 * 1024).map_err(map_db_error)?),
        )
        .await
        .map_err(map_db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(vaelguard_store_dbapi::rows::row_to_secret_version(row)?);
    }
    Ok(out)
}

/// Apply a [`FipsResealBatch`] atomically in a single `BEGIN IMMEDIATE` transaction.
///
/// # Errors
/// Returns [`StoreError::Store`] if acquiring a session, executing any update, or committing fails.
pub async fn apply_fips_reseal_batch(
    pool: &crate::ram_pool::VaultSqlitePool,
    batch: FipsResealBatch,
) -> Result<(), StoreError> {
    let mut session = pool
        .acquire_sqlite_async()
        .await
        .map_err(|_| StoreError::Store)?;
    let mut tx = session
        .begin_immediate_async()
        .await
        .map_err(|_| StoreError::Store)?;

    if let Some((sid, new_manifest, new_wrapped)) = batch.active_slot_seal {
        let params = [
            vaelguard_store_dbapi::params::bytes(&new_manifest),
            vaelguard_store_dbapi::params::bytes(&new_wrapped),
            vaelguard_store_dbapi::params::id(sid),
        ];
        tx.execute_async(
            "UPDATE vault_local_unlock_slot SET factor_manifest = ?, wrapped_local_mk = ? WHERE id = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(|_| StoreError::Store)?;
    }
    for (ks_id, wrapped) in batch.key_slot_updates {
        let params = [
            vaelguard_store_dbapi::params::bytes(&wrapped),
            vaelguard_store_dbapi::params::id(ks_id),
        ];
        tx.execute_async(
            "UPDATE vault_key_slot SET wrapped_dek = ? WHERE id = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(|_| StoreError::Store)?;
    }
    for (fid, label_cipher) in batch.folder_updates {
        let params = [
            vaelguard_store_dbapi::params::bytes(&label_cipher),
            vaelguard_store_dbapi::params::id(fid),
        ];
        tx.execute_async(
            "UPDATE vault_folder SET label_cipher = ? WHERE id = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(|_| StoreError::Store)?;
    }
    for (sid, meta_cipher) in batch.secret_meta_updates {
        let params = [
            vaelguard_store_dbapi::params::bytes(&meta_cipher),
            vaelguard_store_dbapi::params::id(sid),
        ];
        tx.execute_async(
            "UPDATE vault_secrets SET metadata_cipher = ? WHERE id = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(|_| StoreError::Store)?;
    }
    for (vid, ct) in batch.version_updates {
        let params = [
            vaelguard_store_dbapi::params::bytes(&ct),
            vaelguard_store_dbapi::params::id(vid),
        ];
        tx.execute_async(
            "UPDATE vault_secret_versions SET ciphertext = ? WHERE id = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(|_| StoreError::Store)?;
    }
    for (aid, meta_c, blob_c) in batch.attachment_updates {
        let params = [
            vaelguard_store_dbapi::params::bytes(&meta_c),
            vaelguard_store_dbapi::params::bytes(&blob_c),
            vaelguard_store_dbapi::params::id(aid),
        ];
        tx.execute_async(
            "UPDATE vault_secret_files SET meta_cipher = ?, blob_cipher = ? WHERE id = ?",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(|_| StoreError::Store)?;
    }

    tx.commit_async().await.map_err(|_| StoreError::Store)?;
    Ok(())
}

fn check_no_symlinks_on_existing(path: &Path) -> Result<(), StoreError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(StoreError::Invalid);
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(StoreError::Invalid);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(StoreError::Store),
        }
        cur = dir.parent();
    }
    Ok(())
}

fn ensure_dir_0700(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let uid = current_unix_uid().map_err(|_| StoreError::Store)?;
        match std::fs::symlink_metadata(dir) {
            Ok(_) => verify_unix_dir_owner_and_0700(dir, uid).map_err(|_| StoreError::Invalid),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|_| StoreError::Store)?;
                verify_unix_dir_owner_and_0700(dir, uid).map_err(|_| StoreError::Invalid)
            }
            Err(_) => Err(StoreError::Store),
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(StoreError::Invalid);
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir).map_err(|_| StoreError::Store)
            }
            Err(_) => Err(StoreError::Store),
        }
    }
}

fn create_dir_0700(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| StoreError::Store)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| StoreError::Store)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(dir).map_err(|_| StoreError::Store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configure_session_enables_recursive_triggers() {
        let provider =
            SqlitePoolProvider::connect(SqliteConfig::new(":memory:").max_connections(1))
                .await
                .expect("connect memory");
        let mut session = provider.acquire_async().await.expect("acquire");
        configure_session(&mut *session, false, false)
            .await
            .expect("configure session");
        let rt = session
            .fetch_scalar_async("PRAGMA recursive_triggers", QueryOptions::new())
            .await
            .expect("query pragma");
        assert_eq!(rt, Value::I64(1));
    }
}
