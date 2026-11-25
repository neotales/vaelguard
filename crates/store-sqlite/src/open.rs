//! Database opening, Unix permissions (`0700`/`0600`), symlink/URI rejection, PRAGMA verification,
//! migration execution, `vault_meta` checks, and crash-safe `VACUUM INTO` backups.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use neotales_dbapi::{
    DbError, ErrorKind, Pool as DbPool, QueryOptions, RowLimit, Session as DbSession, SqlitePool,
    Value,
};
#[cfg(feature = "sqlx-compat")]
use neotales_dbapi_sqlite::{SqliteConfig, SqliteDurability, SqlitePoolProvider};
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;
use vaelsguard_core::{Id, StoreError, StoreKind};

use crate::params::{id, map_db_error, text};
use crate::store_impl::SqliteVaultStore;

/// Embedded initial SQLite vault schema (`0001_vault.sql`).
pub const SCHEMA: &str = include_str!("../migrations/0001_vault.sql");
/// Highest `vault_meta.schema_version` supported by this binary.
pub const SUPPORTED_SCHEMA_VERSION: i64 = 1;

const MIGRATION_MODULE: &str = "vault";
const MIGRATION_FINGERPRINT: &str = "vaelsguard-vault/sqlite/v1";
const MIGRATION_LEDGER: &str = "vault_schema_history";
const MIGRATION_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Every database object owned by the `"vault"` migration ledger.
const MANAGED_OBJECTS: [&str; 90] = [
    // Tables (20)
    "vault_meta",
    "vault_encryption_policy",
    "vault_org_ca",
    "vault_org_ca_crl",
    "vault_principal_key",
    "vault",
    "vault_folder",
    "vault_key_slot",
    "vault_item",
    "vault_item_version",
    "vault_key_meta",
    "vault_cert_meta",
    "vault_login_index",
    "vault_item_link",
    "vault_grant",
    "vault_audit",
    "vault_change_log",
    "vault_sync_cursor",
    "vault_local_unlock_slot",
    "vault_sync_remote",
    // Indexes (36)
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
    "vault_key_slot_active_keyed_uniq",
    "vault_key_slot_active_unkeyed_uniq",
    "vault_key_slot_epoch_lookup",
    "vault_key_slot_principal_lookup",
    "vault_item_path_live",
    "vault_item_folder_live",
    "vault_item_dek_epoch",
    "vault_item_outer_dek_epoch",
    "vault_item_updated",
    "vault_item_version_history",
    "vault_item_version_dek_epoch",
    "vault_item_version_outer_dek_epoch",
    "vault_key_meta_fingerprint",
    "vault_cert_meta_fingerprint",
    "vault_cert_meta_expiry",
    "vault_login_index_lookup",
    "vault_login_index_dek_epoch",
    "vault_item_link_cert_one_key",
    "vault_item_link_target",
    "vault_grant_principal",
    "vault_grant_scope",
    "vault_audit_tenant_time",
    "vault_audit_vault_time",
    "vault_change_log_entity",
    "vault_local_unlock_slot_active",
    "vault_sync_remote_vault",
    // Triggers (34)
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
    "vault_key_slot_no_server_kek_in_e2ee_ins",
    "vault_key_slot_no_server_kek_in_e2ee_upd",
    "vault_key_slot_outer_layer_guard_ins",
    "vault_key_slot_outer_layer_guard_upd",
    "vault_key_slot_escrow_guard_upd",
    "vault_key_slot_escrow_guard_del",
    "vault_item_no_plaintext_title_in_e2ee_ins",
    "vault_item_no_plaintext_title_in_e2ee_upd",
    "vault_item_outer_layer_ins",
    "vault_item_outer_layer_upd",
    "vault_item_version_no_manifest_in_e2ee_ins",
    "vault_item_version_no_manifest_in_e2ee_upd",
    "vault_item_version_outer_layer_ins",
    "vault_item_version_outer_layer_upd",
    "vault_audit_no_update",
    "vault_audit_no_delete",
    "vault_local_unlock_slot_no_lockout_upd",
    "vault_local_unlock_slot_no_lockout_del",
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
    Migrations::new(vec![v1]).map_err(|_| neotales_migration_sqlite::Error::Configuration)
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

/// Apply or verify the vault migration using the default SQLx-backed pool provider.
///
/// # Errors
/// Returns [`OpenError::Migration`] on failure.
#[cfg(feature = "sqlx-compat")]
pub async fn migrate(provider: &SqlitePoolProvider) -> Result<(), OpenError> {
    migrate_with_pool(provider).await
}

/// Validate a SQLite filesystem path, rejecting empty paths and `file:` URIs.
///
/// Returns `Ok(true)` for disk-backed paths and `Ok(false)` for `:memory:`.
///
/// # Errors
/// Returns [`OpenError::InvalidPath`] for empty strings or `file:` URIs.
pub fn validate_sqlite_open_path(path: &Path) -> Result<bool, OpenError> {
    if path.as_os_str().is_empty() {
        return Err(OpenError::InvalidPath);
    }
    if path == Path::new(":memory:") {
        return Ok(false);
    }
    if path
        .to_str()
        .is_some_and(|raw| raw.len() >= 5 && raw[..5].eq_ignore_ascii_case("file:"))
    {
        return Err(OpenError::InvalidPath);
    }
    Ok(true)
}

#[cfg(unix)]
pub(crate) fn prepare_unix_sqlite_path(path: &Path) -> Result<(), OpenError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    if !validate_sqlite_open_path(path)? {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut missing = Vec::new();
        let mut cur = parent;
        while !cur.as_os_str().is_empty() {
            match std::fs::symlink_metadata(cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(OpenError::InvalidPath);
                    }
                    break;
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
        for dir in missing.into_iter().rev() {
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
            }
        }
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OpenError::InvalidPath);
            }
            // Tighten existing file permissions to 0o600 on Unix.
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_) => {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if std::fs::symlink_metadata(path)
                        .is_ok_and(|meta| meta.file_type().is_symlink())
                    {
                        return Err(OpenError::InvalidPath);
                    }
                }
                Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
            }
        }
        Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
    }
    Ok(())
}

/// Enforce mandatory session PRAGMAs (`foreign_keys`, `secure_delete`, `journal_mode`, `synchronous`,
/// `busy_timeout`) and assert active enforcement before returning a session.
pub(crate) async fn configure_session(
    session: &mut dyn DbSession,
    is_disk: bool,
) -> Result<(), DbError> {
    session
        .execute_async("PRAGMA foreign_keys = ON", QueryOptions::new())
        .await?;
    let fk = session
        .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new())
        .await?;
    if fk != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }

    let sd = session
        .fetch_scalar_async("PRAGMA secure_delete = ON", QueryOptions::new())
        .await?;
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
    }

    session
        .execute_async("PRAGMA busy_timeout = 5000", QueryOptions::new())
        .await?;
    Ok(())
}

pub(crate) async fn verify_and_init_vault_meta(
    pool: &dyn SqlitePool,
    requested_kind: StoreKind,
) -> Result<(), OpenError> {
    let mut session = pool
        .acquire_sqlite_async()
        .await
        .map_err(OpenError::Database)?;
    let mut tx = session
        .begin_immediate_async()
        .await
        .map_err(OpenError::Database)?;
    let row = tx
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
    }

    tx.commit_async().await.map_err(OpenError::Database)?;
    Ok(())
}

/// Open or create a SQLite vault store at `path` with default [`OpenOptions`].
///
/// # Errors
/// Returns [`OpenError`] on invalid/symlinked paths, permission errors, migration conflicts,
/// or schema mismatches.
#[cfg(feature = "sqlx-compat")]
pub async fn open(path: impl Into<PathBuf>) -> Result<SqliteVaultStore, OpenError> {
    open_with_options(path, OpenOptions::default()).await
}

/// Open or create a SQLite vault store at `path` with explicit [`OpenOptions`].
///
/// # Errors
/// Returns [`OpenError`] on invalid/symlinked paths, permission errors, migration conflicts,
/// `vault_meta` mode mismatches, or unsupported schema versions.
#[cfg(feature = "sqlx-compat")]
pub async fn open_with_options(
    path: impl Into<PathBuf>,
    options: OpenOptions,
) -> Result<SqliteVaultStore, OpenError> {
    let path = path.into();
    let is_disk = validate_sqlite_open_path(&path)?;
    #[cfg(unix)]
    prepare_unix_sqlite_path(&path)?;

    let mut cfg = SqliteConfig::new(&path)
        .max_connections(options.max_connections)
        .busy_timeout(options.busy_timeout);
    if is_disk {
        cfg = cfg.durability(SqliteDurability::Durable);
    }

    let provider = SqlitePoolProvider::connect(cfg)
        .await
        .map_err(OpenError::Database)?;
    {
        let mut session = provider
            .acquire_async()
            .await
            .map_err(OpenError::Database)?;
        configure_session(&mut *session, is_disk)
            .await
            .map_err(OpenError::Database)?;
    }
    migrate(&provider).await?;
    verify_and_init_vault_meta(&provider, options.store_kind).await?;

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
    {
        let mut session = pool.acquire_async().await.map_err(OpenError::Database)?;
        configure_session(&mut *session, is_disk)
            .await
            .map_err(OpenError::Database)?;
    }
    migrate_with_pool(&pool).await?;
    verify_and_init_vault_meta(&pool, options.store_kind).await?;
    Ok(SqliteVaultStore::with_options(
        pool,
        options.store_kind,
        is_disk,
        options.litestream_managed,
    ))
}

/// Perform a crash-safe SQLite backup via `VACUUM INTO` inside a `0o700` staging directory,
/// enforce `0o600` file permissions, verify `PRAGMA integrity_check`, and atomically rename
/// into `dest_path`.
#[cfg(feature = "sqlx-compat")]
pub(crate) async fn backup_sqlite_to(
    pool: &dyn SqlitePool,
    dest_path: &Path,
    is_disk: bool,
) -> Result<(), StoreError> {
    if !validate_sqlite_open_path(dest_path).map_err(|_| StoreError::Invalid)? {
        return Err(StoreError::Invalid);
    }
    check_no_symlinks_on_existing(dest_path)?;

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_dir_0700(parent)?;

    let staging_dir = parent.join(format!(".vaelsguard-backup-{}", Id::now_v7()));
    create_dir_0700(&staging_dir)?;
    let staging_file = staging_dir.join("backup.sqlite");

    let result = run_staged_backup(pool, &staging_file, dest_path, is_disk).await;
    let _ = std::fs::remove_dir_all(&staging_dir);
    result
}

#[cfg(feature = "sqlx-compat")]
async fn run_staged_backup(
    pool: &dyn SqlitePool,
    staging_file: &Path,
    dest_path: &Path,
    is_disk: bool,
) -> Result<(), StoreError> {
    let staging_str = staging_file.to_str().ok_or(StoreError::Invalid)?;
    if staging_str.contains('\0') {
        return Err(StoreError::Invalid);
    }

    let mut session = pool.acquire_sqlite_async().await.map_err(map_db_error)?;
    configure_session(&mut *session, is_disk)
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

    // Verify backup integrity on a fresh read-only/normal connection.
    let verify_provider =
        SqlitePoolProvider::connect(SqliteConfig::new(staging_file).max_connections(1))
            .await
            .map_err(map_db_error)?;
    {
        let mut check_sess = verify_provider
            .acquire_async()
            .await
            .map_err(map_db_error)?;
        let integrity = check_sess
            .fetch_scalar_async("PRAGMA integrity_check", QueryOptions::new())
            .await
            .map_err(map_db_error)?;
        match integrity {
            Value::Text(s) if s.eq_ignore_ascii_case("ok") => {}
            _ => return Err(StoreError::Corrupt),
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
    }
    drop(verify_provider);

    std::fs::rename(staging_file, dest_path).map_err(|_| StoreError::Store)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| StoreError::Store)?;
    }
    Ok(())
}

fn check_no_symlinks_on_existing(path: &Path) -> Result<(), StoreError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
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
                if meta.file_type().is_symlink() {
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
    if dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|_| StoreError::Store)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|_| StoreError::Store)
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

/// Unused helper import guard when `sqlx-compat` is disabled.
#[allow(dead_code)]
fn _unused_id(v: Id) -> neotales_dbapi::Parameter {
    id(v)
}
