//! SQLite adapter over `neotales-dbapi`. Each multi-row security transition is a database
//! transaction.
//!
//! The schema is net-new: `open` (with default `sqlx-compat`) connects and applies the migration through
//! `neotales-migration-sqlite`, and returns a store. An existing database that predates the
//! migration ledger is refused rather than adopted. Disable default features and use
//! [`migrate_with_pool`] and [`SqliteStore::new`] with a `neotales-dbapi::SqlitePool`
//! implementation to avoid the `SQLx` provider.

use neotales_dbapi::{
    DbError, DbType, ErrorKind, Parameter, Pool, QueryOptions, Row, Session as DbSession,
    SqlitePool, Transaction, TxOptions, Value,
};
#[cfg(feature = "sqlx-compat")]
use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;
use neotales_x_auth_core::{
    ApiKey, ApiKeyOwner, AuditEvent, AuthError, AuthStore, Id, Invitation, Membership,
    MembershipStatus, OneTime, PasskeyRecord, PasswordCredential, Purpose, SEEDED_ROLES,
    ServiceAccount, ServiceAccountStatus, Session, SignInTransition, Timestamp, User,
};

/// The initial auth schema definition (v1). Immutable once applied.
pub const SCHEMA: &str = include_str!("../migrations/0001_auth.sql");

/// Tenant-aligned RBAC, service-account, MFA challenge, and bootstrap hardening migration (v2).
pub const SCHEMA_V2: &str = include_str!("../migrations/0002_auth_rbac.sql");

/// Migration module name in the shared ledger.
const MIGRATION_MODULE: &str = "auth";
/// Binding fingerprint recorded with the applied migration.
const MIGRATION_FINGERPRINT: &str = "neotales-auth/sqlite/v1";
/// Main-database ledger table owned by this module.
const MIGRATION_LEDGER: &str = "auth_schema_history";
/// Busy-handler wait bound used by the migration backend for its exclusive transaction.
const MIGRATION_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Every application object the migration owns, so a pre-existing schema cannot be
/// mistaken for a fresh one. The ledger tables are deliberately absent: the backend
/// creates them before this list is checked.
const MANAGED_OBJECTS: [&str; 57] = [
    "auth_tenant",
    "auth_user",
    "auth_user_email_live",
    "auth_user_username_live",
    "auth_password",
    "auth_session",
    "auth_one_time",
    "auth_api_key",
    "auth_service_account",
    "auth_passkey",
    "auth_webauthn_challenge",
    "auth_mfa",
    "auth_recovery_code",
    "auth_permission",
    "auth_role",
    "auth_role_permission",
    "auth_membership",
    "auth_membership_role",
    "auth_invitation",
    "auth_invitation_role",
    "auth_audit",
    "auth_audit_no_update",
    "auth_audit_no_delete",
    "auth_group",
    "auth_group_member",
    "auth_social_state",
    "auth_social_identity",
    "auth_social_identity_user",
    "auth_user_tenant_id",
    "auth_role_tenant_id",
    "auth_permission_tenant_id",
    "auth_membership_tenant_user",
    "auth_membership_tenant_id",
    "auth_invitation_tenant_id",
    "auth_group_tenant_id",
    "auth_service_account_tenant_id",
    "auth_group_member_membership",
    "auth_membership_role_role",
    "auth_invitation_role_role",
    "auth_role_permission_perm",
    "auth_group_role",
    "auth_group_role_role",
    "auth_service_account_role",
    "auth_service_account_role_role",
    "auth_group_service_account",
    "auth_group_service_account_sa",
    "auth_mfa_challenge",
    "auth_mfa_challenge_user",
    "nav_system_bootstrap",
    "auth_session_user_live",
    "auth_webauthn_challenge_lookup",
    "auth_one_time_user_purpose",
    "auth_recovery_code_user",
    "auth_passkey_user",
    "auth_audit_tenant_created",
    "auth_audit_actor_created",
    "auth_api_key_owner",
];

/// Opening or migrating the database failed. No driver text or submitted value is retained.
#[derive(Debug)]
pub enum OpenError {
    /// The provider could not be opened or queried.
    Database(DbError),
    /// The migration ledger or schema definition was rejected.
    Migration(neotales_migration_sqlite::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "database error: {error}"),
            Self::Migration(error) => write!(formatter, "migration error: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

/// The ordered schema migration definitions (`v1` + `v2`).
fn migrations() -> Result<Migrations, neotales_migration_sqlite::Error> {
    let v1 = Migration::new(1, "auth_schema", SCHEMA, None)
        .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    let v2 = Migration::new(2, "auth_rbac", SCHEMA_V2, None)
        .map_err(|_| neotales_migration_sqlite::Error::Configuration)?;
    Migrations::new(vec![v1, v2]).map_err(|_| neotales_migration_sqlite::Error::Configuration)
}

/// Apply the schema to an already-connected provider.
///
/// A fresh database receives the single definition. A database whose ledger already records
/// it is left untouched. A database that has the tables but no matching ledger is refused,
/// because those objects are unowned.
///
/// # Errors
/// Returns [`OpenError::Migration`] for an unowned or corrupt history, or
/// [`OpenError::Database`] when the provider cannot be opened or queried.
#[cfg(feature = "sqlx-compat")]
pub async fn migrate(provider: &SqlitePoolProvider) -> Result<(), OpenError> {
    migrate_with_pool(provider).await
}

/// Apply or verify the schema through a SQLite pool.
///
/// The pool must enable foreign keys on every acquired connection and keep them
/// enabled. All connections must address the same database.
///
/// # Errors
/// Returns a sanitized migration error if the schema cannot be applied or verified.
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

#[cfg(feature = "sqlx-compat")]
fn validate_sqlite_open_path(path: &std::path::Path) -> Result<bool, OpenError> {
    if path.as_os_str().is_empty() {
        return Err(OpenError::Database(DbError::new(
            ErrorKind::InvalidArgument,
        )));
    }
    if path == std::path::Path::new(":memory:") {
        return Ok(false);
    }
    if path.to_str().is_some_and(|raw| {
        raw.get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:"))
    }) {
        return Err(OpenError::Database(DbError::new(
            ErrorKind::InvalidArgument,
        )));
    }
    Ok(true)
}

#[cfg(all(feature = "sqlx-compat", unix))]
fn prepare_unix_sqlite_path(path: &std::path::Path) -> Result<(), OpenError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    if !validate_sqlite_open_path(path)? {
        return Ok(());
    }
    let fs_path = path;
    if let Some(parent) = fs_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut missing = Vec::new();
        let mut cur = parent;
        while !cur.as_os_str().is_empty() {
            match std::fs::symlink_metadata(cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(OpenError::Database(DbError::new(
                            ErrorKind::InvalidArgument,
                        )));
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

    match std::fs::symlink_metadata(fs_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OpenError::Database(DbError::new(
                    ErrorKind::InvalidArgument,
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(fs_path)
            {
                Ok(_) => {
                    std::fs::set_permissions(fs_path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|_| OpenError::Database(DbError::new(ErrorKind::Connection)))?;
                }
                Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if std::fs::symlink_metadata(fs_path)
                        .is_ok_and(|meta| meta.file_type().is_symlink())
                    {
                        return Err(OpenError::Database(DbError::new(
                            ErrorKind::InvalidArgument,
                        )));
                    }
                }
                Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
            }
        }
        Err(_) => return Err(OpenError::Database(DbError::new(ErrorKind::Connection))),
    }
    Ok(())
}

async fn configure_session(session: &mut dyn DbSession) -> Result<(), DbError> {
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
    Ok(())
}

/// Open or create the database at `path` and apply the schema.
///
/// On Unix filesystems, newly created parent directories receive `0700` permissions, newly
/// created database files receive `0600` permissions, and symlinks are refused. Connection
/// opens enforce `PRAGMA foreign_keys = ON` and `PRAGMA secure_delete = ON`.
///
/// Uses the provider defaults: a five-second busy timeout and five pooled connections.
/// Overlapping calls are supported, but competing writers can exhaust that finite SQLite
/// lock wait and return [`AuthError::Store`]; the timeout is not FIFO writer admission.
/// Call [`migrate`] with a custom [`SqliteConfig`] provider first when a
/// different policy is needed, then pass the provider to [`SqliteStore::new`].
///
/// # Errors
/// Returns [`OpenError::Database`] when the file cannot be opened and
/// [`OpenError::Migration`] when the schema cannot be applied or is unowned.
#[cfg(feature = "sqlx-compat")]
pub async fn open(path: impl Into<std::path::PathBuf>) -> Result<SqliteStore, OpenError> {
    let path = path.into();
    let _is_disk = validate_sqlite_open_path(&path)?;
    #[cfg(unix)]
    prepare_unix_sqlite_path(&path)?;
    let provider = SqlitePoolProvider::connect(SqliteConfig::new(path))
        .await
        .map_err(OpenError::Database)?;
    {
        let mut session = provider
            .acquire_async()
            .await
            .map_err(OpenError::Database)?;
        configure_session(&mut *session)
            .await
            .map_err(OpenError::Database)?;
    }
    migrate(&provider).await?;
    Ok(SqliteStore { provider })
}

#[cfg(feature = "sqlx-compat")]
type DefaultProvider = SqlitePoolProvider;
#[cfg(not(feature = "sqlx-compat"))]
type DefaultProvider = ();

/// Cloneable store handle. Clones share the pool; dropping the final handle releases it.
/// For mutations, [`AuthError::Store`] can mean the write committed without
/// acknowledgement. Reconcile persisted state before retrying.
#[derive(Debug, Clone)]
pub struct SqliteStore<P = DefaultProvider> {
    provider: P,
}

impl<P: SqlitePool> SqliteStore<P> {
    /// Wrap an already-migrated provider satisfying [`migrate_with_pool`]'s connection requirements.
    #[must_use]
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// The provider this store queries through.
    #[must_use]
    pub fn provider(&self) -> &P {
        &self.provider
    }

    async fn acquire_configured(&self) -> Result<Box<dyn DbSession>, AuthError> {
        let mut session = self.provider.acquire_async().await.map_err(error)?;
        configure_session(&mut *session).await.map_err(error)?;
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_mfa_login_inner(
        &self,
        digest: &[u8],
        max_attempts: i32,
        attempt_reserved: bool,
        value: &Session,
        recovery_digest: Option<&[u8]>,
        totp_step: Option<i64>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        consume_mfa_login_tx(
            &mut *tx,
            digest,
            max_attempts,
            attempt_reserved,
            value,
            recovery_digest,
            totp_step,
            &now_time,
        )
        .await?;
        let parameters = [
            id(value.id),
            id(value.user_id),
            id(value.tenant_id),
            bytes(&value.token_digest),
            time(value.expires_at)?,
            now_time.clone(),
            now_time.clone(),
        ];
        tx.execute_async(
            "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        let parameters = [now_time.clone(), now_time, id(value.user_id)];
        tx.execute_async(
            "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    #[allow(clippy::too_many_arguments)]
    async fn assign_tenant_link(
        &self,
        verify_sql: &str,
        insert_sql: &str,
        tenant: Id,
        left: Id,
        right: Id,
        created_at: Option<Parameter>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let verify_params = [id(left), id(right), id(tenant)];
        let found = tx
            .fetch_first_async(verify_sql, QueryOptions::new().bind_all(&verify_params))
            .await
            .map_err(error)?;
        if found.is_none() {
            return Err(AuthError::Conflict);
        }
        let mut insert_params = vec![id(tenant), id(left), id(right)];
        if let Some(ts) = created_at {
            insert_params.push(ts);
        }
        tx.execute_async(insert_sql, QueryOptions::new().bind_all(&insert_params))
            .await
            .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }
}

fn error(error: DbError) -> AuthError {
    match error.kind() {
        ErrorKind::Constraint => AuthError::Conflict,
        ErrorKind::NoRows => AuthError::NotFound,
        _ => AuthError::Store,
    }
}

fn text(value: &str) -> Parameter {
    Parameter::new(DbType::Text, Value::Text(value.to_owned())).expect("matching text parameter")
}

fn optional_text(value: Option<&str>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("typed null"),
        text,
    )
}

fn bytes(value: &[u8]) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(value.to_vec())).expect("matching bytes parameter")
}

fn id(value: Id) -> Parameter {
    bytes(value.as_bytes())
}

fn optional_id(value: Option<Id>) -> Parameter {
    value.map_or_else(
        || Parameter::new(DbType::Bytes, Value::Null(DbType::Bytes)).expect("typed null"),
        id,
    )
}

fn integer(value: i64) -> Parameter {
    Parameter::new(DbType::I64, Value::I64(value)).expect("matching integer parameter")
}

// SQLite compares TEXT timestamps lexically. Always write nine fraction digits at UTC so
// `.5Z` does not sort before `Z`.
fn time(value: Timestamp) -> Result<Parameter, AuthError> {
    let format = time::macros::format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
    );
    let formatted = value
        .to_offset(time::UtcOffset::UTC)
        .format(&format)
        .map_err(|_| AuthError::Store)?;
    Ok(text(&formatted))
}

fn read_id(row: &Row, column: &str) -> Result<Id, AuthError> {
    let raw: Vec<u8> = row.read(column).map_err(error)?;
    Id::from_slice(&raw).map_err(|_| AuthError::Store)
}

fn read_time(row: &Row, column: &str) -> Result<Timestamp, AuthError> {
    let stored: String = row.read(column).map_err(error)?;
    Timestamp::parse(&stored, &time::format_description::well_known::Rfc3339)
        .map_err(|_| AuthError::Store)
}

fn read_optional_time(row: &Row, column: &str) -> Result<Option<Timestamp>, AuthError> {
    let stored: Option<String> = row.read(column).map_err(error)?;
    stored.map_or(Ok(None), |value| {
        Timestamp::parse(&value, &time::format_description::well_known::Rfc3339)
            .map(Some)
            .map_err(|_| AuthError::Store)
    })
}

fn session(row: &Row) -> Result<Session, AuthError> {
    Ok(Session {
        id: read_id(row, "id")?,
        user_id: read_id(row, "user_id")?,
        tenant_id: read_id(row, "tenant_id")?,
        token_digest: row.read("token_digest").map_err(error)?,
        expires_at: read_time(row, "expires_at")?,
    })
}

fn read_membership(row: &Row) -> Result<Membership, AuthError> {
    let status: String = row.read("status").map_err(error)?;
    Ok(Membership {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        user_id: read_id(row, "user_id")?,
        status: MembershipStatus::parse(&status)?,
    })
}

fn read_service_account(row: &Row) -> Result<ServiceAccount, AuthError> {
    let status: String = row.read("status").map_err(error)?;
    Ok(ServiceAccount {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        name: row.read("name").map_err(error)?,
        status: ServiceAccountStatus::parse(&status)?,
    })
}

/// Hash parameter profile, stored as JSON text.
fn profile(hash: &str) -> String {
    let phc_parameters = hash.split('$').nth(3).unwrap_or("");
    serde_json::json!({ "phc_parameters": phc_parameters }).to_string()
}

/// Append a mutation's audit row inside the transaction that writes the mutation, so
/// a failed insert rolls the mutation back instead of leaving it committed.
async fn audit_row(
    tx: &mut (dyn Transaction<'_> + '_),
    audit: Option<&AuditEvent>,
    now: Timestamp,
) -> Result<(), AuthError> {
    let Some(event) = audit else {
        return Ok(());
    };
    event.validate()?;
    let field = |name: &str| {
        event
            .fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let parameters = [
        id(event.id),
        optional_id(event.tenant_id),
        optional_id(event.actor_id),
        text(&event.action),
        optional_text(event.subject_kind.as_deref()),
        optional_id(event.subject_id),
        text(&event.outcome),
        optional_text(field("ip")),
        optional_text(field("user_agent")),
        time(now)?,
    ];
    let affected = tx
        .execute_async(
            "INSERT INTO auth_audit(id,tenant_id,actor_id,action,subject_kind,subject_id,outcome,ip,user_agent,created_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        // A duplicate audit id is a caller conflict, while any other write failure is a
        // storage failure. The row count tells them apart without relying on a
        // sanitized error category that also covers trigger aborts.
        .map_err(|_| AuthError::Store)?;
    if affected != 1 {
        return Err(AuthError::Conflict);
    }
    Ok(())
}

async fn backfill_user_tenant_and_audit(
    tx: &mut (dyn Transaction<'_> + '_),
    user: Id,
    audit: Option<AuditEvent>,
    now: Timestamp,
) -> Result<(), AuthError> {
    let Some(mut event) = audit else {
        return Ok(());
    };
    if event.tenant_id.is_none() {
        let row = tx
            .fetch_one_async(
                "SELECT tenant_id FROM auth_user WHERE id=?",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        event.tenant_id = Some(read_id(&row, "tenant_id")?);
    }
    audit_row(tx, Some(&event), now).await
}

#[allow(clippy::too_many_arguments)]
async fn consume_mfa_login_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    digest: &[u8],
    max_attempts: i32,
    attempt_reserved: bool,
    value: &Session,
    recovery_digest: Option<&[u8]>,
    totp_step: Option<i64>,
    now_time: &Parameter,
) -> Result<(), AuthError> {
    if totp_step.is_some() == recovery_digest.is_some() {
        return Err(AuthError::Invalid);
    }
    let parameters = [
        bytes(digest),
        id(value.user_id),
        id(value.tenant_id),
        now_time.clone(),
        integer(i64::from(max_attempts)),
    ];
    let select_sql = if attempt_reserved {
        "SELECT c.expected_password_hash FROM auth_mfa_challenge c JOIN auth_user u ON u.id=c.user_id AND u.tenant_id=c.tenant_id JOIN auth_tenant t ON t.id=u.tenant_id WHERE c.token_digest=? AND c.user_id=? AND c.tenant_id=? AND c.consumed_at IS NULL AND c.expires_at>? AND c.attempt_count>=1 AND c.attempt_count<=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.status='suspended')"
    } else {
        "SELECT c.expected_password_hash FROM auth_mfa_challenge c JOIN auth_user u ON u.id=c.user_id AND u.tenant_id=c.tenant_id JOIN auth_tenant t ON t.id=u.tenant_id WHERE c.token_digest=? AND c.user_id=? AND c.tenant_id=? AND c.consumed_at IS NULL AND c.expires_at>? AND c.attempt_count<? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.status='suspended')"
    };
    let challenge = tx
        .fetch_first_async(select_sql, QueryOptions::new().bind_all(&parameters))
        .await
        .map_err(error)?
        .ok_or(AuthError::Unauthorized)?;
    let expected_hash: Option<String> = challenge.read("expected_password_hash").map_err(error)?;
    if let Some(expected_hash) = expected_hash {
        // Recheck the password credential observed before password verification.
        let parameters = [id(value.user_id), text(&expected_hash), now_time.clone()];
        let count = tx
            .execute_async(
                "UPDATE auth_password SET row_version=row_version+1 WHERE user_id=? AND password_hash=? AND (locked_until IS NULL OR locked_until<=?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Unauthorized);
        }
    }
    if let Some(step) = totp_step {
        let parameters = [integer(step), id(value.user_id), integer(step)];
        let n = tx
            .execute_async(
                "UPDATE auth_mfa SET last_used_totp_step=? WHERE user_id=? AND enabled_at IS NOT NULL AND (last_used_totp_step IS NULL OR last_used_totp_step<?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Unauthorized);
        }
    }
    if let Some(code) = recovery_digest {
        let parameters = [now_time.clone(), id(value.user_id), bytes(code)];
        let n = tx
            .execute_async(
                "UPDATE auth_recovery_code SET consumed_at=? WHERE user_id=? AND code_digest=? AND consumed_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Unauthorized);
        }
    }
    let parameters = [
        now_time.clone(),
        bytes(digest),
        id(value.user_id),
        id(value.tenant_id),
        now_time.clone(),
        integer(i64::from(max_attempts)),
    ];
    let update_sql = if attempt_reserved {
        "UPDATE auth_mfa_challenge SET consumed_at=? WHERE token_digest=? AND user_id=? AND tenant_id=? AND consumed_at IS NULL AND expires_at>? AND attempt_count>=1 AND attempt_count<=?"
    } else {
        "UPDATE auth_mfa_challenge SET consumed_at=? WHERE token_digest=? AND user_id=? AND tenant_id=? AND consumed_at IS NULL AND expires_at>? AND attempt_count<?"
    };
    let n = tx
        .execute_async(update_sql, QueryOptions::new().bind_all(&parameters))
        .await
        .map_err(error)?;
    if n != 1 {
        return Err(AuthError::Unauthorized);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn finish_passwordless_sign_in(
    tx: &mut (dyn Transaction<'_> + '_),
    user: Id,
    tenant: Id,
    session_id: Id,
    session_digest: &[u8],
    expires_at: Timestamp,
    mfa_challenge: Option<(&[u8], Timestamp)>,
    audit: Option<AuditEvent>,
    now: Timestamp,
) -> Result<bool, AuthError> {
    let now_time = time(now)?;
    let has_mfa = tx
        .fetch_first_async(
            "SELECT 1 AS enabled FROM auth_mfa WHERE user_id=? AND enabled_at IS NOT NULL",
            QueryOptions::new().bind(id(user)),
        )
        .await
        .map_err(error)?
        .is_some();
    if has_mfa {
        let Some((challenge_digest, challenge_expires)) = mfa_challenge else {
            return Err(AuthError::Unauthorized);
        };
        let parameters = [
            id(Id::now_v7()),
            id(user),
            id(tenant),
            bytes(challenge_digest),
            time(challenge_expires)?,
            now_time,
        ];
        tx.execute_async(
            "INSERT INTO auth_mfa_challenge(id,user_id,tenant_id,token_digest,expected_password_hash,attempt_count,expires_at,consumed_at,created_at) VALUES(?,?,?,?,NULL,0,?,NULL,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        return Ok(true);
    }
    let parameters = [
        id(session_id),
        id(user),
        id(tenant),
        bytes(session_digest),
        time(expires_at)?,
        now_time.clone(),
        now_time.clone(),
    ];
    tx.execute_async(
        "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .map_err(error)?;
    let parameters = [now_time.clone(), now_time, id(user)];
    tx.execute_async(
        "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
        QueryOptions::new().bind_all(&parameters),
    )
    .await
    .map_err(error)?;
    if let Some(mut event) = audit {
        event.tenant_id = Some(event.tenant_id.unwrap_or(tenant));
        event.actor_id = Some(event.actor_id.unwrap_or(user));
        audit_row(tx, Some(&event), now).await?;
    }
    Ok(false)
}

fn validate_api_key_fields(key: &ApiKey, now: Timestamp) -> Result<String, AuthError> {
    if key.expires_at <= now {
        return Err(AuthError::Invalid);
    }
    let trimmed = key.name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(AuthError::Invalid);
    }
    if key.scopes.len() > 64 {
        return Err(AuthError::Invalid);
    }
    for scope in &key.scopes {
        if scope.is_empty()
            || scope.len() > 128
            || scope
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(AuthError::Invalid);
        }
    }
    Ok(trimmed.to_owned())
}

fn read_api_key_row(row: &Row) -> Result<ApiKey, AuthError> {
    let user_id: Option<Vec<u8>> = row.read("user_id").map_err(error)?;
    let sa_id: Option<Vec<u8>> = row.read("service_account_id").map_err(error)?;
    let owner = match (user_id, sa_id) {
        (Some(raw), None) => ApiKeyOwner::User(Id::from_slice(&raw).map_err(|_| AuthError::Store)?),
        (None, Some(raw)) => {
            ApiKeyOwner::ServiceAccount(Id::from_slice(&raw).map_err(|_| AuthError::Store)?)
        }
        _ => return Err(AuthError::Store),
    };
    let scopes: String = row.read("scopes").map_err(error)?;
    let scopes = serde_json::from_str(&scopes).map_err(|_| AuthError::Store)?;
    Ok(ApiKey {
        id: read_id(row, "id")?,
        tenant_id: read_id(row, "tenant_id")?,
        owner,
        name: row.read("name").map_err(error)?,
        prefix: row.read("prefix").map_err(error)?,
        secret_digest: row.read("secret_digest").map_err(error)?,
        scopes,
        expires_at: read_time(row, "expires_at")?,
        last_used_at: read_optional_time(row, "last_used_at")?,
    })
}

#[async_trait::async_trait]
impl<P: SqlitePool> AuthStore for SqliteStore<P> {
    async fn mfa_pending_user(
        &self,
        digest: &[u8],
        max_attempts: i32,
        now: Timestamp,
    ) -> Result<Id, AuthError> {
        let parameters = [bytes(digest), time(now)?, integer(i64::from(max_attempts))];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_first_async(
                "SELECT user_id FROM auth_mfa_challenge WHERE token_digest=? AND consumed_at IS NULL AND expires_at>? AND attempt_count<?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Unauthorized)?;
        read_id(&row, "user_id")
    }

    async fn save_passkey_ceremony(
        &self,
        user: Id,
        kind: &str,
        challenge: &[u8],
        ceremony: &str,
        expires: Timestamp,
    ) -> Result<(), AuthError> {
        let parameters = [
            id(Id::now_v7()),
            id(user),
            text(kind),
            bytes(challenge),
            time(expires)?,
            text(ceremony),
        ];
        let mut connection = self.acquire_configured().await?;
        connection
            .execute_async(
                "INSERT INTO auth_webauthn_challenge(id,user_id,kind,challenge,expires_at,ceremony) VALUES(?,?,?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn load_passkey_ceremony(
        &self,
        kind: &str,
        challenge: &[u8],
        now: Timestamp,
    ) -> Result<(Id, String), AuthError> {
        let parameters = [text(kind), bytes(challenge), time(now)?];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_first_async(
                "SELECT user_id, ceremony FROM auth_webauthn_challenge WHERE kind=? AND challenge=? AND ceremony IS NOT NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(|failure| match failure.kind() {
                ErrorKind::NoRows => AuthError::Unauthorized,
                _ => error(failure),
            })?
            .ok_or(AuthError::Unauthorized)?;
        let user = read_id(&row, "user_id")?;
        let ceremony: String = row.read("ceremony").map_err(error)?;
        Ok((user, ceremony))
    }

    async fn complete_passkey_registration(
        &self,
        user: Id,
        kind: &str,
        challenge: &[u8],
        passkey: &PasskeyRecord,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [text(kind), bytes(challenge), id(user), now_time.clone()];
        let n = tx
            .execute_async(
                "DELETE FROM auth_webauthn_challenge WHERE kind=? AND challenge=? AND user_id=? AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Unauthorized);
        }
        let parameters = [
            id(Id::now_v7()),
            id(user),
            bytes(&passkey.credential_id),
            bytes(&passkey.public_key),
            integer(passkey.sign_count),
            now_time,
        ];
        tx.execute_async(
            "INSERT INTO auth_passkey(id,user_id,credential_id,public_key,sign_count,transports,backed_up,created_at) VALUES(?,?,?,?,?,'[]',0,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        backfill_user_tenant_and_audit(&mut *tx, user, audit, now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn list_passkeys(&self, user: Id) -> Result<Vec<PasskeyRecord>, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let rows = connection
            .fetch_all_async(
                "SELECT credential_id, public_key, sign_count FROM auth_passkey WHERE user_id=? ORDER BY created_at",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        rows.iter()
            .map(|row| {
                Ok(PasskeyRecord {
                    credential_id: row.read("credential_id").map_err(error)?,
                    public_key: row.read("public_key").map_err(error)?,
                    sign_count: row.read("sign_count").map_err(error)?,
                })
            })
            .collect()
    }

    async fn complete_passkey_login(
        &self,
        kind: &str,
        challenge: &[u8],
        session: &Session,
        passkey: &PasskeyRecord,
        mfa_challenge: Option<(&[u8], Timestamp)>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<SignInTransition, AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [text(kind), bytes(challenge), id(session.user_id), now_time];
        let n = tx
            .execute_async(
                "DELETE FROM auth_webauthn_challenge WHERE kind=? AND challenge=? AND user_id=? AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Unauthorized);
        }
        let parameters = [
            bytes(&passkey.public_key),
            integer(passkey.sign_count),
            bytes(&passkey.credential_id),
            id(session.user_id),
        ];
        let updated = tx
            .execute_async(
                "UPDATE auth_passkey SET public_key=?, sign_count=? WHERE credential_id=? AND user_id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if updated != 1 {
            return Err(AuthError::Unauthorized);
        }
        let parameters = [id(session.user_id), id(session.tenant_id)];
        let live = tx
            .fetch_one_async(
                "SELECT count(*) AS live FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.status='suspended')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .read::<i64>("live")
            .map_err(error)?;
        if live != 1 {
            return Err(AuthError::Unauthorized);
        }
        let mfa_enabled = finish_passwordless_sign_in(
            &mut *tx,
            session.user_id,
            session.tenant_id,
            session.id,
            &session.token_digest,
            session.expires_at,
            mfa_challenge,
            audit,
            now,
        )
        .await?;
        tx.commit_async().await.map_err(error)?;
        if mfa_enabled {
            Ok(SignInTransition::MfaPending {
                user_id: session.user_id,
                tenant_id: session.tenant_id,
            })
        } else {
            Ok(SignInTransition::Session(session.clone()))
        }
    }

    async fn user_tenant(&self, user: Id) -> Result<Id, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT tenant_id FROM auth_user WHERE id=? AND deleted_at IS NULL",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        read_id(&row, "tenant_id")
    }

    async fn create_mfa_pending(
        &self,
        digest: &[u8],
        user: Id,
        tenant: Id,
        expected_hash: Option<&str>,
        expires: Timestamp,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let parameters = [
            id(Id::now_v7()),
            id(user),
            id(tenant),
            bytes(digest),
            optional_text(expected_hash),
            time(expires)?,
            time(now)?,
        ];
        let mut connection = self.acquire_configured().await?;
        connection
            .execute_async(
                "INSERT INTO auth_mfa_challenge(id,user_id,tenant_id,token_digest,expected_password_hash,attempt_count,expires_at,consumed_at,created_at) VALUES(?,?,?,?,?,0,?,NULL,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(())
    }

    async fn reserve_mfa_attempt(
        &self,
        digest: &[u8],
        max_attempts: i32,
        now: Timestamp,
    ) -> Result<Id, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let parameters = [bytes(digest), time(now)?, integer(i64::from(max_attempts))];
        let row = connection
            .fetch_first_async(
                "UPDATE auth_mfa_challenge SET attempt_count=attempt_count+1 WHERE token_digest=? AND consumed_at IS NULL AND expires_at>? AND attempt_count<? RETURNING user_id",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Unauthorized)?;
        read_id(&row, "user_id")
    }

    async fn record_mfa_failure(
        &self,
        digest: &[u8],
        limit: i32,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [bytes(digest), time(now)?, integer(i64::from(limit))];
        tx.execute_async(
            "UPDATE auth_mfa_challenge SET attempt_count=attempt_count+1 WHERE token_digest=? AND consumed_at IS NULL AND expires_at>? AND attempt_count<?",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn complete_mfa_login(
        &self,
        digest: &[u8],
        max_attempts: i32,
        value: &Session,
        recovery_digest: Option<&[u8]>,
        totp_step: Option<i64>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.finish_mfa_login_inner(
            digest,
            max_attempts,
            false,
            value,
            recovery_digest,
            totp_step,
            audit,
            now,
        )
        .await
    }

    async fn complete_reserved_mfa_login(
        &self,
        digest: &[u8],
        max_attempts: i32,
        value: &Session,
        recovery_digest: Option<&[u8]>,
        totp_step: Option<i64>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.finish_mfa_login_inner(
            digest,
            max_attempts,
            true,
            value,
            recovery_digest,
            totp_step,
            audit,
            now,
        )
        .await
    }

    async fn save_mfa(
        &self,
        user: Id,
        secret_crypt: &[u8],
        key_id: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(user), bytes(secret_crypt), text(key_id)];
        let count = tx
            .execute_async(
                "INSERT INTO auth_mfa(user_id,totp_secret_crypt,key_id,enabled_at,last_used_totp_step) VALUES(?,?,?,NULL,NULL) ON CONFLICT(user_id) DO UPDATE SET totp_secret_crypt=excluded.totp_secret_crypt,key_id=excluded.key_id,last_used_totp_step=NULL WHERE auth_mfa.enabled_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Conflict);
        }
        backfill_user_tenant_and_audit(&mut *tx, user, audit, now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn load_mfa(&self, user: Id) -> Result<neotales_x_auth_core::MfaFactor, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT totp_secret_crypt,key_id,enabled_at FROM auth_mfa WHERE user_id=?",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        Ok(neotales_x_auth_core::MfaFactor {
            secret_crypt: row.read("totp_secret_crypt").map_err(error)?,
            key_id: row.read("key_id").map_err(error)?,
            enabled_at: read_optional_time(&row, "enabled_at")?,
        })
    }

    async fn enable_mfa(
        &self,
        user: Id,
        secret_crypt: &[u8],
        totp_step: i64,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if now <= Timestamp::UNIX_EPOCH {
            return Err(AuthError::Invalid);
        }
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            time(now)?,
            integer(totp_step),
            id(user),
            bytes(secret_crypt),
        ];
        let n = tx
            .execute_async(
                "UPDATE auth_mfa SET enabled_at=?,last_used_totp_step=? WHERE user_id=? AND totp_secret_crypt=? AND enabled_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Conflict);
        }
        backfill_user_tenant_and_audit(&mut *tx, user, audit, now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn insert_recovery_code(
        &self,
        id_value: Id,
        user: Id,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let parameters = [id(id_value), id(user), bytes(digest)];
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        tx.execute_async(
            "INSERT INTO auth_recovery_code(id,user_id,code_digest) VALUES(?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        backfill_user_tenant_and_audit(&mut *tx, user, audit, now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn consume_recovery_code(
        &self,
        user: Id,
        digest: &[u8],
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let parameters = [time(now)?, id(user), bytes(digest)];
        let mut connection = self.acquire_configured().await?;
        let n = connection
            .execute_async(
                "UPDATE auth_recovery_code SET consumed_at=? WHERE user_id=? AND code_digest=? AND consumed_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if n != 1 {
            return Err(AuthError::Unauthorized);
        }
        Ok(())
    }

    async fn create_tenant(&self, tenant: Id, name: &str, now: Timestamp) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(tenant), text(name), now_time.clone(), now_time];
        tx.execute_async(
            "INSERT INTO auth_tenant(id,name,status,created_at,updated_at) VALUES(?,?,'active',?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        for role in SEEDED_ROLES {
            let parameters = [id(Id::now_v7()), id(tenant), text(role)];
            tx.execute_async(
                "INSERT INTO auth_role(id,tenant_id,name) VALUES(?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        }
        tx.commit_async().await.map_err(error)
    }

    async fn create_user(
        &self,
        user: &User,
        hash: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        if !hash.starts_with("$argon2id$") {
            return Err(AuthError::Conflict);
        }
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            id(user.id),
            id(user.tenant_id),
            text(&user.email),
            now_time.clone(),
            now_time.clone(),
        ];
        tx.execute_async(
            "INSERT INTO auth_user(id,tenant_id,email,status,created_at,updated_at) VALUES(?,?,?,'active',?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        let parameters = [id(user.id), text(hash), text(&profile(hash)), now_time];
        tx.execute_async(
            "INSERT INTO auth_password(user_id,password_hash,algorithm,parameters,password_changed_at) VALUES(?,?,'argon2id',?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn find_user(&self, tenant: Id, email: &str) -> Result<User, AuthError> {
        let parameters = [id(tenant), text(email)];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT u.id,u.tenant_id,u.email FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.tenant_id=? AND u.email=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active'",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(User {
            id: read_id(&row, "id")?,
            tenant_id: read_id(&row, "tenant_id")?,
            email: row.read("email").map_err(error)?,
        })
    }

    async fn password(&self, user: Id) -> Result<PasswordCredential, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT password_hash,failed_attempts,locked_until FROM auth_password WHERE user_id=?",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        Ok(PasswordCredential {
            password_hash: row.read("password_hash").map_err(error)?,
            failed_attempts: row.read("failed_attempts").map_err(error)?,
            locked_until: read_optional_time(&row, "locked_until")?,
        })
    }

    async fn record_failure(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
        until: Timestamp,
        limit: i32,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            now_time.clone(),
            now_time.clone(),
            integer(i64::from(limit)),
            time(until)?,
            id(user),
            now_time,
        ];
        tx.execute_async(
            "UPDATE auth_password SET failed_attempts=CASE WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1 ELSE failed_attempts+1 END, locked_until=CASE WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1 ELSE failed_attempts+1 END)>=? THEN ? ELSE NULL END, row_version=row_version+1 WHERE user_id=? AND (locked_until IS NULL OR locked_until<=?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn complete_login(
        &self,
        value: &Session,
        expected_hash: &str,
        replacement: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        if !replacement
            .unwrap_or(expected_hash)
            .starts_with("$argon2id$")
        {
            return Err(AuthError::Conflict);
        }
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            optional_text(replacement),
            optional_text(replacement.map(profile).as_deref()),
            id(value.user_id),
            text(expected_hash),
            now_time.clone(),
            id(value.user_id),
            id(value.tenant_id),
        ];
        let count = tx
            .execute_async(
                "UPDATE auth_password SET password_hash=COALESCE(?,password_hash),parameters=COALESCE(?,parameters),algorithm='argon2id',failed_attempts=0,locked_until=NULL,row_version=row_version+1 WHERE user_id=? AND password_hash=? AND (locked_until IS NULL OR locked_until<=?) AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.status='suspended'))",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Unauthorized);
        }
        let parameters = [
            id(value.id),
            id(value.user_id),
            id(value.tenant_id),
            bytes(&value.token_digest),
            time(value.expires_at)?,
            now_time.clone(),
            now_time.clone(),
        ];
        tx.execute_async(
            "INSERT INTO auth_session(id,user_id,tenant_id,token_digest,expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        let parameters = [now_time.clone(), now_time, id(value.user_id)];
        tx.execute_async(
            "UPDATE auth_user SET last_login_at=?,updated_at=?,row_version=row_version+1 WHERE id=?",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn find_session(&self, digest: &[u8], now: Timestamp) -> Result<Session, AuthError> {
        let parameters = [bytes(digest), time(now)?];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT s.* FROM auth_session s JOIN auth_user u ON u.id=s.user_id AND u.tenant_id=s.tenant_id JOIN auth_tenant t ON t.id=s.tenant_id WHERE s.token_digest=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=s.tenant_id AND m.user_id=s.user_id AND m.status='suspended')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        session(&row)
    }

    async fn extend_session(
        &self,
        digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            time(expires_at)?,
            now_time.clone(),
            bytes(digest),
            now_time.clone(),
        ];
        let count = tx
            .execute_async(
                "UPDATE auth_session SET expires_at=?,last_seen_at=? WHERE token_digest=? AND revoked_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_session.user_id AND u.tenant_id=auth_session.tenant_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=auth_session.tenant_id AND m.user_id=auth_session.user_id AND m.status='suspended'))",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn revoke_session(
        &self,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [now_time, bytes(digest)];
        tx.execute_async(
            "UPDATE auth_session SET revoked_at=? WHERE token_digest=? AND revoked_at IS NULL",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn list_sessions(&self, user: Id, now: Timestamp) -> Result<Vec<Session>, AuthError> {
        let parameters = [id(user), time(now)?];
        let mut connection = self.acquire_configured().await?;
        let rows = connection
            .fetch_all_async(
                "SELECT id,user_id,tenant_id,token_digest,expires_at FROM auth_session WHERE user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY created_at DESC,id DESC",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        rows.iter().map(session).collect()
    }

    async fn revoke_session_by_id(
        &self,
        user: Id,
        session_id: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [now_time.clone(), id(session_id), id(user), now_time];
        let count = tx
            .execute_async(
                "UPDATE auth_session SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn revoke_sessions(
        &self,
        user: Id,
        keep: Option<Id>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        if let Some(keep) = keep {
            let parameters = [now_time.clone(), id(user), now_time.clone(), id(keep)];
            tx.execute_async(
                "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND expires_at>? AND id<>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        } else {
            let parameters = [now_time.clone(), id(user), now_time];
            tx.execute_async(
                "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn change_password(
        &self,
        user: Id,
        keep: Id,
        expected_hash: &str,
        hash: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if !hash.starts_with("$argon2id$") {
            return Err(AuthError::Conflict);
        }
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            text(hash),
            text(&profile(hash)),
            now_time.clone(),
            id(user),
            text(expected_hash),
            id(user),
        ];
        let count = tx
            .execute_async(
                "UPDATE auth_password SET password_hash=?,algorithm='argon2id',parameters=?,failed_attempts=0,locked_until=NULL,password_changed_at=?,row_version=row_version+1 WHERE user_id=? AND password_hash=? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Unauthorized);
        }
        let parameters = [now_time.clone(), id(user), now_time.clone(), id(keep)];
        tx.execute_async(
            "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND expires_at>? AND id<>?",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        let parameters = [now_time.clone(), id(user)];
        tx.execute_async(
            "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='email_otp' AND consumed_at IS NULL",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn change_email(
        &self,
        user: Id,
        tenant: Id,
        email: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [text(email), now_time, id(user), id(tenant)];
        let count = tx
            .execute_async(
                "UPDATE auth_user SET email=?,email_verified_at=NULL,updated_at=?,row_version=row_version+1 WHERE id=? AND tenant_id=? AND deleted_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn delete_user(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [now_time.clone(), now_time.clone(), id(user)];
        let count = tx
            .execute_async(
                "UPDATE auth_user SET deleted_at=?,updated_at=?,row_version=row_version+1 WHERE id=? AND deleted_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        let parameters = [now_time.clone(), id(user)];
        tx.execute_async(
            "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn create_one_time(
        &self,
        proof: &OneTime,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            id(proof.id),
            id(proof.user_id),
            text(proof.purpose.as_str()),
            bytes(&proof.token_digest),
            time(proof.expires_at)?,
            now_time,
        ];
        tx.execute_async(
            "INSERT INTO auth_one_time(id,user_id,purpose,token_digest,expires_at,created_at) VALUES(?,?,?,?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn consume_one_time(
        &self,
        purpose: Purpose,
        digest: &[u8],
        hash: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Id, AuthError> {
        let now_time = time(now)?;
        if (purpose == Purpose::ResetPassword) != hash.is_some()
            || hash.is_some_and(|value| !value.starts_with("$argon2id$"))
        {
            return Err(AuthError::Conflict);
        }
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            now_time.clone(),
            text(purpose.as_str()),
            bytes(digest),
            now_time.clone(),
        ];
        let row = tx
            .fetch_first_async(
                "UPDATE auth_one_time SET consumed_at=?,attempt_count=attempt_count+1 WHERE purpose=? AND token_digest=? AND consumed_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_one_time.user_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active') RETURNING user_id",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Unauthorized)?;
        let user = read_id(&row, "user_id")?;
        match purpose {
            Purpose::ResetPassword => {
                let Some(hash) = hash else {
                    return Err(AuthError::Conflict);
                };
                let parameters = [text(hash), text(&profile(hash)), now_time.clone(), id(user)];
                tx.execute_async(
                    "UPDATE auth_password SET password_hash=?,algorithm='argon2id',parameters=?,failed_attempts=0,locked_until=NULL,password_changed_at=?,row_version=row_version+1 WHERE user_id=?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
                let parameters = [now_time.clone(), id(user)];
                tx.execute_async(
                    "UPDATE auth_session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
                let parameters = [now_time.clone(), id(user)];
                tx.execute_async(
                    "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='reset_password' AND consumed_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
                let parameters = [now_time.clone(), id(user)];
                tx.execute_async(
                    "UPDATE auth_one_time SET consumed_at=? WHERE user_id=? AND purpose='email_otp' AND consumed_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            }
            Purpose::VerifyEmail => {
                let parameters = [now_time.clone(), now_time.clone(), id(user)];
                tx.execute_async(
                    "UPDATE auth_user SET email_verified_at=?,status='active',updated_at=?,row_version=row_version+1 WHERE id=?",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            }
            Purpose::EmailOtp => {}
        }
        if let Some(mut event) = audit {
            event.actor_id = Some(event.actor_id.unwrap_or(user));
            if event.subject_kind.is_none() {
                event.subject_kind = Some("user".to_owned());
                event.subject_id = Some(user);
            }
            backfill_user_tenant_and_audit(&mut *tx, user, Some(event), now).await?;
        }
        tx.commit_async().await.map_err(error)?;
        Ok(user)
    }

    async fn complete_email_sign_in(
        &self,
        digest: &[u8],
        session_id: Id,
        session_digest: &[u8],
        expires_at: Timestamp,
        mfa_challenge: Option<(&[u8], Timestamp)>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<SignInTransition, AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [now_time.clone(), bytes(digest), now_time.clone()];
        let row = tx
            .fetch_first_async(
                "UPDATE auth_one_time SET consumed_at=?,attempt_count=attempt_count+1 WHERE purpose='email_otp' AND token_digest=? AND consumed_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=auth_one_time.user_id AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.status='suspended')) RETURNING user_id",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Unauthorized)?;
        let user = read_id(&row, "user_id")?;
        let tenant_row = tx
            .fetch_one_async(
                "SELECT tenant_id FROM auth_user WHERE id=?",
                QueryOptions::new().bind(id(user)),
            )
            .await
            .map_err(error)?;
        let tenant = read_id(&tenant_row, "tenant_id")?;
        let mfa_enabled = finish_passwordless_sign_in(
            &mut *tx,
            user,
            tenant,
            session_id,
            session_digest,
            expires_at,
            mfa_challenge,
            audit,
            now,
        )
        .await?;
        tx.commit_async().await.map_err(error)?;
        if mfa_enabled {
            Ok(SignInTransition::MfaPending {
                user_id: user,
                tenant_id: tenant,
            })
        } else {
            Ok(SignInTransition::Session(Session {
                id: session_id,
                user_id: user,
                tenant_id: tenant,
                token_digest: session_digest.to_vec(),
                expires_at,
            }))
        }
    }

    #[cfg(feature = "social")]
    async fn create_social_state(
        &self,
        digest: &[u8],
        tenant: Id,
        provider: &str,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let parameters = [
            id(Id::now_v7()),
            id(tenant),
            text(provider),
            bytes(digest),
            time(expires_at)?,
            time(now)?,
            id(tenant),
        ];
        let mut connection = self.acquire_configured().await?;
        let count = connection
            .execute_async(
                "INSERT INTO auth_social_state(id,tenant_id,provider,token_digest,expires_at,created_at) SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_tenant WHERE id=? AND status='active')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    #[cfg(feature = "social")]
    async fn check_social_state(
        &self,
        digest: &[u8],
        tenant: Id,
        provider: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let parameters = [bytes(digest), id(tenant), text(provider), time(now)?];
        let mut connection = self.acquire_configured().await?;
        let found = connection
            .fetch_first_async(
                "SELECT 1 AS found FROM auth_social_state WHERE token_digest=? AND tenant_id=? AND provider=? AND consumed_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        found.map(|_| ()).ok_or(AuthError::Unauthorized)
    }

    #[cfg(feature = "social")]
    // One transaction owns the state spend, the account/identity creation, and the
    // session/MFA-challenge insert; they cannot be split without breaking that atomicity.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn complete_social_sign_in(
        &self,
        state_digest: &[u8],
        tenant: Id,
        provider: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
        session_id: Id,
        session_digest: &[u8],
        expires_at: Timestamp,
        mfa_challenge: Option<(&[u8], Timestamp)>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<SignInTransition, AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            now_time.clone(),
            bytes(state_digest),
            id(tenant),
            text(provider),
            now_time.clone(),
        ];
        let spent = tx
            .execute_async(
                "UPDATE auth_social_state SET consumed_at=? WHERE token_digest=? AND tenant_id=? AND provider=? AND consumed_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if spent != 1 {
            return Err(AuthError::Unauthorized);
        }
        let parameters = [text(provider), text(subject), id(tenant)];
        let existing = tx
            .fetch_first_async(
                "SELECT i.user_id, (u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.status='suspended')) AS allowed FROM auth_social_identity i JOIN auth_user u ON u.id=i.user_id JOIN auth_tenant t ON t.id=u.tenant_id WHERE i.provider=? AND i.subject=? AND u.tenant_id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        let user = if let Some(row) = existing {
            let allowed: i64 = row.read("allowed").map_err(error)?;
            if allowed != 1 {
                return Err(AuthError::Unauthorized);
            }
            read_id(&row, "user_id")?
        } else {
            let parameters = [id(tenant), text(email)];
            let taken = tx
                .fetch_first_async(
                    "SELECT id FROM auth_user WHERE tenant_id=? AND email=? AND deleted_at IS NULL",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if taken.is_some() {
                return Err(AuthError::Conflict);
            }
            if !email_verified {
                return Err(AuthError::Unauthorized);
            }
            let user = Id::now_v7();
            let verified_at = now_time.clone();
            let parameters = [
                id(user),
                id(tenant),
                text(email),
                verified_at,
                now_time.clone(),
                now_time.clone(),
            ];
            tx.execute_async(
                "INSERT INTO auth_user(id,tenant_id,email,status,email_verified_at,created_at,updated_at) VALUES(?,?,?,'active',?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            let parameters = [text(provider), text(subject), id(user), now_time.clone()];
            tx.execute_async(
                "INSERT INTO auth_social_identity(provider,subject,user_id,created_at) VALUES(?,?,?,?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            user
        };
        let mfa_enabled = finish_passwordless_sign_in(
            &mut *tx,
            user,
            tenant,
            session_id,
            session_digest,
            expires_at,
            mfa_challenge,
            audit,
            now,
        )
        .await?;
        tx.commit_async().await.map_err(error)?;
        if mfa_enabled {
            Ok(SignInTransition::MfaPending {
                user_id: user,
                tenant_id: tenant,
            })
        } else {
            Ok(SignInTransition::Session(Session {
                id: session_id,
                user_id: user,
                tenant_id: tenant,
                token_digest: session_digest.to_vec(),
                expires_at,
            }))
        }
    }

    async fn create_api_key(
        &self,
        key: &ApiKey,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let name = validate_api_key_fields(key, now)?;
        let now_time = time(now)?;
        let scopes = serde_json::to_string(&key.scopes).map_err(|_| AuthError::Store)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let (owner_id, sql) = match key.owner {
            ApiKeyOwner::User(user_id) => (
                user_id,
                "INSERT INTO auth_api_key(id,tenant_id,user_id,service_account_id,name,prefix,secret_digest,scopes,expires_at,created_at) SELECT ?,?,?,NULL,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND u.status='active' AND t.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.status='suspended'))",
            ),
            ApiKeyOwner::ServiceAccount(service_account_id) => (
                service_account_id,
                "INSERT INTO auth_api_key(id,tenant_id,user_id,service_account_id,name,prefix,secret_digest,scopes,expires_at,created_at) SELECT ?,?,NULL,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_service_account sa JOIN auth_tenant t ON t.id=sa.tenant_id WHERE sa.id=? AND sa.tenant_id=? AND sa.status='active' AND t.status='active')",
            ),
        };
        let parameters = [
            id(key.id),
            id(key.tenant_id),
            id(owner_id),
            text(&name),
            text(&key.prefix),
            bytes(&key.secret_digest),
            text(&scopes),
            time(key.expires_at)?,
            now_time,
            id(owner_id),
            id(key.tenant_id),
        ];
        let count = tx
            .execute_async(sql, QueryOptions::new().bind_all(&parameters))
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Conflict);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn find_api_key(
        &self,
        digest: &[u8],
        prefix: &str,
        now: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        let parameters = [bytes(digest), text(prefix), time(now)?];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT k.id,k.tenant_id,k.user_id,k.service_account_id,k.name,k.prefix,k.secret_digest,k.scopes,k.expires_at,k.last_used_at FROM auth_api_key k JOIN auth_tenant t ON t.id=k.tenant_id LEFT JOIN auth_user u ON u.id=k.user_id AND u.tenant_id=k.tenant_id LEFT JOIN auth_service_account sa ON sa.id=k.service_account_id AND sa.tenant_id=k.tenant_id WHERE k.secret_digest=? AND k.prefix=? AND k.revoked_at IS NULL AND k.expires_at IS NOT NULL AND k.expires_at>? AND t.status='active' AND ((k.user_id IS NOT NULL AND k.service_account_id IS NULL AND u.deleted_at IS NULL AND u.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=k.tenant_id AND m.user_id=k.user_id AND m.status='suspended')) OR (k.service_account_id IS NOT NULL AND k.user_id IS NULL AND sa.status='active'))",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        read_api_key_row(&row)
    }

    async fn find_api_key_in_tenant(
        &self,
        tenant: Id,
        digest: &[u8],
        prefix: &str,
        now: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        let parameters = [id(tenant), bytes(digest), text(prefix), time(now)?];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT k.id,k.tenant_id,k.user_id,k.service_account_id,k.name,k.prefix,k.secret_digest,k.scopes,k.expires_at,k.last_used_at FROM auth_api_key k JOIN auth_tenant t ON t.id=k.tenant_id LEFT JOIN auth_user u ON u.id=k.user_id AND u.tenant_id=k.tenant_id LEFT JOIN auth_service_account sa ON sa.id=k.service_account_id AND sa.tenant_id=k.tenant_id WHERE k.tenant_id=? AND k.secret_digest=? AND k.prefix=? AND k.revoked_at IS NULL AND k.expires_at IS NOT NULL AND k.expires_at>? AND t.status='active' AND ((k.user_id IS NOT NULL AND k.service_account_id IS NULL AND u.deleted_at IS NULL AND u.status='active' AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=k.tenant_id AND m.user_id=k.user_id AND m.status='suspended')) OR (k.service_account_id IS NOT NULL AND k.user_id IS NULL AND sa.status='active'))",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        read_api_key_row(&row)
    }

    async fn revoke_api_key(
        &self,
        user: Id,
        key: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [now_time.clone(), id(key), id(user), now_time];
        let count = tx
            .execute_async(
                "UPDATE auth_api_key SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn revoke_service_account_api_key(
        &self,
        tenant: Id,
        service_account: Id,
        key: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            now_time.clone(),
            id(key),
            id(tenant),
            id(service_account),
            now_time,
        ];
        let count = tx
            .execute_async(
                "UPDATE auth_api_key SET revoked_at=? WHERE id=? AND tenant_id=? AND service_account_id=? AND revoked_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn record_api_key_use(&self, key: Id, now: Timestamp) -> Result<(), AuthError> {
        let parameters = [time(now)?, id(key)];
        let mut connection = self.acquire_configured().await?;
        let count = connection
            .execute_async(
                "UPDATE auth_api_key SET last_used_at=? WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn record_api_key_use_in_tenant(
        &self,
        tenant: Id,
        key: Id,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let parameters = [now_time.clone(), id(key), id(tenant), now_time];
        let mut connection = self.acquire_configured().await?;
        let count = connection
            .execute_async(
                "UPDATE auth_api_key SET last_used_at=? WHERE id=? AND tenant_id=? AND revoked_at IS NULL AND expires_at>?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn insert_audit(&self, event: &AuditEvent, now: Timestamp) -> Result<(), AuthError> {
        event.validate()?;
        let field = |name: &str| {
            event
                .fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let parameters = [
            id(event.id),
            optional_id(event.tenant_id),
            optional_id(event.actor_id),
            text(&event.action),
            optional_text(event.subject_kind.as_deref()),
            optional_id(event.subject_id),
            text(&event.outcome),
            optional_text(field("ip")),
            optional_text(field("user_agent")),
            time(now)?,
        ];
        let mut connection = self.acquire_configured().await?;
        let affected = connection
            .execute_async(
                "INSERT INTO auth_audit(id,tenant_id,actor_id,action,subject_kind,subject_id,outcome,ip,user_agent,created_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(|_| AuthError::Store)?;
        if affected != 1 {
            return Err(AuthError::Conflict);
        }
        Ok(())
    }

    async fn suspend_tenant(&self, tenant: Id, now: Timestamp) -> Result<(), AuthError> {
        let parameters = [time(now)?, id(tenant)];
        let mut connection = self.acquire_configured().await?;
        let count = connection
            .execute_async(
                "UPDATE auth_tenant SET status='suspended',updated_at=?,row_version=row_version+1 WHERE id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn create_membership(
        &self,
        membership: &Membership,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            id(membership.id),
            id(membership.tenant_id),
            id(membership.user_id),
            text(membership.status.as_str()),
            id(membership.user_id),
            id(membership.tenant_id),
            id(membership.tenant_id),
            id(membership.user_id),
        ];
        let count = tx
            .execute_async(
                "INSERT INTO auth_membership(id,tenant_id,user_id,status) SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_user u JOIN auth_tenant t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=? AND u.deleted_at IS NULL AND t.status='active') AND NOT EXISTS(SELECT 1 FROM auth_membership m WHERE m.tenant_id=? AND m.user_id=?)",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Conflict);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn find_membership(&self, tenant: Id, user: Id) -> Result<Membership, AuthError> {
        let parameters = [id(tenant), id(user)];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT id,tenant_id,user_id,status FROM auth_membership WHERE tenant_id=? AND user_id=? LIMIT 1",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        read_membership(&row)
    }

    async fn set_membership_status(
        &self,
        membership: Id,
        status: MembershipStatus,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [text(status.as_str()), id(membership)];
        let row = tx
            .fetch_first_async(
                "UPDATE auth_membership SET status=? WHERE id=? RETURNING id,tenant_id,user_id,status",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::NotFound)?;
        let updated = read_membership(&row)?;
        if let Some(mut event) = audit {
            event.tenant_id = Some(event.tenant_id.unwrap_or(updated.tenant_id));
            audit_row(&mut *tx, Some(&event), now).await?;
        }
        tx.commit_async().await.map_err(error)?;
        Ok(updated)
    }

    async fn create_permission(
        &self,
        id_value: Id,
        tenant: Id,
        name: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(id_value), id(tenant), text(name)];
        tx.execute_async(
            "INSERT INTO auth_permission(id,tenant_id,name) VALUES(?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn create_role(
        &self,
        id_value: Id,
        tenant: Id,
        name: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(id_value), id(tenant), text(name)];
        tx.execute_async(
            "INSERT INTO auth_role(id,tenant_id,name) VALUES(?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn assign_role_permission(
        &self,
        tenant: Id,
        role: Id,
        permission: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.assign_tenant_link(
            "SELECT 1 AS found FROM auth_role r JOIN auth_permission p ON p.tenant_id=r.tenant_id WHERE r.id=? AND p.id=? AND r.tenant_id=?",
            "INSERT INTO auth_role_permission(tenant_id,role_id,permission_id) VALUES(?,?,?) ON CONFLICT(role_id,permission_id) DO NOTHING",
            tenant,
            role,
            permission,
            None,
            audit,
            now,
        )
        .await
    }

    async fn create_group(
        &self,
        group: Id,
        tenant: Id,
        name: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(group), id(tenant), text(name), time(now)?];
        tx.execute_async(
            "INSERT INTO auth_group(id,tenant_id,name,created_at) VALUES(?,?,?,?)",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn add_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(group), id(tenant)];
        let group_tenant = tx
            .fetch_first_async(
                "SELECT tenant_id FROM auth_group WHERE id=? AND tenant_id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::NotFound)?;
        let group_tenant = read_id(&group_tenant, "tenant_id")?;
        let member_tenant = tx
            .fetch_first_async(
                "SELECT tenant_id FROM auth_membership WHERE id=?",
                QueryOptions::new().bind(id(membership)),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::NotFound)?;
        let member_tenant = read_id(&member_tenant, "tenant_id")?;
        if group_tenant != member_tenant {
            return Err(AuthError::Conflict);
        }
        let parameters = [id(tenant), id(group), id(membership)];
        tx.execute_async(
            "INSERT INTO auth_group_member(tenant_id,group_id,membership_id) VALUES(?,?,?) ON CONFLICT(group_id,membership_id) DO NOTHING",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn remove_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(tenant), id(group), id(membership)];
        let count = tx
            .execute_async(
                "DELETE FROM auth_group_member WHERE tenant_id=? AND group_id=? AND membership_id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::NotFound);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn assign_group_role(
        &self,
        tenant: Id,
        group: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.assign_tenant_link(
            "SELECT 1 AS found FROM auth_group g JOIN auth_role r ON r.tenant_id=g.tenant_id WHERE g.id=? AND r.id=? AND g.tenant_id=?",
            "INSERT INTO auth_group_role(tenant_id,group_id,role_id,created_at) VALUES(?,?,?,?) ON CONFLICT(group_id,role_id) DO NOTHING",
            tenant,
            group,
            role,
            Some(time(now)?),
            audit,
            now,
        )
        .await
    }

    async fn assign_role(
        &self,
        membership: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [id(membership), id(role)];
        let row = tx
            .fetch_first_async(
                "SELECT m.id,m.tenant_id,m.user_id,m.status FROM auth_membership m JOIN auth_role r ON r.tenant_id=m.tenant_id WHERE m.id=? AND r.id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Conflict)?;
        let updated = read_membership(&row)?;
        let parameters = [id(updated.tenant_id), id(membership), id(role)];
        tx.execute_async(
            "INSERT INTO auth_membership_role(tenant_id,membership_id,role_id) VALUES(?,?,?) ON CONFLICT(membership_id,role_id) DO NOTHING",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        if let Some(mut event) = audit {
            event.tenant_id = Some(event.tenant_id.unwrap_or(updated.tenant_id));
            audit_row(&mut *tx, Some(&event), now).await?;
        }
        tx.commit_async().await.map_err(error)?;
        Ok(updated)
    }

    async fn create_service_account(
        &self,
        account: &ServiceAccount,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            id(account.id),
            id(account.tenant_id),
            text(&account.name),
            text(account.status.as_str()),
            now_time.clone(),
            now_time,
            id(account.tenant_id),
        ];
        let count = tx
            .execute_async(
                "INSERT INTO auth_service_account(id,tenant_id,name,status,created_at,updated_at) SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_tenant WHERE id=? AND status='active')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Conflict);
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn find_service_account(
        &self,
        tenant: Id,
        id_value: Id,
    ) -> Result<ServiceAccount, AuthError> {
        let parameters = [id(tenant), id(id_value)];
        let mut connection = self.acquire_configured().await?;
        let row = connection
            .fetch_one_async(
                "SELECT id,tenant_id,name,status FROM auth_service_account WHERE tenant_id=? AND id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        read_service_account(&row)
    }

    async fn set_service_account_status(
        &self,
        tenant: Id,
        id_value: Id,
        status: ServiceAccountStatus,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<ServiceAccount, AuthError> {
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [text(status.as_str()), time(now)?, id(tenant), id(id_value)];
        let row = tx
            .fetch_first_async(
                "UPDATE auth_service_account SET status=?,updated_at=? WHERE tenant_id=? AND id=? RETURNING id,tenant_id,name,status",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::NotFound)?;
        let updated = read_service_account(&row)?;
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)?;
        Ok(updated)
    }

    async fn assign_service_account_role(
        &self,
        tenant: Id,
        service_account: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.assign_tenant_link(
            "SELECT 1 AS found FROM auth_service_account sa JOIN auth_role r ON r.tenant_id=sa.tenant_id WHERE sa.id=? AND r.id=? AND sa.tenant_id=?",
            "INSERT INTO auth_service_account_role(tenant_id,service_account_id,role_id,created_at) VALUES(?,?,?,?) ON CONFLICT(service_account_id,role_id) DO NOTHING",
            tenant,
            service_account,
            role,
            Some(time(now)?),
            audit,
            now,
        )
        .await
    }

    async fn add_group_service_account(
        &self,
        tenant: Id,
        group: Id,
        service_account: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.assign_tenant_link(
            "SELECT 1 AS found FROM auth_group g JOIN auth_service_account sa ON sa.tenant_id=g.tenant_id WHERE g.id=? AND sa.id=? AND g.tenant_id=?",
            "INSERT INTO auth_group_service_account(tenant_id,group_id,service_account_id,created_at) VALUES(?,?,?,?) ON CONFLICT(group_id,service_account_id) DO NOTHING",
            tenant,
            group,
            service_account,
            Some(time(now)?),
            audit,
            now,
        )
        .await
    }

    async fn user_roles(&self, tenant: Id, user: Id) -> Result<Vec<String>, AuthError> {
        let parameters = [id(tenant), id(tenant), id(user)];
        let mut connection = self.acquire_configured().await?;
        let rows = connection
            .fetch_all_async(
                "SELECT DISTINCT r.name FROM auth_role r WHERE r.tenant_id=? AND EXISTS(SELECT 1 FROM auth_membership m JOIN auth_user u ON u.id=m.user_id AND u.tenant_id=m.tenant_id JOIN auth_tenant t ON t.id=m.tenant_id WHERE m.tenant_id=? AND m.user_id=? AND m.status='active' AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND (EXISTS(SELECT 1 FROM auth_membership_role mr WHERE mr.tenant_id=m.tenant_id AND mr.membership_id=m.id AND mr.role_id=r.id) OR EXISTS(SELECT 1 FROM auth_group_member gm JOIN auth_group_role gr ON gr.tenant_id=gm.tenant_id AND gr.group_id=gm.group_id WHERE gm.tenant_id=m.tenant_id AND gm.membership_id=m.id AND gr.role_id=r.id))) ORDER BY r.name ASC",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| row.read("name").map_err(error))
            .collect()
    }

    async fn user_permissions(&self, tenant: Id, user: Id) -> Result<Vec<String>, AuthError> {
        let parameters = [id(tenant), id(user)];
        let mut connection = self.acquire_configured().await?;
        let rows = connection
            .fetch_all_async(
                "SELECT DISTINCT p.name FROM auth_permission p JOIN auth_role_permission rp ON rp.tenant_id=p.tenant_id AND rp.permission_id=p.id JOIN auth_membership m ON m.tenant_id=p.tenant_id JOIN auth_user u ON u.id=m.user_id AND u.tenant_id=m.tenant_id JOIN auth_tenant t ON t.id=m.tenant_id WHERE m.tenant_id=? AND m.user_id=? AND m.status='active' AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND (EXISTS(SELECT 1 FROM auth_membership_role mr WHERE mr.tenant_id=m.tenant_id AND mr.membership_id=m.id AND mr.role_id=rp.role_id) OR EXISTS(SELECT 1 FROM auth_group_member gm JOIN auth_group_role gr ON gr.tenant_id=gm.tenant_id AND gr.group_id=gm.group_id WHERE gm.tenant_id=m.tenant_id AND gm.membership_id=m.id AND gr.role_id=rp.role_id)) ORDER BY p.name ASC",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| row.read("name").map_err(error))
            .collect()
    }

    async fn has_role(&self, tenant: Id, user: Id, role: &str) -> Result<bool, AuthError> {
        let parameters = [id(tenant), id(user), text(role)];
        let mut connection = self.acquire_configured().await?;
        let found = connection
            .fetch_first_async(
                "SELECT 1 AS found FROM auth_role r JOIN auth_membership m ON m.tenant_id=r.tenant_id JOIN auth_user u ON u.id=m.user_id AND u.tenant_id=m.tenant_id JOIN auth_tenant t ON t.id=m.tenant_id WHERE m.tenant_id=? AND m.user_id=? AND r.name=? AND m.status='active' AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND (EXISTS(SELECT 1 FROM auth_membership_role mr WHERE mr.tenant_id=m.tenant_id AND mr.membership_id=m.id AND mr.role_id=r.id) OR EXISTS(SELECT 1 FROM auth_group_member gm JOIN auth_group_role gr ON gr.tenant_id=gm.tenant_id AND gr.group_id=gm.group_id WHERE gm.tenant_id=m.tenant_id AND gm.membership_id=m.id AND gr.role_id=r.id))",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(found.is_some())
    }

    async fn has_permission(
        &self,
        tenant: Id,
        user: Id,
        permission: &str,
    ) -> Result<bool, AuthError> {
        let parameters = [id(tenant), id(user), text(permission)];
        let mut connection = self.acquire_configured().await?;
        let found = connection
            .fetch_first_async(
                "SELECT 1 AS found FROM auth_permission p JOIN auth_role_permission rp ON rp.tenant_id=p.tenant_id AND rp.permission_id=p.id JOIN auth_membership m ON m.tenant_id=p.tenant_id JOIN auth_user u ON u.id=m.user_id AND u.tenant_id=m.tenant_id JOIN auth_tenant t ON t.id=m.tenant_id WHERE m.tenant_id=? AND m.user_id=? AND p.name=? AND m.status='active' AND u.deleted_at IS NULL AND u.status IN ('active','pending') AND t.status='active' AND (EXISTS(SELECT 1 FROM auth_membership_role mr WHERE mr.tenant_id=m.tenant_id AND mr.membership_id=m.id AND mr.role_id=rp.role_id) OR EXISTS(SELECT 1 FROM auth_group_member gm JOIN auth_group_role gr ON gr.tenant_id=gm.tenant_id AND gr.group_id=gm.group_id WHERE gm.tenant_id=m.tenant_id AND gm.membership_id=m.id AND gr.role_id=rp.role_id))",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        Ok(found.is_some())
    }

    async fn service_account_permissions(
        &self,
        tenant: Id,
        service_account: Id,
    ) -> Result<Vec<String>, AuthError> {
        let parameters = [id(tenant), id(service_account)];
        let mut connection = self.acquire_configured().await?;
        let rows = connection
            .fetch_all_async(
                "SELECT DISTINCT p.name FROM auth_permission p JOIN auth_role_permission rp ON rp.tenant_id=p.tenant_id AND rp.permission_id=p.id JOIN auth_service_account sa ON sa.tenant_id=p.tenant_id JOIN auth_tenant t ON t.id=sa.tenant_id WHERE sa.tenant_id=? AND sa.id=? AND sa.status='active' AND t.status='active' AND (EXISTS(SELECT 1 FROM auth_service_account_role sar WHERE sar.tenant_id=sa.tenant_id AND sar.service_account_id=sa.id AND sar.role_id=rp.role_id) OR EXISTS(SELECT 1 FROM auth_group_service_account gsa JOIN auth_group_role gr ON gr.tenant_id=gsa.tenant_id AND gr.group_id=gsa.group_id WHERE gsa.tenant_id=sa.tenant_id AND gsa.service_account_id=sa.id AND gr.role_id=rp.role_id)) ORDER BY p.name ASC",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        rows.into_iter()
            .map(|row| row.read("name").map_err(error))
            .collect()
    }

    async fn create_invitation(
        &self,
        invitation: &Invitation,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if invitation.expires_at <= now {
            return Err(AuthError::Invalid);
        }
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [
            id(invitation.id),
            id(invitation.tenant_id),
            text(&invitation.email),
            bytes(&invitation.token_digest),
            time(invitation.expires_at)?,
            id(invitation.tenant_id),
        ];
        let count = tx
            .execute_async(
                "INSERT INTO auth_invitation(id,tenant_id,email,token_digest,expires_at) SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM auth_tenant WHERE id=? AND status='active')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        if count != 1 {
            return Err(AuthError::Conflict);
        }
        for role in &invitation.role_ids {
            let parameters = [
                id(invitation.tenant_id),
                id(invitation.id),
                id(*role),
                id(*role),
                id(invitation.tenant_id),
            ];
            let count = tx
                .execute_async(
                    "INSERT INTO auth_invitation_role(tenant_id,invitation_id,role_id) SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM auth_role WHERE id=? AND tenant_id=?)",
                    QueryOptions::new().bind_all(&parameters),
                )
                .await
                .map_err(error)?;
            if count != 1 {
                return Err(AuthError::Conflict);
            }
        }
        audit_row(&mut *tx, audit.as_ref(), now).await?;
        tx.commit_async().await.map_err(error)
    }

    async fn accept_invitation(
        &self,
        membership_id: Id,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        let now_time = time(now)?;
        let mut connection = self.acquire_configured().await?;
        let mut tx = connection
            .begin_async(TxOptions::default())
            .await
            .map_err(error)?;
        let parameters = [now_time.clone(), bytes(digest), now_time.clone()];
        let row = tx
            .fetch_first_async(
                "UPDATE auth_invitation SET accepted_at=? WHERE token_digest=? AND accepted_at IS NULL AND expires_at>? AND EXISTS(SELECT 1 FROM auth_tenant t WHERE t.id=auth_invitation.tenant_id AND t.status='active') RETURNING id,tenant_id,email",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::Unauthorized)?;
        let invitation = read_id(&row, "id")?;
        let tenant = read_id(&row, "tenant_id")?;
        let email: String = row.read("email").map_err(error)?;
        let parameters = [id(tenant), text(&email)];
        let user = tx
            .fetch_first_async(
                "SELECT id FROM auth_user WHERE tenant_id=? AND email=? AND deleted_at IS NULL",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?
            .ok_or(AuthError::NotFound)?;
        let user = read_id(&user, "id")?;
        let parameters = [id(tenant), id(user)];
        let existing = tx
            .fetch_first_async(
                "SELECT id,status FROM auth_membership WHERE tenant_id=? AND user_id=?",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
        let membership = if let Some(row) = existing {
            let status: String = row.read("status").map_err(error)?;
            if MembershipStatus::parse(&status)? == MembershipStatus::Suspended {
                return Err(AuthError::Unauthorized);
            }
            let existing_id = read_id(&row, "id")?;
            tx.execute_async(
                "UPDATE auth_membership SET status='active' WHERE id=?",
                QueryOptions::new().bind(id(existing_id)),
            )
            .await
            .map_err(error)?;
            existing_id
        } else {
            let parameters = [id(membership_id), id(tenant), id(user)];
            tx.execute_async(
                "INSERT INTO auth_membership(id,tenant_id,user_id,status) VALUES(?,?,?,'active')",
                QueryOptions::new().bind_all(&parameters),
            )
            .await
            .map_err(error)?;
            membership_id
        };
        let parameters = [id(tenant), id(membership), id(tenant), id(invitation)];
        tx.execute_async(
            "INSERT INTO auth_membership_role(tenant_id,membership_id,role_id) SELECT ?,?,role_id FROM auth_invitation_role WHERE tenant_id=? AND invitation_id=? ON CONFLICT(membership_id,role_id) DO NOTHING",
            QueryOptions::new().bind_all(&parameters),
        )
        .await
        .map_err(error)?;
        if let Some(mut event) = audit {
            event.tenant_id = Some(event.tenant_id.unwrap_or(tenant));
            event.actor_id = Some(event.actor_id.unwrap_or(user));
            if event.subject_kind.is_none() {
                event.subject_kind = Some("membership".to_owned());
                event.subject_id = Some(membership);
            }
            audit_row(&mut *tx, Some(&event), now).await?;
        }
        tx.commit_async().await.map_err(error)?;
        Ok(Membership {
            id: membership,
            tenant_id: tenant,
            user_id: user,
            status: MembershipStatus::Active,
        })
    }
}

#[cfg(test)]
mod outcome_tests {
    use super::{AuthError, DbError, ErrorKind, error};

    #[test]
    fn unknown_write_and_commit_are_store_not_proof_of_rollback() {
        for kind in [
            ErrorKind::WriteOutcomeUnknown,
            ErrorKind::CommitOutcomeUnknown,
        ] {
            assert_eq!(error(DbError::new(kind)), AuthError::Store);
        }
    }
}

// These identifiers predate the package rename and are stored or authenticated.
#[cfg(test)]
mod persisted_identity_tests {
    #[test]
    fn identifiers_remain_compatible() {
        assert_eq!(super::MIGRATION_MODULE, "auth");
        assert_eq!(super::MIGRATION_FINGERPRINT, "neotales-auth/sqlite/v1");
    }
}
