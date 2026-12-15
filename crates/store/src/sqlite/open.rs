//! Database opening, Unix permissions (`0700`/`0600`), symlink/URI rejection, PRAGMA
//! verification, Mark 2 migration execution, `vault_meta` schema-family/format checks,
//! built-in template seeding, local singleton bootstrap, and crash-safe `VACUUM INTO` backups.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::params::{id, map_db_error, opt_id, opt_text, opt_ts_p, text, ts_p, u64_p};
use crate::rows::row_to_audit;
use crate::{SCHEMA_FAMILY, SqlDialect, StoreFormat, migrations_store_format};
use neotales_dbapi::query::prelude::{Query, Select};
use neotales_dbapi::{
    Capabilities, DbError, DbFuture, Dialect, ErrorKind, ImmediateTransaction, Pool as DbPool,
    PoolDefaults, QueryOptions, Reader, RowLimit, Session as DbSession, SqlitePool,
    Transaction as DbTransaction, TxOptions, Value,
};
use neotales_dbapi_sqlite::{SqliteConfig, SqliteDurability, SqlitePoolProvider};
use vaelguard_core::{Id, StoreError, Vault, VaultKeyEpoch, VaultKeySlot, VaultScope};

pub use crate::sqlite::migrations::SUPPORTED_SCHEMA_VERSION;
use crate::sqlite::store_impl::SqliteVaultStore;

/// Render the Mark 2 SQLite vault schema (tables + indexes + `vault_meta` seed) for `format`.
///
/// Returns `None` only if the fail-closed renderer returns `None` (never panics).
#[must_use]
pub fn render_sqlite_schema(format: StoreFormat) -> Option<String> {
    vaelguard_migrations::drivers::sqlite::render_sqlite_schema(crate::migrations_store_format(
        format,
    ))
}

impl From<crate::sqlite::migrations::SqliteMigrationError> for OpenError {
    fn from(error: crate::sqlite::migrations::SqliteMigrationError) -> Self {
        match error {
            crate::sqlite::migrations::SqliteMigrationError::Migration(error) => {
                Self::Migration(error)
            }
        }
    }
}

/// Apply or verify the Mark 2 vault schema on the default SQLite pool.
///
/// # Errors
/// Returns [`OpenError::Migration`] on migration or ledger failure.
pub async fn migrate(provider: &SqlitePoolProvider, format: StoreFormat) -> Result<(), OpenError> {
    migrate_with_pool(provider, format).await
}

/// Apply or verify the Mark 2 vault schema on an existing SQLite pool.
///
/// The pool is wrapped in a statement-splitting adapter so schema DDL executes as
/// single statements on the same connection/transaction. This is required on
/// `SqliteDurability::Durable` pools: the upstream durable trusted-script
/// screener (`neotales-dbapi-sqlite` 0.1.2 `check_durable_script`) rejects any
/// script containing the substring `attach`, which false-positives on the
/// Mark 2 `vault_attachment` / `vault_attachment_blob` tables and surfaces as
/// `OpenError::Migration(Database)`. Decomposition keeps `PRAGMA
/// foreign_keys = ON`, WAL, and `synchronous = FULL` fully in force (the
/// Durable pool still enforces them per connection); genuine leading-token
/// `ATTACH`/`DETACH`/`PRAGMA` script statements remain rejected.
///
/// # Errors
/// Returns [`OpenError::Migration`] on migration or ledger failure.
pub async fn migrate_with_pool(
    provider: &dyn SqlitePool,
    format: StoreFormat,
) -> Result<(), OpenError> {
    precheck_existing_vault_meta(provider, format).await?;
    let wrapped = ScriptSplittingPool { inner: provider };
    vaelguard_migrations::drivers::sqlite::migrate_with_pool(
        &wrapped,
        migrations_store_format(format),
    )
    .await
    .map_err(Into::into)
}

/// Probe an existing `vault_meta` row *before* migration so cross-format opens
/// fail with [`OpenError::StoreModeMismatch`] and pre-Mark-2 databases fail
/// with [`OpenError::CorruptSchema`], instead of surfacing as opaque migration
/// ledger errors. Fresh databases (no `vault_meta` table or row) skip the
/// probe and migrate normally; the post-migration
/// [`verify_mark2_vault_meta`] check remains as defense in depth.
async fn precheck_existing_vault_meta(
    provider: &dyn SqlitePool,
    requested: StoreFormat,
) -> Result<(), OpenError> {
    let mut session = provider
        .acquire_sqlite_async()
        .await
        .map_err(OpenError::Database)?;
    let table_count = session
        .fetch_scalar_async(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta'",
            QueryOptions::new().limit(RowLimit::new(1, 256).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?;
    if table_count != Value::I64(1) {
        return Ok(());
    }
    // A real pre-Mark-2 `vault_meta` (e.g. `vaelguard-vault/v1` with a
    // `store_kind` column) lacks the Mark 2 columns; detect that from the
    // table definition so the failure is `CorruptSchema`, not a driver
    // `Database` error from the SELECT below.
    let columns = session
        .fetch_all_async(
            "PRAGMA table_info(vault_meta)",
            QueryOptions::new().limit(RowLimit::new(64, 4096).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?;
    let mut has_schema_family = false;
    let mut has_store_format = false;
    for column in &columns {
        let name: String = column.read("name").map_err(|_| OpenError::CorruptSchema)?;
        match name.as_str() {
            "schema_family" => has_schema_family = true,
            "store_format" => has_store_format = true,
            _ => {}
        }
    }
    if !has_schema_family || !has_store_format {
        return Err(OpenError::CorruptSchema);
    }
    let row = session
        .fetch_first_async(
            "SELECT schema_family, store_format FROM vault_meta WHERE singleton = 1",
            QueryOptions::new().limit(RowLimit::new(1, 512).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?;
    let Some(row) = row else {
        return Ok(());
    };
    let family: String = row
        .read("schema_family")
        .map_err(|_| OpenError::CorruptSchema)?;
    if family != SCHEMA_FAMILY {
        return Err(OpenError::CorruptSchema);
    }
    let persisted: String = row
        .read("store_format")
        .map_err(|_| OpenError::CorruptSchema)?;
    let persisted = StoreFormat::parse(&persisted).map_err(|_| OpenError::CorruptSchema)?;
    if persisted != requested {
        return Err(OpenError::StoreModeMismatch);
    }
    Ok(())
}

// --- Trusted-script decomposition for Durable pools ---------------------------
//
// `neotales-dbapi-sqlite` 0.1.2 rejects trusted scripts on Durable sessions
// when the script bytes contain `pragma|attach|detach|load_extension`
// (case-insensitive substring scan in `check_durable_script`). The Mark 2
// schema legitimately contains `vault_attachment*` table names, so the
// migration script always false-positives. The wrapper below decomposes a
// trusted script into single statements and dispatches each through the
// ordinary single-statement path on the *same* inner connection/transaction:
// genuine leading-token `ATTACH`/`DETACH`/`PRAGMA` statements are still
// rejected, and Durable per-connection enforcement (foreign keys, WAL,
// `synchronous = FULL`, main-file identity) is untouched.

struct ScriptSplittingPool<'a> {
    inner: &'a dyn SqlitePool,
}

impl DbPool for ScriptSplittingPool<'_> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn dialect(&self) -> Option<Dialect> {
        self.inner.dialect()
    }

    fn driver_name(&self) -> Option<&'static str> {
        self.inner.driver_name()
    }

    fn close(&self) {
        self.inner.close();
    }

    fn wait_for_cleanup_async(&self) -> DbFuture<'_, ()> {
        self.inner.wait_for_cleanup_async()
    }

    fn defaults(&self) -> PoolDefaults {
        self.inner.defaults()
    }

    fn acquire_async(&self) -> DbFuture<'_, Box<dyn DbSession>> {
        Box::pin(async move {
            let session = self.inner.acquire_sqlite_async().await?;
            Ok(Box::new(ScriptSplittingSession { inner: session }) as Box<dyn DbSession>)
        })
    }
}

impl SqlitePool for ScriptSplittingPool<'_> {
    fn busy_timeout(&self) -> Duration {
        self.inner.busy_timeout()
    }

    fn acquire_sqlite_async(&self) -> DbFuture<'_, Box<dyn ImmediateTransaction>> {
        Box::pin(async move {
            let session = self.inner.acquire_sqlite_async().await?;
            Ok(Box::new(ScriptSplittingSession { inner: session })
                as Box<dyn ImmediateTransaction>)
        })
    }
}

struct ScriptSplittingSession {
    inner: Box<dyn ImmediateTransaction>,
}

impl DbSession for ScriptSplittingSession {
    fn dialect(&self) -> Option<Dialect> {
        self.inner.dialect()
    }

    fn driver_name(&self) -> Option<&'static str> {
        self.inner.driver_name()
    }

    fn defaults(&self) -> PoolDefaults {
        self.inner.defaults()
    }

    fn supports_schema_session_invalidation(&self) -> bool {
        self.inner.supports_schema_session_invalidation()
    }

    fn invalidate_schema_session(&mut self) {
        self.inner.invalidate_schema_session();
    }

    fn execute_async<'a>(&'a mut self, sql: &'a str, options: QueryOptions) -> DbFuture<'a, u64> {
        self.inner.execute_async(sql, options)
    }

    fn fetch_async<'a>(
        &'a mut self,
        sql: &'a str,
        options: QueryOptions,
    ) -> DbFuture<'a, Box<dyn Reader + 'a>> {
        self.inner.fetch_async(sql, options)
    }

    fn preflight_trusted_script(&self, sql: &str) -> Result<(), DbError> {
        preflight_migration_script(sql)
    }

    fn execute_trusted_script_async<'a>(
        &'a mut self,
        sql: &'a str,
        options: QueryOptions,
    ) -> DbFuture<'a, ()> {
        Box::pin(async move {
            preflight_migration_script(sql)?;
            for stmt in split_sqlite_script(sql) {
                self.inner.execute_async(stmt, options.clone()).await?;
            }
            Ok(())
        })
    }

    fn begin_async<'a>(
        &'a mut self,
        options: TxOptions,
    ) -> DbFuture<'a, Box<dyn DbTransaction<'a> + 'a>> {
        Box::pin(async move {
            let tx = self.inner.begin_async(options).await?;
            Ok(Box::new(ScriptSplittingTx { inner: tx }) as Box<dyn DbTransaction<'a> + 'a>)
        })
    }
}

impl ImmediateTransaction for ScriptSplittingSession {
    fn begin_immediate_async<'a>(&'a mut self) -> DbFuture<'a, Box<dyn DbTransaction<'a> + 'a>> {
        Box::pin(async move {
            let tx = self.inner.begin_immediate_async().await?;
            Ok(Box::new(ScriptSplittingTx { inner: tx }) as Box<dyn DbTransaction<'a> + 'a>)
        })
    }
}

struct ScriptSplittingTx<'session> {
    inner: Box<dyn DbTransaction<'session> + 'session>,
}

impl<'session> DbTransaction<'session> for ScriptSplittingTx<'session> {
    fn dialect(&self) -> Option<Dialect> {
        self.inner.dialect()
    }

    fn driver_name(&self) -> Option<&'static str> {
        self.inner.driver_name()
    }

    fn defaults(&self) -> PoolDefaults {
        self.inner.defaults()
    }

    fn execute_async<'a>(&'a mut self, sql: &'a str, options: QueryOptions) -> DbFuture<'a, u64> {
        self.inner.execute_async(sql, options)
    }

    fn fetch_async<'a>(
        &'a mut self,
        sql: &'a str,
        options: QueryOptions,
    ) -> DbFuture<'a, Box<dyn Reader + 'a>> {
        self.inner.fetch_async(sql, options)
    }

    fn preflight_trusted_script(&self, sql: &str) -> Result<(), DbError> {
        preflight_migration_script(sql)
    }

    fn execute_trusted_script_async<'a>(
        &'a mut self,
        sql: &'a str,
        options: QueryOptions,
    ) -> DbFuture<'a, ()> {
        Box::pin(async move {
            preflight_migration_script(sql)?;
            for stmt in split_sqlite_script(sql) {
                self.inner.execute_async(stmt, options.clone()).await?;
            }
            Ok(())
        })
    }

    fn savepoint_async<'a>(&'a mut self, name: &'a str) -> DbFuture<'a, ()> {
        self.inner.savepoint_async(name)
    }

    fn release_savepoint_async<'a>(&'a mut self, name: &'a str) -> DbFuture<'a, ()> {
        self.inner.release_savepoint_async(name)
    }

    fn rollback_to_savepoint_async<'a>(&'a mut self, name: &'a str) -> DbFuture<'a, ()> {
        self.inner.rollback_to_savepoint_async(name)
    }

    fn poison(&mut self) {
        self.inner.poison();
    }

    fn commit_async(self: Box<Self>) -> DbFuture<'session, ()> {
        self.inner.commit_async()
    }

    fn rollback_async(self: Box<Self>) -> DbFuture<'session, ()> {
        self.inner.rollback_async()
    }
}

/// Validate a trusted migration script without the Durable substring scan:
/// upstream lexical preflight plus a leading-token rejection of genuine
/// `ATTACH`/`DETACH`/`PRAGMA` statements (identifiers merely *containing*
/// those substrings, e.g. `vault_attachment`, are unaffected).
fn preflight_migration_script(sql: &str) -> Result<(), DbError> {
    if sql.as_bytes().contains(&0) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    neotales_dbapi::trusted_sql::preflight(sql, Dialect::Sqlite)?;
    for stmt in split_sqlite_script(sql) {
        if let Some(token) = leading_sql_token(stmt)
            && (token.eq_ignore_ascii_case(b"ATTACH")
                || token.eq_ignore_ascii_case(b"DETACH")
                || token.eq_ignore_ascii_case(b"PRAGMA"))
        {
            return Err(DbError::new(ErrorKind::InvalidArgument));
        }
    }
    Ok(())
}

/// Split a SQLite script into executable single statements (quote/comment
/// aware; `CREATE TRIGGER ... BEGIN ...; END;` bodies stay intact). Empty
/// fragments are dropped; each returned slice is a borrow of `sql`.
#[allow(clippy::too_many_lines)]
fn split_sqlite_script(sql: &str) -> Vec<&str> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        Single,
        Double,
        Backtick,
        Bracket,
        LineComment,
        BlockComment,
    }

    fn is_word_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    /// Flush a pending word ending at `index` into the lead/last-word
    /// trackers. Must run whenever a comment or quoted string begins so
    /// the word slice never spans the quote/comment bytes.
    #[allow(clippy::too_many_arguments)]
    fn flush_word(
        word_start: &mut Option<usize>,
        lead_words: &mut Vec<String>,
        last_word: &mut String,
        in_trigger: &mut bool,
        sql: &str,
        index: usize,
    ) {
        if let Some(ws) = word_start.take() {
            let word = &sql[ws..index];
            if lead_words.len() < 3 {
                lead_words.push(word.to_ascii_uppercase());
            }
            *last_word = word.to_ascii_uppercase();
            if !*in_trigger
                && lead_words.first().is_some_and(|w| w == "CREATE")
                && lead_words.iter().any(|w| w == "TRIGGER")
            {
                *in_trigger = true;
            }
        }
    }

    let bytes = sql.as_bytes();
    let mut state = State::Normal;
    let mut start = 0usize;
    let mut index = 0usize;
    let mut out = Vec::new();
    // Leading words of the current statement (for CREATE TRIGGER detection)
    // and the last completed word (for the trigger-closing END).
    let mut lead_words: Vec<String> = Vec::new();
    let mut word_start: Option<usize> = None;
    let mut last_word = String::new();
    let mut in_trigger = false;

    while index < bytes.len() {
        let byte = bytes[index];
        match state {
            State::Normal => match byte {
                b'-' if bytes.get(index + 1) == Some(&b'-') => {
                    flush_word(
                        &mut word_start,
                        &mut lead_words,
                        &mut last_word,
                        &mut in_trigger,
                        sql,
                        index,
                    );
                    state = State::LineComment;
                    index += 1;
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    flush_word(
                        &mut word_start,
                        &mut lead_words,
                        &mut last_word,
                        &mut in_trigger,
                        sql,
                        index,
                    );
                    state = State::BlockComment;
                    index += 1;
                }
                b'\'' => {
                    flush_word(
                        &mut word_start,
                        &mut lead_words,
                        &mut last_word,
                        &mut in_trigger,
                        sql,
                        index,
                    );
                    state = State::Single;
                }
                b'"' => {
                    flush_word(
                        &mut word_start,
                        &mut lead_words,
                        &mut last_word,
                        &mut in_trigger,
                        sql,
                        index,
                    );
                    state = State::Double;
                }
                b'`' => {
                    flush_word(
                        &mut word_start,
                        &mut lead_words,
                        &mut last_word,
                        &mut in_trigger,
                        sql,
                        index,
                    );
                    state = State::Backtick;
                }
                b'[' => {
                    flush_word(
                        &mut word_start,
                        &mut lead_words,
                        &mut last_word,
                        &mut in_trigger,
                        sql,
                        index,
                    );
                    state = State::Bracket;
                }
                b';' => {
                    if let Some(ws) = word_start.take() {
                        last_word = sql[ws..index].to_ascii_uppercase();
                    }
                    let closes_trigger = in_trigger && last_word.eq_ignore_ascii_case("END");
                    if !in_trigger || closes_trigger {
                        let stmt = &sql[start..index];
                        if stmt
                            .bytes()
                            .any(|b| b.is_ascii_alphanumeric() || b == b'\'')
                        {
                            out.push(stmt);
                        }
                        start = index + 1;
                        lead_words.clear();
                        last_word.clear();
                        in_trigger = false;
                    }
                }
                _ => {
                    if is_word_byte(byte) {
                        if word_start.is_none() {
                            word_start = Some(index);
                        }
                    } else if let Some(ws) = word_start.take() {
                        let word = &sql[ws..index];
                        if lead_words.len() < 3 {
                            lead_words.push(word.to_ascii_uppercase());
                        }
                        last_word = word.to_ascii_uppercase();
                        if !in_trigger
                            && lead_words.first().is_some_and(|w| w == "CREATE")
                            && lead_words.iter().any(|w| w == "TRIGGER")
                        {
                            in_trigger = true;
                        }
                    }
                }
            },
            State::Single if byte == b'\'' => {
                if bytes.get(index + 1) == Some(&b'\'') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Double if byte == b'"' => {
                if bytes.get(index + 1) == Some(&b'"') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Backtick if byte == b'`' => {
                if bytes.get(index + 1) == Some(&b'`') {
                    index += 1;
                } else {
                    state = State::Normal;
                }
            }
            State::Bracket if byte == b']' => state = State::Normal,
            State::LineComment if byte == b'\n' => state = State::Normal,
            State::BlockComment if byte == b'*' && bytes.get(index + 1) == Some(&b'/') => {
                state = State::Normal;
                index += 1;
            }
            _ => {}
        }
        index += 1;
    }
    let tail = &sql[start..];
    if tail
        .bytes()
        .any(|b| b.is_ascii_alphanumeric() || b == b'\'')
    {
        out.push(tail);
    }
    out
}

/// Return the first unquoted ASCII word token of a statement, skipping
/// leading whitespace and comments.
fn leading_sql_token(stmt: &str) -> Option<&[u8]> {
    let bytes = stmt.as_bytes();
    let mut index = 0usize;
    loop {
        while bytes
            .get(index)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c'))
        {
            index += 1;
        }
        if bytes.get(index..index + 2) == Some(b"--") {
            index += 2;
            while bytes.get(index).is_some_and(|b| *b != b'\n') {
                index += 1;
            }
            continue;
        }
        if bytes.get(index..index + 2) == Some(b"/*") {
            index += 2;
            while index + 1 < bytes.len() && bytes.get(index..index + 2) != Some(b"*/") {
                index += 1;
            }
            if index + 1 >= bytes.len() {
                return None;
            }
            index += 2;
            continue;
        }
        break;
    }
    if !bytes.get(index).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let start = index;
    while bytes
        .get(index)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        index += 1;
    }
    Some(&bytes[start..index])
}

/// Options controlling how [`open_with_options`] opens and manages a SQLite vault database.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// Physical store topology (`vault_meta.store_format`). SQLite supports both
    /// [`StoreFormat::LocalSqlite`] (one vault/scope per file) and
    /// [`StoreFormat::RemoteServer`] (single-instance multi-vault server backend).
    pub store_format: StoreFormat,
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
            store_format: StoreFormat::LocalSqlite,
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
    /// `vault_meta` row is missing, is not `schema_family = 'vgmk2'`, or is otherwise malformed.
    CorruptSchema,
    /// Existing database `store_format` does not match requested [`OpenOptions::store_format`].
    StoreModeMismatch,
    /// Database schema version is newer than [`SUPPORTED_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Persisted `schema_version`.
        schema_version: i64,
        /// Persisted `min_reader_version`.
        min_reader_version: i64,
    },
    /// Built-in `vault_secret_template` seeding failed.
    Seed(StoreError),
    /// Supplied path is empty, uses a `file:` URI, or traverses a symlink.
    InvalidPath,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(e) => write!(f, "database error: {e}"),
            Self::Migration(e) => write!(f, "migration error: {e}"),
            Self::CorruptSchema => f.write_str("corrupt vault_meta schema header"),
            Self::StoreModeMismatch => f.write_str("vault store_format mismatch"),
            Self::UnsupportedSchemaVersion {
                schema_version,
                min_reader_version,
            } => write!(
                f,
                "unsupported vault schema version (schema={schema_version}, min_reader={min_reader_version})"
            ),
            Self::Seed(e) => write!(f, "template seed error: {e}"),
            Self::InvalidPath => f.write_str("invalid or symlinked SQLite path"),
        }
    }
}

impl std::error::Error for OpenError {}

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
/// `journal_mode`, `synchronous`, `wal_autocheckpoint`, `busy_timeout`) and assert active
/// enforcement before returning a session.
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

/// Verify the Mark 2 `vault_meta` header: `schema_family == 'vgmk2'`,
/// `schema_version == SUPPORTED_SCHEMA_VERSION`, `min_reader_version <= SUPPORTED_SCHEMA_VERSION`,
/// and `store_format` matching `requested_format`. Pre-Mark-2 (`vaelguard-vault/v1`) or unknown
/// schema families fail closed with [`OpenError::CorruptSchema`].
pub(crate) async fn verify_mark2_vault_meta(
    pool: &dyn SqlitePool,
    requested_format: StoreFormat,
    is_disk: bool,
    litestream_managed: bool,
) -> Result<(), OpenError> {
    let mut session = pool
        .acquire_sqlite_async()
        .await
        .map_err(OpenError::Database)?;
    configure_session(&mut *session, is_disk, litestream_managed)
        .await
        .map_err(OpenError::Database)?;
    let query = Select::from_table("vault_meta")
        .select([
            "schema_family",
            "schema_version",
            "min_reader_version",
            "store_format",
        ])
        .where_eq("singleton", 1_i64)
        .render(neotales_dbapi::Dialect::Sqlite)
        .map_err(OpenError::Database)?;
    let row = session
        .fetch_first_async(
            query.sql(),
            QueryOptions::new()
                .bind_all(query.parameters())
                .limit(RowLimit::new(1, 512).map_err(OpenError::Database)?),
        )
        .await
        .map_err(OpenError::Database)?
        .ok_or(OpenError::CorruptSchema)?;

    let schema_family: String = row
        .read("schema_family")
        .map_err(|_| OpenError::CorruptSchema)?;
    if schema_family != SCHEMA_FAMILY {
        return Err(OpenError::CorruptSchema);
    }
    let schema_version: i64 = row
        .read("schema_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    let min_reader_version: i64 = row
        .read("min_reader_version")
        .map_err(|_| OpenError::CorruptSchema)?;
    if schema_version > SUPPORTED_SCHEMA_VERSION || min_reader_version > SUPPORTED_SCHEMA_VERSION {
        return Err(OpenError::UnsupportedSchemaVersion {
            schema_version,
            min_reader_version,
        });
    }
    if schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(OpenError::CorruptSchema);
    }
    let persisted_format_str: String = row
        .read("store_format")
        .map_err(|_| OpenError::CorruptSchema)?;
    let persisted_format =
        StoreFormat::parse(&persisted_format_str).map_err(|_| OpenError::CorruptSchema)?;
    if persisted_format != requested_format {
        return Err(OpenError::StoreModeMismatch);
    }

    Ok(())
}

/// Idempotently seed the 9 built-in `vault_secret_template` definitions on an open SQLite pool.
async fn seed_builtin_templates_on_pool(
    pool: &dyn SqlitePool,
    is_disk: bool,
    litestream_managed: bool,
) -> Result<(), OpenError> {
    let mut session = pool
        .acquire_sqlite_async()
        .await
        .map_err(OpenError::Database)?;
    configure_session(&mut *session, is_disk, litestream_managed)
        .await
        .map_err(OpenError::Database)?;
    let tx = session
        .begin_immediate_async()
        .await
        .map_err(OpenError::Database)?;
    let mut dialect_tx = crate::provider::DialectTx::from_transaction(SqlDialect::Sqlite, tx);
    crate::tx_helpers::seed_builtin_templates(&mut dialect_tx)
        .await
        .map_err(OpenError::Seed)?;
    dialect_tx.commit_async().await.map_err(OpenError::Database)
}

/// Materialized bootstrap for a [`StoreFormat::LocalSqlite`] database: the sole instance
/// `vault_scope` (`flavor = 'user'`), the sole `vault` row, its initial key epochs, and its
/// initial key slots. Inserted in one transaction inside [`bootstrap_local_sqlite`].
#[derive(Debug, Clone)]
pub struct LocalSqliteBootstrap {
    /// The sole `vault_scope` row (must carry `flavor = 'user'`).
    pub scope: VaultScope,
    /// The sole `vault` row.
    pub vault: Vault,
    /// Initial `vault_key_epoch` rows (including the vault's `current_inner_key_id` row).
    pub epochs: Vec<VaultKeyEpoch>,
    /// Initial `vault_key_slot` rows.
    pub slots: Vec<VaultKeySlot>,
}

/// Initialize the sole `vault_scope` (`flavor = 'user'`) and sole `vault` row (plus initial
/// key epochs and slots) inside one transaction for a local SQLite store.
///
/// # Errors
/// Returns [`StoreError`] on a non-`user` scope flavor, a validation failure, or a
/// database/constraint error (the schema `singleton` constraint makes a second scope or vault
/// impossible at the SQL-engine level).
#[allow(clippy::too_many_lines)]
pub async fn bootstrap_local_sqlite(
    pool: &dyn SqlitePool,
    is_disk: bool,
    litestream_managed: bool,
    bootstrap: &LocalSqliteBootstrap,
) -> Result<(), StoreError> {
    if bootstrap.scope.flavor != vaelguard_core::InstanceFlavor::User {
        return Err(StoreError::Invalid);
    }
    if bootstrap.scope.id == vaelguard_core::ROOT_UUID
        || bootstrap.vault.scope_id != bootstrap.scope.id
    {
        return Err(StoreError::Invalid);
    }
    let mut session = pool.acquire_sqlite_async().await.map_err(map_db_error)?;
    configure_session(&mut *session, is_disk, litestream_managed)
        .await
        .map_err(map_db_error)?;
    let mut tx = session
        .begin_immediate_async()
        .await
        .map_err(map_db_error)?;

    let scope = &bootstrap.scope;
    let scope_params = [
        id(scope.id),
        text(scope.flavor.as_str()),
        text(scope.status.as_str()),
        ts_p(scope.created_at)?,
        ts_p(scope.updated_at)?,
        u64_p(scope.row_version)?,
    ];
    tx.execute_async(
        "INSERT INTO vault_scope (id, flavor, status, created_at, updated_at, row_version) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        QueryOptions::new().bind_all(&scope_params),
    )
    .await
    .map_err(map_db_error)?;

    let vault = &bootstrap.vault;
    let vault_params = [
        id(vault.id),
        id(vault.scope_id),
        text(vault.slug.as_str()),
        text(&vault.name),
        opt_text(vault.description.as_deref()),
        text(vault.vault_kind.as_str()),
        text(vault.encryption_mode.as_str()),
        id(vault.current_inner_key_id),
        opt_id(vault.current_outer_key_id),
        crate::params::bool_p(vault.rekey_required),
        u64_p(vault.sync_seq)?,
        ts_p(vault.created_at)?,
        ts_p(vault.updated_at)?,
        opt_ts_p(vault.deleted_at)?,
        u64_p(vault.row_version)?,
    ];
    tx.execute_async(
        "INSERT INTO vault (id, scope_id, slug, name, description, vault_kind, encryption_mode, \
         current_inner_key_id, current_outer_key_id, rekey_required, sync_seq, created_at, \
         updated_at, deleted_at, row_version) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        QueryOptions::new().bind_all(&vault_params),
    )
    .await
    .map_err(map_db_error)?;

    for epoch in &bootstrap.epochs {
        let params = [
            id(epoch.vault_id),
            id(epoch.id),
            text(epoch.layer.as_str()),
            u64_p(epoch.epoch)?,
            ts_p(epoch.created_at)?,
            opt_ts_p(epoch.retired_at)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_key_epoch (vault_id, id, layer, epoch, created_at, retired_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
    }

    for slot in &bootstrap.slots {
        let params = [
            id(slot.vault_id),
            id(slot.id),
            id(slot.key_id),
            text(slot.layer.as_str()),
            u64_p(slot.epoch)?,
            text(slot.principal_kind.as_str()),
            id(slot.principal_id),
            opt_id(slot.recipient_key_id),
            crate::params::bytes(&slot.wrapped_key),
            text(slot.status.as_str()),
            opt_ts_p(slot.expires_at)?,
            ts_p(slot.created_at)?,
            ts_p(slot.updated_at)?,
            opt_ts_p(slot.revoked_at)?,
            u64_p(slot.row_version)?,
        ];
        tx.execute_async(
            "INSERT INTO vault_key_slot (vault_id, id, key_id, layer, epoch, principal_kind, \
             principal_id, recipient_key_id, wrapped_key, status, expires_at, created_at, \
             updated_at, revoked_at, row_version) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            QueryOptions::new().bind_all(&params),
        )
        .await
        .map_err(map_db_error)?;
    }

    tx.commit_async().await.map_err(map_db_error)
}

/// Alias for [`bootstrap_local_sqlite`]: initialize the sole local scope and vault
/// (plus initial key epochs and slots) inside one transaction.
///
/// # Errors
/// Returns [`StoreError`] on validation or database/constraint failure; see
/// [`bootstrap_local_sqlite`].
pub async fn bootstrap_local_singleton(
    pool: &dyn SqlitePool,
    is_disk: bool,
    litestream_managed: bool,
    bootstrap: &LocalSqliteBootstrap,
) -> Result<(), StoreError> {
    bootstrap_local_sqlite(pool, is_disk, litestream_managed, bootstrap).await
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
/// `vault_meta` format mismatches, or unsupported schema versions.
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
    migrate(&provider, options.store_format).await?;
    verify_mark2_vault_meta(
        &provider,
        options.store_format,
        is_disk,
        options.litestream_managed,
    )
    .await?;
    seed_builtin_templates_on_pool(&provider, is_disk, options.litestream_managed).await?;

    Ok(SqliteVaultStore::with_options(
        provider,
        options.store_format,
        is_disk,
        options.litestream_managed,
    ))
}

/// Adopt an already-connected SQLite pool (e.g., shared with `auth_*` in single-DB mode),
/// apply the `"vault"` Mark 2 migration, and verify/seed `vault_meta` and built-in templates.
///
/// # Errors
/// Returns [`OpenError`] on migration, PRAGMA, or `vault_meta` errors.
pub async fn open_with_pool<P: SqlitePool>(
    pool: P,
    options: OpenOptions,
    is_disk: bool,
) -> Result<SqliteVaultStore<P>, OpenError> {
    migrate_with_pool(&pool, options.store_format).await?;
    verify_mark2_vault_meta(
        &pool,
        options.store_format,
        is_disk,
        options.litestream_managed,
    )
    .await?;
    seed_builtin_templates_on_pool(&pool, is_disk, options.litestream_managed).await?;
    Ok(SqliteVaultStore::with_options(
        pool,
        options.store_format,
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

    verify_staged_backup_sync(staging_file)?;

    std::fs::OpenOptions::new()
        .write(true)
        .open(staging_file)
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
            crate::sqlite::ram_pool::query_rusqlite_rows(
                conn,
                "SELECT * FROM vault_audit \
                 WHERE (chain_scope = ? AND chain_seq > ?) OR chain_scope > ? \
                 ORDER BY chain_scope ASC, chain_seq ASC LIMIT 1024",
                &[scope, &after_seq_i64, scope],
                limit,
            )?
        } else {
            crate::sqlite::ram_pool::query_rusqlite_rows(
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
    let family = check_sess
        .fetch_scalar_async(
            "SELECT schema_family FROM vault_meta WHERE singleton = 1",
            QueryOptions::new(),
        )
        .await
        .map_err(map_db_error)?;
    if family != Value::Text(SCHEMA_FAMILY.to_owned()) {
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
                crate::params::bytes(scope),
                crate::params::u64_p(after_seq)?,
                crate::params::bytes(scope),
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
    async fn migration_exports_preserve_open_error() {
        let provider =
            SqlitePoolProvider::connect(SqliteConfig::new(":memory:").max_connections(1))
                .await
                .expect("connect memory");
        let result: Result<(), OpenError> =
            crate::sqlite::migrations::migrate(&provider, StoreFormat::RemoteServer).await;
        result.expect("migrate");
        let result: Result<(), OpenError> =
            crate::sqlite::migrations::migrate_with_pool(&provider, StoreFormat::RemoteServer)
                .await;
        result.expect("verify ledger");
        let result: Result<(), OpenError> =
            crate::sqlite::migrate(&provider, StoreFormat::RemoteServer).await;
        result.expect("root migrate");
        let result: Result<(), OpenError> =
            crate::sqlite::migrate_with_pool(&provider, StoreFormat::RemoteServer).await;
        result.expect("root verify ledger");
    }

    #[tokio::test]
    async fn configure_session_enables_recursive_triggers() {
        use neotales_dbapi::Pool as _;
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
