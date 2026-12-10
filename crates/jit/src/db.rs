//! Fixed-template database issuance. Target pools must connect to the configured
//! database using a narrowly privileged administrative identity.
use crate::{
    JitCredential, JitError, JitLease, SecretText, SqlIdentifier, TargetConfig, TargetProvider,
    generate_password, generate_username,
};
use async_trait::async_trait;
use neotales_dbapi::{DbType, Dialect, Parameter, Pool, QueryOptions, Value};
use std::{fmt::Write, sync::Arc};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

/// A fixed-template statement with separately held, redacted text parameters.
pub struct DbStatement {
    /// SQL containing validated identifiers only, never a password.
    pub sql: String,
    /// Bound values, including any password.
    pub parameters: Vec<SecretText>,
}
impl std::fmt::Debug for DbStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbStatement")
            .field("sql", &self.sql)
            .field("parameters", &"[redacted]")
            .finish()
    }
}
fn statement(sql: String) -> DbStatement {
    DbStatement {
        sql,
        parameters: vec![],
    }
}

/// Executes an ordered batch on one physical session. Implementations must not
/// log SQL parameter values, and must return category-only errors.
#[async_trait]
pub trait DbExecutor: Send + Sync {
    /// Execute every statement, stopping at the first error.
    ///
    /// # Errors
    /// Returns a sanitized database failure. `UnsupportedProvider` must mean
    /// no statement was dispatched, so it must not trigger compensation.
    async fn execute(&self, statements: &[DbStatement]) -> Result<(), JitError>;
}
/// Concrete adapter for any live `neotales-dbapi` target pool.
pub struct PoolExecutor {
    pool: Arc<dyn Pool>,
}
impl PoolExecutor {
    /// Wrap a dedicated target pool (never the vault's own pool).
    #[must_use]
    pub fn new(pool: Arc<dyn Pool>) -> Self {
        Self { pool }
    }
}
#[async_trait]
impl DbExecutor for PoolExecutor {
    async fn execute(&self, statements: &[DbStatement]) -> Result<(), JitError> {
        let mut session = self
            .pool
            .acquire_async()
            .await
            .map_err(|_| JitError::Database)?;
        // The pinned MSSQL adapter disallows account DDL/indirect execution;
        // MySQL/MariaDB require password literals, not DDL placeholders.
        // Never evade adapter guards or interpolate the issued password.
        if !matches!(
            session.dialect(),
            Some(Dialect::Postgres | Dialect::MySql | Dialect::MariaDb)
        ) || (matches!(session.dialect(), Some(Dialect::MySql | Dialect::MariaDb))
            && statements.iter().any(|s| s.sql.starts_with("CREATE USER ")))
        {
            return Err(JitError::UnsupportedProvider);
        }
        for s in statements {
            // DBAPI 0.0.0-alpha.4 owns/clones Value::Text at the transport boundary.
            // Domain owners remain zeroizing; see README for the upstream limitation.
            let parameters: Vec<_> = s
                .parameters
                .iter()
                .map(|p| Parameter::new(DbType::Text, Value::Text(p.expose().into())))
                .collect::<Result<_, _>>()
                .map_err(|_| JitError::Database)?;
            session
                .execute_async(&s.sql, QueryOptions::new().bind_vec(parameters))
                .await
                .map_err(|_| JitError::Database)?;
        }
        Ok(())
    }
}
/// Database driver, generic over recording or live executors.
pub struct DbDriver<E> {
    executor: E,
}
/// A single-use prepared issuance. Persist `lease()` as pending before dispatch.
/// This owner, including its password and bound values, is never serializable.
pub struct PreparedDbIssue {
    target: TargetConfig,
    credential: JitCredential,
    lease: JitLease,
    statements: Vec<DbStatement>,
}
impl std::fmt::Debug for PreparedDbIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedDbIssue")
            .field("lease", &self.lease)
            .field("material", &"[redacted]")
            .finish_non_exhaustive()
    }
}
impl PreparedDbIssue {
    /// Metadata known before any provider side effect.
    #[must_use]
    pub fn lease(&self) -> &JitLease {
        &self.lease
    }
}
impl<E: DbExecutor> DbDriver<E> {
    /// Inject a dedicated target executor.
    #[must_use]
    pub fn new(executor: E) -> Self {
        Self { executor }
    }
    /// Create a generated account and grant only configured roles.
    ///
    /// # Errors
    /// On partial failure, attempts idempotent compensating revoke and returns
    /// `Database`. The caller must persist pending metadata before dispatch and
    /// retry compensation when the connection is unavailable.
    pub async fn issue(
        &self,
        target: &TargetConfig,
        requested_ttl: u64,
        now: u64,
    ) -> Result<JitCredential, JitError> {
        self.execute_prepared(Self::prepare(target, requested_ttl, now)?, now)
            .await
    }
    /// Generate credential and compensation metadata without contacting the DB.
    ///
    /// # Errors
    /// Invalid provider, lifetime, entropy, or SQL template constraints.
    pub fn prepare(
        target: &TargetConfig,
        requested_ttl: u64,
        now: u64,
    ) -> Result<PreparedDbIssue, JitError> {
        let ttl = target.clamp_ttl(requested_ttl)?;
        let expires_at = now.checked_add(ttl).ok_or(JitError::InvalidTtl)?;
        let username = generate_username()?;
        let password = generate_password()?;
        let statements = issue_statements(target, &username, &password, expires_at)?;
        let lease = JitLease {
            username: username.clone(),
            expires_at,
            serial: None,
            revoked: false,
        };
        let mut credential = JitCredential::token(password, expires_at);
        credential.username = username;
        Ok(PreparedDbIssue {
            target: target.clone(),
            credential,
            lease,
            statements,
        })
    }
    /// Dispatch a prepared issuance after its metadata has been persisted.
    /// Consumes the preparation so it cannot be retried with the same password.
    ///
    /// # Errors
    /// Expired preparations fail before dispatch; partial failures trigger
    /// compensating revoke, whose retry belongs to durable caller orchestration.
    pub async fn execute_prepared(
        &self,
        prepared: PreparedDbIssue,
        now: u64,
    ) -> Result<JitCredential, JitError> {
        if now >= prepared.lease.expires_at {
            return Err(JitError::InvalidTtl);
        }
        if let Err(error) = self.executor.execute(&prepared.statements).await {
            if error == JitError::UnsupportedProvider {
                return Err(error);
            }
            let _ = self.revoke(&prepared.target, &prepared.lease).await;
            return Err(error);
        }
        Ok(prepared.credential)
    }
    /// Idempotently remove the generated principal, including owned objects on PG.
    ///
    /// # Errors
    /// Invalid principal, wrong target kind, or genuine database failure.
    pub async fn revoke(&self, target: &TargetConfig, lease: &JitLease) -> Result<(), JitError> {
        self.executor
            .execute(&revoke_statements(target, &lease.username)?)
            .await
    }
}
fn ephemeral(username: &str) -> Result<&str, JitError> {
    SqlIdentifier::parse(username)?;
    if username.len() != 31
        || !username.strip_prefix("vg_jit_").is_some_and(|v| {
            v.len() == 24
                && v.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    {
        return Err(JitError::PolicyDenied);
    }
    Ok(username)
}
/// Generate safe, dialect-specific issuance templates for inspection or execution.
///
/// # Errors
/// Rejects non-generated account names, wrong providers, or invalid timestamps.
pub fn issue_statements(
    target: &TargetConfig,
    username: &str,
    password: &SecretText,
    expires_at: u64,
) -> Result<Vec<DbStatement>, JitError> {
    let u = ephemeral(username)?;
    let expiry = OffsetDateTime::from_unix_timestamp(
        i64::try_from(expires_at).map_err(|_| JitError::InvalidTtl)?,
    )
    .map_err(|_| JitError::InvalidTtl)?
    .format(&Rfc3339)
    .map_err(|_| JitError::InvalidTtl)?;
    let bound_password = || SecretText::new(Zeroizing::new(password.expose().into()));
    let mut batch = Vec::new();
    match target.provider() {
        TargetProvider::Postgres(c) => {
            // PostgreSQL utility DDL cannot bind PASSWORD directly. A session-local
            // invoker function uses format(%I/%L) with bound arguments instead.
            batch.push(statement(
                "CREATE TEMP TABLE IF NOT EXISTS vg_jit_session (unused boolean)".into(),
            ));
            batch.push(statement("CREATE OR REPLACE FUNCTION pg_temp.vg_jit_create(n text, p text, e text) RETURNS void LANGUAGE plpgsql SECURITY INVOKER AS $vg$ BEGIN EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L VALID UNTIL %L', n, p, e); END $vg$".into()));
            batch.push(DbStatement {
                sql: "SELECT pg_temp.vg_jit_create($1, $2, $3)".into(),
                parameters: vec![
                    SecretText::new(Zeroizing::new(u.into())),
                    bound_password(),
                    SecretText::new(Zeroizing::new(expiry)),
                ],
            });
            for role in &c.grant_roles {
                batch.push(statement(format!("GRANT \"{}\" TO \"{u}\"", role.as_str())));
            }
            batch.push(statement(
                "DROP FUNCTION pg_temp.vg_jit_create(text, text, text)".into(),
            ));
        }
        TargetProvider::Mysql(c) | TargetProvider::Mariadb(c) => {
            batch.push(DbStatement {
                sql: format!("CREATE USER '{u}'@'%' IDENTIFIED BY ?"),
                parameters: vec![bound_password()],
            });
            for role in &c.grant_roles {
                batch.push(statement(format!("GRANT `{}` TO '{u}'@'%'", role.as_str())));
            }
            if let TargetProvider::Mysql(_) = target.provider() {
                batch.push(statement(format!("SET DEFAULT ROLE ALL TO '{u}'@'%'")));
            } else {
                // MariaDB supports only one active default role.
                if c.grant_roles.len() != 1 {
                    return Err(JitError::InvalidConfig);
                }
                batch.push(statement(format!(
                    "SET DEFAULT ROLE `{}` FOR '{u}'@'%'",
                    c.grant_roles[0].as_str()
                )));
            }
        }
        TargetProvider::Mssql(c) => {
            batch.push(DbStatement {
                sql: format!("DECLARE @p nvarchar(128) = @P1; DECLARE @s nvarchar(max) = N'CREATE LOGIN [{u}] WITH PASSWORD = ' + QUOTENAME(@p, '''') + N', CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF'; EXEC sys.sp_executesql @s"),
                parameters: vec![bound_password()],
            });
            batch.push(statement(format!("CREATE USER [{u}] FOR LOGIN [{u}]")));
            for role in &c.grant_roles {
                batch.push(statement(format!(
                    "ALTER ROLE [{}] ADD MEMBER [{u}]",
                    role.as_str()
                )));
            }
        }
        _ => return Err(JitError::InvalidConfig),
    }
    Ok(batch)
}
/// Idempotent revocation templates; no password is required.
///
/// # Errors
/// Refuses unrelated/non-generated principals or non-database targets.
pub fn revoke_statements(
    target: &TargetConfig,
    username: &str,
) -> Result<Vec<DbStatement>, JitError> {
    let u = ephemeral(username)?;
    let batch = match target.provider() {
        TargetProvider::Postgres(_) => {
            let mut sql = format!(
                "DO $vg$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{u}') THEN "
            );
            let _ = write!(
                sql,
                "DROP OWNED BY \"{u}\"; DROP ROLE IF EXISTS \"{u}\"; END IF; END $vg$"
            );
            vec![statement(sql)]
        }
        TargetProvider::Mysql(_) | TargetProvider::Mariadb(_) => {
            vec![statement(format!("DROP USER IF EXISTS '{u}'@'%'"))]
        }
        TargetProvider::Mssql(_) => vec![
            statement(format!("DROP USER IF EXISTS [{u}]")),
            statement(format!(
                "IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = '{u}') DROP LOGIN [{u}]"
            )),
        ],
        _ => return Err(JitError::InvalidConfig),
    };
    Ok(batch)
}
