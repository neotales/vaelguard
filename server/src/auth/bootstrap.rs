//! Transactional SQLite and PostgreSQL tenant/administrator bootstrap and recovery.

#![allow(unused_imports)]

use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use laravel::container::Inject;
use laravel::routing::Router as LaravelRouter;
use neotales_dbapi::query::prelude::{qcol, tbl};
use neotales_dbapi::{
    DbError, DbType, ErrorKind, ImmediateTransaction, Parameter, Pool as DbPool, QueryOptions, Row,
    SqlitePool, Transaction as DbTransaction, TxOptions, Value,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use vaelguard_core::api::VaultHealthDto;
use vaelguard_core::{KeyBytes, format_rfc3339_micros};
use vaelguard_store::SqlDialect;
use vaelguard_store::postgres::OpenError as PostgresVaultOpenError;
use vaelguard_store::sqlite::OpenError as VaultOpenError;
use vaelx_auth::{
    FinishedSignIn, IntoFinishedSignIn, Policy, SignInOutcome, hash_password, token_digest,
    verify_password,
};
use vaelx_auth_core::{
    AuditEvent, AuthError, AuthStore, Id, MembershipStatus, SEEDED_ROLES, Timestamp,
};
use vaelx_auth_store_sqlite::OpenError;
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_auth::models::{VaelGroupModel, VaelUserModel, id_query_value};
use vaelx_laravel_dbapi::{DbModel as _, DbapiManager};
use zeroize::Zeroizing;

use crate::config::{AlertsSettings, RateLimitSettings, ServerConfig};
use crate::models::VaelPermissionModel;
use crate::vault_state::VaultServerState;

use super::{
    ADMIN_EMAIL_VARIABLE, Admin, Settings, StartupError, TENANT_NAME, admin_from_env,
    normalized_email,
};

/// Acquire a SQLite connection and enforce `PRAGMA foreign_keys = ON` and `PRAGMA secure_delete = ON`.
async fn acquire_configured_sqlite(
    pool: &dyn SqlitePool,
) -> Result<Box<dyn ImmediateTransaction>, DbError> {
    let mut conn = pool.acquire_sqlite_async().await?;
    conn.execute_async("PRAGMA foreign_keys = ON", QueryOptions::new().indexed([]))
        .await?;
    let fk = conn
        .fetch_scalar_async("PRAGMA foreign_keys", QueryOptions::new().indexed([]))
        .await?;
    if fk != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    let sd = conn
        .fetch_scalar_async("PRAGMA secure_delete = ON", QueryOptions::new().indexed([]))
        .await?;
    if sd != Value::I64(1) {
        return Err(DbError::new(ErrorKind::InvalidArgument));
    }
    Ok(conn)
}

/// Ensure the SQLite store has a tenant and, once, a bootstrapped administrator inside a
/// single `BEGIN IMMEDIATE` transaction over `vg_system_bootstrap`.
pub(crate) async fn bootstrap_sqlite(
    pool: &dyn SqlitePool,
    settings: &Settings,
) -> Result<Id, StartupError> {
    let mut conn = acquire_configured_sqlite(pool)
        .await
        .map_err(|_| StartupError::Query)?;
    let mut tx = conn
        .begin_immediate_async()
        .await
        .map_err(|_| StartupError::Query)?;

    match bootstrap_tx(&mut *tx, SqlDialect::Sqlite, settings).await {
        Ok(tenant) => {
            tx.commit_async().await.map_err(|_| StartupError::Query)?;
            Ok(tenant)
        }
        Err(error) => {
            let _ = tx.rollback_async().await;
            Err(error)
        }
    }
}

/// Ensure a networked SQL store (PostgreSQL, MySQL, MariaDB, or MSSQL) has a tenant and, once,
/// a bootstrapped administrator inside a serialized transaction over `vg_system_bootstrap`.
pub(crate) async fn bootstrap_network_db(
    pool: &dyn DbPool,
    dialect: SqlDialect,
    settings: &Settings,
) -> Result<Id, StartupError> {
    let mut conn = pool
        .acquire_async()
        .await
        .map_err(|error| crate::app::startup_db_failure("bootstrap.acquire", error))?;

    let mysql_lock_held = if matches!(dialect, SqlDialect::MySql | SqlDialect::MariaDb) {
        let row = conn
            .fetch_first_async(
                "SELECT GET_LOCK('vaelguard:bootstrap', 10) AS ok",
                QueryOptions::new().indexed([]),
            )
            .await
            .map_err(|error| crate::app::startup_db_failure("bootstrap.get_lock", error))?;
        require_mysql_lock_result(row, "bootstrap.get_lock")?;
        true
    } else {
        false
    };

    let result = async {
        let mut tx = conn
            .begin_async(TxOptions::default())
            .await
            .map_err(|error| crate::app::startup_db_failure("bootstrap.begin", error))?;

        match dialect {
            SqlDialect::Postgres => {
                // Fixed domain lock key serializing bootstrap across concurrent server starts.
                let lock_param = Parameter::new(DbType::I64, Value::I64(0x5647_424F_4F54_0001_i64))
                    .expect("i64 lock parameter");
                let _ = tx
                    .fetch_first_async(
                        "SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock(?1)) AS _l",
                        QueryOptions::new().indexed([]).bind(lock_param),
                    )
                    .await
                    .map_err(|_| StartupError::Query)?;
            }
            SqlDialect::Mssql => {
                // DBAPI alpha.4 rejects T-SQL local variables and multi-statement
                // batches in portable modes. This fixed lock batch stays native.
                let row = tx
                    .fetch_first_async(
                        "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = 'vaelguard:bootstrap', @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 10000; SELECT CAST(@r AS BIGINT) AS ok",
                        QueryOptions::new(),
                    )
                    .await
                    .map_err(|_| StartupError::Query)?;
                let code = row
                    .and_then(|r| r.read::<i64>("ok").ok())
                    .unwrap_or(-1);
                if code < 0 {
                    let _ = tx.rollback_async().await;
                    return Err(StartupError::Query);
                }
            }
            _ => {}
        }

        match bootstrap_tx(&mut *tx, dialect, settings).await {
            Ok(tenant) => {
                tx.commit_async()
                    .await
                    .map_err(|error| crate::app::startup_db_failure("bootstrap.commit", error))?;
                Ok(tenant)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }
    .await;

    if mysql_lock_held {
        let release = conn
            .fetch_first_async(
                "SELECT RELEASE_LOCK('vaelguard:bootstrap') AS ok",
                QueryOptions::new().indexed([]),
            )
            .await
            .map_err(|error| crate::app::startup_db_failure("bootstrap.release_lock", error))
            .and_then(|row| require_mysql_lock_result(row, "bootstrap.release_lock"));
        // A query failure makes the pinned MySQL provider discard this session.
        // Do not hide a failed release after an otherwise successful bootstrap.
        if result.is_ok() {
            release?;
        }
    }

    result
}

fn require_mysql_lock_result(row: Option<Row>, step: &'static str) -> Result<(), StartupError> {
    if row.and_then(|r| r.read::<i64>("ok").ok()) == Some(1) {
        Ok(())
    } else {
        tracing::error!(
            step,
            error_variant = "LockNotConfirmed",
            "database startup failed"
        );
        Err(StartupError::Query)
    }
}

/// Ensure the PostgreSQL store has a tenant and, once, a bootstrapped administrator inside a
/// single advisory-locked transaction over `vg_system_bootstrap`.
pub(crate) async fn bootstrap_postgres(
    pool: &dyn DbPool,
    settings: &Settings,
) -> Result<Id, StartupError> {
    bootstrap_network_db(pool, SqlDialect::Postgres, settings).await
}

pub(super) fn auth_now_param(
    dialect: SqlDialect,
    now: Timestamp,
) -> Result<Parameter, StartupError> {
    match dialect {
        SqlDialect::Sqlite | SqlDialect::LibSql | SqlDialect::D1 => {
            let s = format_rfc3339_micros(now).map_err(|_| StartupError::Query)?;
            Ok(text_parameter(&s))
        }
        SqlDialect::Postgres | SqlDialect::MySql | SqlDialect::MariaDb | SqlDialect::Mssql => {
            let micros = i64::try_from(now.unix_timestamp_nanos() / 1_000)
                .map_err(|_| StartupError::Query)?;
            Ok(Parameter::new(DbType::I64, Value::I64(micros)).expect("i64 timestamp parameter"))
        }
    }
}

async fn bootstrap_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    dialect: SqlDialect,
    settings: &Settings,
) -> Result<Id, StartupError> {
    let tenant = tenant_for_tx(conn, dialect).await.inspect_err(|error| {
        crate::app::log_startup_failure("bootstrap.tenant_and_roles", error);
    })?;
    // External-only deployments need a local vault tenant, not a password administrator.
    // Do not write the standalone bootstrap-complete marker here: a later switch back
    // to standalone must still require explicit administrator provisioning.
    if !settings.auth().mode.standalone_enabled() {
        return Ok(tenant);
    }

    if bootstrap_row_tx(conn)
        .await
        .inspect_err(|error| {
            crate::app::log_startup_failure("bootstrap.read_marker", error);
        })?
        .is_some()
    {
        return Ok(tenant);
    }

    if count_users_tx(conn, tenant).await? == 0 {
        create_administrator_tx(conn, dialect, settings, tenant)
            .await
            .inspect_err(|error| {
                crate::app::log_startup_failure("bootstrap.create_administrator", error);
            })?;
        return Ok(tenant);
    }

    if adopt_existing_administrator_tx(conn, tenant).await? {
        return Ok(tenant);
    }

    if recover_single_user_tx(conn, dialect, settings, tenant).await? {
        return Ok(tenant);
    }

    Err(StartupError::Auth(AuthError::Unauthorized))
}

async fn bootstrap_row_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
) -> Result<Option<Id>, StartupError> {
    conn.from("vg_system_bootstrap")
        .select("user_id")
        .where_eq("singleton", 1_i64)
        .first()
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| {
            let raw: Vec<u8> = row.read("user_id").map_err(|_| StartupError::Query)?;
            Id::from_slice(&raw).map_err(|_| StartupError::Query)
        })
        .transpose()
}

async fn write_bootstrap_row_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    user: Id,
) -> Result<(), StartupError> {
    if bootstrap_row_tx(conn).await?.is_some() {
        return Ok(());
    }
    let now_str = format_rfc3339_micros(Timestamp::now_utc()).map_err(|_| StartupError::Query)?;
    conn.insert_into("vg_system_bootstrap")
        .set("singleton", 1_i64)
        .set("user_id", id_parameter(user).value().clone())
        .set("completed_at", now_str)
        .execute()
        .await
        .map_err(|_| StartupError::Query)?;
    Ok(())
}

async fn tenant_for_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    dialect: SqlDialect,
) -> Result<Id, StartupError> {
    let existing = conn
        .from("auth_tenant")
        .select("id")
        .order_asc("created_at")
        .limit(1)
        .first()
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| read_id(&row).map_err(|_| StartupError::Query))
        .transpose()?;
    let tenant = if let Some(tenant) = existing {
        tenant
    } else {
        let tenant = Id::now_v7();
        let now_p = auth_now_param(dialect, Timestamp::now_utc())?;
        conn.insert_into("auth_tenant")
            .set("id", id_parameter(tenant).value().clone())
            .set("name", TENANT_NAME)
            .set("status", "active")
            .set("created_at", now_p.value().clone())
            .set("updated_at", now_p.value().clone())
            .execute()
            .await
            .map_err(|_| StartupError::Query)?;
        tenant
    };
    for role in SEEDED_ROLES {
        let exists = conn
            .from("auth_role")
            .where_eq("tenant_id", id_parameter(tenant).value().clone())
            .where_eq("name", role)
            .exists()
            .await
            .map_err(|_| StartupError::Query)?;
        if !exists {
            conn.insert_into("auth_role")
                .set("id", id_parameter(Id::now_v7()).value().clone())
                .set("tenant_id", id_parameter(tenant).value().clone())
                .set("name", role)
                .execute()
                .await
                .map_err(|_| StartupError::Query)?;
        }
    }
    Ok(tenant)
}

async fn count_users_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    tenant: Id,
) -> Result<i64, StartupError> {
    conn.from("auth_user")
        .where_eq("tenant_id", id_parameter(tenant).value().clone())
        .count()
        .await
        .map_err(|_| StartupError::Query)
}

async fn first_live_user_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    tenant: Id,
) -> Result<Option<(Id, String)>, StartupError> {
    conn.from("auth_user")
        .select(["id", "email"])
        .where_eq("tenant_id", id_parameter(tenant).value().clone())
        .where_null("deleted_at")
        .where_eq("status", "active")
        .order_asc("created_at")
        .limit(1)
        .first()
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| {
            let id = read_id(&row).map_err(|_| StartupError::Query)?;
            let email: String = row.read("email").map_err(|_| StartupError::Query)?;
            Ok((id, email))
        })
        .transpose()
}

fn password_profile(hash: &str) -> String {
    let phc_parameters = hash.split('$').nth(3).unwrap_or("");
    json!({ "phc_parameters": phc_parameters }).to_string()
}

async fn create_administrator_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    dialect: SqlDialect,
    settings: &Settings,
    tenant: Id,
) -> Result<(), StartupError> {
    let admin = match &settings.admin {
        Some(admin) => Admin {
            email: admin.email.clone(),
            password: admin.password.clone(),
        },
        None => admin_from_env()?,
    };
    let Admin { email, password } = admin;
    let email = normalized_email(&email)?;
    let hash = tokio::task::spawn_blocking(move || hash_password(password.as_bytes()))
        .await
        .map_err(|_| StartupError::Task)?
        .map_err(StartupError::Auth)?;
    let user_id = Id::now_v7();
    let now_p = auth_now_param(dialect, Timestamp::now_utc())?;
    conn.insert_into("auth_user")
        .set("id", id_parameter(user_id).value().clone())
        .set("tenant_id", id_parameter(tenant).value().clone())
        .set("email", email)
        .set("status", "active")
        .set("created_at", now_p.value().clone())
        .set("updated_at", now_p.value().clone())
        .execute()
        .await
        .map_err(|_| StartupError::Query)?;
    conn.insert_into("auth_password")
        .set("user_id", id_parameter(user_id).value().clone())
        .set("password_hash", &hash)
        .set("algorithm", "argon2id")
        .set("parameters", password_profile(&hash))
        .set("password_changed_at", now_p.value().clone())
        .execute()
        .await
        .map_err(|_| StartupError::Query)?;
    complete_administrator_access_tx(conn, tenant, user_id).await?;
    write_bootstrap_row_tx(conn, user_id).await
}

fn configured_admin_email(settings: &Settings) -> Result<Option<String>, StartupError> {
    let raw = settings
        .admin
        .as_ref()
        .map(|admin| admin.email.clone())
        .or_else(|| std::env::var(ADMIN_EMAIL_VARIABLE).ok());
    let Some(raw) = raw else {
        return Ok(None);
    };
    let normalized = normalized_email(&raw).map_err(StartupError::Auth)?;
    Ok(Some(normalized))
}

async fn recover_single_user_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    _dialect: SqlDialect,
    settings: &Settings,
    tenant: Id,
) -> Result<bool, StartupError> {
    if count_users_tx(conn, tenant).await? != 1 {
        return Ok(false);
    }
    let Some((user_id, user_email)) = first_live_user_tx(conn, tenant).await? else {
        return Ok(false);
    };
    let Some(expected_email) = configured_admin_email(settings)? else {
        return Err(StartupError::MissingAdmin);
    };
    if user_email != expected_email {
        return Err(StartupError::Auth(AuthError::Unauthorized));
    }
    complete_administrator_access_tx(conn, tenant, user_id).await?;
    write_bootstrap_row_tx(conn, user_id).await?;
    Ok(true)
}

async fn adopt_existing_administrator_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    tenant: Id,
) -> Result<bool, StartupError> {
    let user = conn
        .from(tbl("auth_user").as_("u"))
        .select_expr(qcol("u", "id"))
        .inner_join(
            tbl("auth_membership").as_("m"),
            qcol("m", "user_id")
                .eq(qcol("u", "id"))
                .and(qcol("m", "tenant_id").eq(qcol("u", "tenant_id"))),
        )
        .inner_join(
            tbl("auth_membership_role").as_("mr"),
            qcol("mr", "membership_id").eq(qcol("m", "id")),
        )
        .inner_join(
            tbl("auth_role").as_("r"),
            qcol("r", "id")
                .eq(qcol("mr", "role_id"))
                .and(qcol("r", "tenant_id").eq(qcol("u", "tenant_id"))),
        )
        .where_eq(qcol("u", "tenant_id"), id_parameter(tenant).value().clone())
        .where_null(qcol("u", "deleted_at"))
        .where_eq(qcol("u", "status"), "active")
        .where_eq(qcol("m", "status"), "active")
        .where_eq(qcol("r", "name"), "admin")
        .order_asc(qcol("u", "created_at"))
        .limit(1)
        .first()
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| read_id(&row).map_err(|_| StartupError::Query))
        .transpose()?;
    let Some(user) = user else {
        return Ok(false);
    };
    write_bootstrap_row_tx(conn, user).await?;
    Ok(true)
}

#[allow(clippy::too_many_lines)]
async fn complete_administrator_access_tx<'session>(
    conn: &mut (dyn DbTransaction<'session> + 'session),
    tenant: Id,
    user: Id,
) -> Result<(), StartupError> {
    let user_active = conn
        .from("auth_user")
        .where_eq("id", id_parameter(user).value().clone())
        .where_eq("tenant_id", id_parameter(tenant).value().clone())
        .where_null("deleted_at")
        .where_eq("status", "active")
        .exists()
        .await
        .map_err(|_| StartupError::Query)?;
    if !user_active {
        return Err(StartupError::Auth(AuthError::Unauthorized));
    }
    let existing = conn
        .from("auth_membership")
        .select(["id", "status"])
        .where_eq("tenant_id", id_parameter(tenant).value().clone())
        .where_eq("user_id", id_parameter(user).value().clone())
        .first()
        .await
        .map_err(|_| StartupError::Query)?
        .map(|row| {
            let id = read_id(&row).map_err(|_| StartupError::Query)?;
            let status: String = row.read("status").map_err(|_| StartupError::Query)?;
            let status = MembershipStatus::parse(&status).map_err(|_| StartupError::Query)?;
            Ok::<_, StartupError>((id, status))
        })
        .transpose()?;
    let membership_id = match existing {
        Some((id, MembershipStatus::Active)) => id,
        Some((id, MembershipStatus::Invited)) => {
            conn.update("auth_membership")
                .set("status", MembershipStatus::Active.as_str())
                .where_eq("id", id_parameter(id).value().clone())
                .where_eq("tenant_id", id_parameter(tenant).value().clone())
                .execute()
                .await
                .map_err(|_| StartupError::Query)?;
            id
        }
        Some((_, MembershipStatus::Suspended)) => {
            return Err(StartupError::Auth(AuthError::Unauthorized));
        }
        None => {
            let id = Id::now_v7();
            conn.insert_into("auth_membership")
                .set("id", id_parameter(id).value().clone())
                .set("tenant_id", id_parameter(tenant).value().clone())
                .set("user_id", id_parameter(user).value().clone())
                .set("status", MembershipStatus::Active.as_str())
                .execute()
                .await
                .map_err(|_| StartupError::Query)?;
            id
        }
    };
    for role_name in ["owner", "admin"] {
        let role_id = conn
            .from("auth_role")
            .select("id")
            .where_eq("tenant_id", id_parameter(tenant).value().clone())
            .where_eq("name", role_name)
            .first()
            .await
            .map_err(|_| StartupError::Query)?
            .ok_or(StartupError::Query)
            .and_then(|row| read_id(&row).map_err(|_| StartupError::Query))?;
        let exists = conn
            .from("auth_membership_role")
            .where_eq("membership_id", id_parameter(membership_id).value().clone())
            .where_eq("role_id", id_parameter(role_id).value().clone())
            .exists()
            .await
            .map_err(|_| StartupError::Query)?;
        if !exists {
            conn.insert_into("auth_membership_role")
                .set("membership_id", id_parameter(membership_id).value().clone())
                .set("role_id", id_parameter(role_id).value().clone())
                .execute()
                .await
                .map_err(|_| StartupError::Query)?;
        }
    }
    Ok(())
}

/// A stored identifier as a SQLite parameter.
pub(super) fn id_parameter(value: Id) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(value.as_bytes().to_vec()))
        .expect("matching bytes parameter")
}

/// A text parameter for SQLite queries.
pub(super) fn text_parameter(value: &str) -> Parameter {
    Parameter::new(DbType::Text, Value::Text(value.to_owned())).expect("matching text parameter")
}

/// Read a 16-byte identifier column.
pub(super) fn read_id(row: &Row) -> Result<Id, AuthError> {
    let raw: Vec<u8> = row.read("id").map_err(|_| AuthError::Store)?;
    Id::from_slice(&raw).map_err(|_| AuthError::Store)
}
