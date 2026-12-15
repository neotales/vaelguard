//! Durable JIT orchestration. All mutations use native indexed parameters.
//! Pending insertion and approval consumption share a transaction and a write
//! lock with target revocation; provider calls never run inside that transaction.
#![allow(clippy::missing_errors_doc)]
use crate::params::{
    map_db_error, read_bool, read_bytes32, read_id, read_opt_id, read_opt_ts, read_ts, read_u64,
};
use neotales_dbapi::query::prelude::{Expr, Insert, Query, Select, Update, col};
use neotales_dbapi::{DbType, Dialect, Pool, QueryOptions, Row, TxOptions, Value};
use serde::{Serialize, Serializer};
use std::sync::Arc;
use vaelguard_core::{Id, StoreError, StoreFormat, Timestamp, VaultSlug, validate_uuid_v7};
use vaelguard_jit::TargetConfig;

trait Field: Sized {
    fn bind(&self) -> Result<Expr, StoreError>;
    fn read(row: &Row, name: &str) -> Result<Self, StoreError>;
}

macro_rules! field {
    ($ty:ty, $bind:expr, $read:expr) => {
        impl Field for $ty {
            fn bind(&self) -> Result<Expr, StoreError> {
                ($bind)(self)
            }
            fn read(row: &Row, name: &str) -> Result<Self, StoreError> {
                ($read)(row, name)
            }
        }
    };
}
fn id(v: Id) -> Expr {
    Expr::Param(Value::Bytes(v.as_bytes().to_vec()))
}
fn ts(v: Timestamp) -> Result<Expr, StoreError> {
    Ok(Expr::Param(Value::I64(
        vaelguard_core::timestamp_to_unix_micros(v)?,
    )))
}
fn num(v: u64) -> Result<Expr, StoreError> {
    Ok(Expr::Param(Value::I64(
        i64::try_from(v).map_err(|_| StoreError::Invalid)?,
    )))
}
field!(Id, |v: &Id| Ok(id(*v)), read_id);
field!(
    String,
    |v: &String| Ok(Expr::Param(Value::Text(v.clone()))),
    |r: &Row, n| r.read(n).map_err(map_db_error)
);
field!(u64, |v: &u64| num(*v), read_u64);
field!(
    bool,
    |v: &bool| Ok(Expr::Param(Value::I64(i64::from(*v)))),
    read_bool
);
field!(
    [u8; 32],
    |v: &[u8; 32]| Ok(Expr::Param(Value::Bytes(v.to_vec()))),
    read_bytes32
);
field!(Timestamp, |v: &Timestamp| ts(*v), read_ts);
field!(
    Option<Timestamp>,
    |v: &Option<Timestamp>| v.map_or(Ok(Expr::Param(Value::Null(DbType::I64))), ts),
    read_opt_ts
);
field!(
    Option<Id>,
    |v: &Option<Id>| Ok(v.map_or(Expr::Param(Value::Null(DbType::Bytes)), id)),
    read_opt_id
);
field!(
    Option<String>,
    |v: &Option<String>| Ok(v
        .as_ref()
        .map_or(Expr::Param(Value::Null(DbType::Text)), |v| Expr::Param(
            Value::Text(v.clone())
        ))),
    |r: &Row, n| r.read(n).map_err(map_db_error)
);
field!(
    Option<u64>,
    |v: &Option<u64>| v.map_or(Ok(Expr::Param(Value::Null(DbType::I64))), num),
    |r: &Row, n| {
        let v: Option<i64> = r.read(n).map_err(map_db_error)?;
        v.map(|v| u64::try_from(v).map_err(|_| StoreError::Corrupt))
            .transpose()
    }
);
field!(
    Option<[u8; 32]>,
    |v: &Option<[u8; 32]>| Ok(
        v.map_or(Expr::Param(Value::Null(DbType::Bytes)), |v| Expr::Param(
            Value::Bytes(v.to_vec())
        ))
    ),
    |r: &Row, n| {
        let value: Option<Vec<u8>> = r.read(n).map_err(map_db_error)?;
        value
            .map(|v| v.try_into().map_err(|_| StoreError::Corrupt))
            .transpose()
    }
);
fn serialize_ts<S: Serializer>(v: &Timestamp, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&vaelguard_core::format_rfc3339_micros(*v).map_err(serde::ser::Error::custom)?)
}
#[allow(clippy::ref_option)]
fn serialize_opt_ts<S: Serializer>(v: &Option<Timestamp>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.serialize_some(
            &vaelguard_core::format_rfc3339_micros(*v).map_err(serde::ser::Error::custom)?,
        ),
        None => s.serialize_none(),
    }
}
mod sealed {
    pub trait Sealed {}
}
/// Closed metadata-only row set.
pub trait Record: sealed::Sealed + Sized {
    /// Static table name.
    const TABLE: &'static str;
    /// Decode a database row.
    fn from_row(row: &Row) -> Result<Self, StoreError>;
    /// Validated insertion.
    fn insert(&self) -> Result<Insert, StoreError>;
}
macro_rules! record {
    ($name:ident,$table:literal,{$($(#[$attr:meta])* $f:ident:$ty:ty),* $(,)?},$v:ident => $valid:expr) => {
        #[doc = concat!("Non-secret ",stringify!($name)," record.")]
        #[derive(Debug,Clone,Serialize)]
        pub struct $name {
            /// Row identity.
            pub id: Id,
            /// Scope identity.
            pub scope_id: Id,
            $(#[doc = stringify!($f)] $(#[$attr])* pub $f:$ty,)*
        }
        impl sealed::Sealed for $name {}
        impl Record for $name {
            const TABLE: &'static str = $table;
            fn from_row(row: &Row) -> Result<Self,StoreError> {
                Ok(Self { id:read_id(row,"id")?,scope_id:read_id(row,"scope_id")?, $($f:<$ty as Field>::read(row,stringify!($f))?,)* })
            }
            fn insert(&self) -> Result<Insert,StoreError> {
                let $v = self;
                if !validate_uuid_v7(self.id) || self.scope_id.is_nil() || !($valid) { return Err(StoreError::Invalid); }
                let mut q = Insert::into(Self::TABLE).set("id",id(self.id)).set("scope_id",id(self.scope_id));
                $(q = q.set(stringify!($f),self.$f.bind()?);)*
                Ok(q)
            }
        }
    };
}
/// Runtime credential references are names, never values.
#[must_use]
pub fn credential_env_valid(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.as_bytes()[0].is_ascii_alphabetic()
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
record!(JitTarget,"vault_jit_target",{
    name:String, target_kind:String, config_json:String, credential_env:Option<String>,
    approval_required:bool, max_ttl_secs:u64, status:String,
    #[serde(serialize_with="serialize_ts")] created_at:Timestamp,
    #[serde(serialize_with="serialize_ts")] updated_at:Timestamp,
    #[serde(serialize_with="serialize_opt_ts")] revoked_at:Option<Timestamp>, row_version:u64
},v => VaultSlug::parse(&v.name).is_ok() && v.name.len() <= 64
    && v.credential_env.as_deref().is_none_or(credential_env_valid)
    && v.config().is_ok() && v.status == "active" && v.revoked_at.is_none() && v.row_version == 0);
impl JitTarget {
    /// Validate persisted configuration and its redundant indexed constraints.
    pub fn config(&self) -> Result<TargetConfig, StoreError> {
        let c =
            TargetConfig::parse(self.config_json.as_bytes()).map_err(|_| StoreError::Invalid)?;
        let k = serde_json::to_value(c.kind()).map_err(|_| StoreError::Invalid)?;
        let value = serde_json::to_value(&c).map_err(|_| StoreError::Invalid)?;
        if k.as_str() != Some(&self.target_kind)
            || value["max_ttl_secs"].as_u64() != Some(self.max_ttl_secs)
            || self.max_ttl_secs
                > if self.target_kind == "ssh_vm" {
                    43200
                } else {
                    3600
                }
        {
            return Err(StoreError::Invalid);
        }
        Ok(c)
    }
}
record!(JitRequest,"vault_jit_request",{
    target_id:Id, requester_kind:String, requester_id:Id, reason:String, requested_ttl_secs:u64,
    status:String, approver_id:Option<Id>,
    #[serde(serialize_with="serialize_opt_ts")] decided_at:Option<Timestamp>,
    #[serde(serialize_with="serialize_ts")] created_at:Timestamp,
    #[serde(serialize_with="serialize_ts")] updated_at:Timestamp, row_version:u64
},v => !v.reason.is_empty() && v.reason.len() <= 512 && !v.reason.chars().any(char::is_control)
    && v.status == "pending" && v.approver_id.is_none() && v.decided_at.is_none() && v.row_version == 0);
record!(JitLease,"vault_jit_lease",{
    target_id:Id, request_id:Option<Id>, #[serde(skip)] endpoint_fingerprint:Option<[u8;32]>, principal_kind:String, principal_id:Id, external_username:String,
    lease_kind:String, ssh_ca_id:Option<Id>, ssh_cert_serial:Option<u64>,
    #[serde(serialize_with="serialize_ts")] expires_at:Timestamp,
    #[serde(serialize_with="serialize_opt_ts")] revoked_at:Option<Timestamp>,
    status:String, #[serde(skip)] credential_hash:[u8;32],
    #[serde(serialize_with="serialize_ts")] created_at:Timestamp,
    #[serde(serialize_with="serialize_ts")] updated_at:Timestamp, row_version:u64
},v => v.status == "pending" && v.revoked_at.is_none() && v.external_username.len() <= 64
    && v.expires_at > v.created_at && v.ssh_cert_serial.is_none() && v.credential_hash == [0;32] && v.row_version == 0);

fn render(q: &dyn Query, d: Dialect) -> Result<(String, QueryOptions), StoreError> {
    let b = q.render(d).map_err(map_db_error)?;
    Ok((
        b.sql().to_owned(),
        QueryOptions::new().bind_all(b.parameters()),
    ))
}
async fn lock(tx: &mut dyn neotales_dbapi::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_async(
        "UPDATE vault_meta SET updated_at = updated_at WHERE singleton = 1",
        QueryOptions::new(),
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}
async fn get_tx<R: Record>(
    tx: &mut dyn neotales_dbapi::Transaction<'_>,
    scope_id: Id,
    key: Id,
    d: Dialect,
) -> Result<R, StoreError> {
    let q = Select::from_table(R::TABLE)
        .select_all()
        .where_eq("scope_id", id(scope_id))
        .where_eq("id", id(key));
    let (sql, opts) = render(&q, d)?;
    R::from_row(
        &tx.fetch_first_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?,
    )
}
async fn insert<R: Record>(
    tx: &mut dyn neotales_dbapi::Transaction<'_>,
    r: &R,
    d: Dialect,
) -> Result<(), StoreError> {
    let (sql, opts) = render(&r.insert()?, d)?;
    tx.execute_async(&sql, opts).await.map_err(map_db_error)?;
    Ok(())
}
/// Portable vault-only persistence.
#[derive(Clone)]
pub struct JitStore {
    pool: Arc<dyn Pool>,
    dialect: Dialect,
    store_format: StoreFormat,
}
impl JitStore {
    /// Fence a provider operation with the same lock order as SSH publication.
    /// The caller holds this transaction until provider dispatch has completed.
    pub async fn lock_operation(
        &self,
        tx: &mut dyn neotales_dbapi::Transaction<'_>,
        scope_id: Id,
        key: Id,
    ) -> Result<JitLease, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        lock(tx).await?;
        let q = Update::table(JitLease::TABLE)
            .set("updated_at", col("updated_at"))
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key));
        let (sql, opts) = render(&q, self.dialect)?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::NotFound);
        }
        get_tx(tx, scope_id, key, self.dialect).await
    }
    /// Durable cleanup intent. A failed revoke remains due independently of
    /// credential expiry. Active/pending plus `revoked_at` means cleanup requested.
    pub async fn request_cleanup(
        &self,
        scope_id: Id,
        key: Id,
        now: Timestamp,
        automatic_now: Option<Timestamp>,
    ) -> Result<bool, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let current: JitLease = get_tx(&mut *tx, scope_id, key, self.dialect).await?;
        if matches!(current.status.as_str(), "revoked" | "expired")
            || automatic_now.is_some_and(|due| {
                current.revoked_at.is_none()
                    && current.expires_at > due
                    && (current.status != "pending"
                        || current.updated_at > due - time::Duration::seconds(30))
            })
        {
            tx.commit_async().await.map_err(map_db_error)?;
            return Ok(false);
        }
        let q = Update::table(JitLease::TABLE)
            .set("revoked_at", ts(now)?)
            .set("updated_at", ts(now)?)
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key))
            .where_in("status", ["pending", "active"])
            .where_null("revoked_at");
        let (sql, opts) = render(&q, self.dialect)?;
        tx.execute_async(&sql, opts).await.map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(true)
    }
    /// Finalize an authoritatively reloaded and locked lease only after cleanup.
    pub async fn finish_operation(
        &self,
        tx: &mut dyn neotales_dbapi::Transaction<'_>,
        r: &JitLease,
        expired: bool,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let q = Update::table(JitLease::TABLE)
            .set("status", if expired { "expired" } else { "revoked" })
            .set("revoked_at", ts(now)?)
            .set("updated_at", ts(now)?)
            .where_eq("scope_id", id(r.scope_id))
            .where_eq("id", id(r.id))
            .where_eq("status", r.status.as_str());
        let (sql, opts) = render(&q, self.dialect)?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
    /// Idempotent linked SSH revocation while holding the issuance fence.
    pub async fn revoke_ssh_operation(
        &self,
        tx: &mut dyn neotales_dbapi::Transaction<'_>,
        scope_id: Id,
        ca: Id,
        serial: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let q = Select::from_table("vault_ssh_cert")
            .select("status")
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("serial", num(serial)?);
        let (sql, opts) = render(&q, self.dialect)?;
        let row = tx
            .fetch_first_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::Corrupt)?;
        let status: String = row.read("status").map_err(map_db_error)?;
        if status == "revoked" {
            return Ok(());
        }
        if status != "good" {
            return Err(StoreError::Corrupt);
        }
        let q = Update::table("vault_ssh_cert")
            .set("status", "revoked")
            .set("revoked_at", ts(now)?)
            .set("updated_at", ts(now)?)
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("serial", num(serial)?)
            .where_eq("status", "good");
        let (sql, opts) = render(&q, self.dialect)?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
    /// Use the vault pool, never a target database pool (remote-server topology).
    #[must_use]
    pub fn new(pool: Arc<dyn Pool>, dialect: Dialect) -> Self {
        Self::with_store_format(pool, dialect, StoreFormat::RemoteServer)
    }

    /// Construct with an explicit store format. Operations on
    /// [`StoreFormat::LocalSqlite`] fail with [`StoreError::Unsupported`].
    #[must_use]
    pub fn with_store_format(
        pool: Arc<dyn Pool>,
        dialect: Dialect,
        store_format: StoreFormat,
    ) -> Self {
        Self {
            pool,
            dialect,
            store_format,
        }
    }

    /// Physical store topology carried by this handle.
    #[must_use]
    pub const fn store_format(&self) -> StoreFormat {
        self.store_format
    }
    /// Scope-scoped point lookup.
    pub async fn get<R: Record>(&self, scope_id: Id, key: Id) -> Result<R, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let q = Select::from_table(R::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key));
        let (sql, opts) = render(&q, self.dialect)?;
        R::from_row(
            &s.fetch_first_async(&sql, opts)
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::NotFound)?,
        )
    }
    /// Bounded keyset pagination.
    pub async fn list<R: Record>(
        &self,
        scope_id: Id,
        after: Option<Id>,
        limit: u64,
    ) -> Result<Vec<R>, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if !(1..=500).contains(&limit) {
            return Err(StoreError::Invalid);
        }
        let mut q = Select::from_table(R::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .order_asc("id")
            .limit(limit);
        if let Some(after) = after {
            q = q.where_expr(col("id").gt(id(after)));
        }
        self.fetch(&q).await
    }
    async fn fetch<R: Record>(&self, q: &Select) -> Result<Vec<R>, StoreError> {
        let (sql, opts) = render(q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        s.fetch_all_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .iter()
            .map(R::from_row)
            .collect()
    }
    /// Create an immutable target configuration.
    pub async fn create_target(&self, r: &JitTarget) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        // MySQL/MariaDB do not implement partial unique indexes. Enforce the
        // live-name invariant under the same portable singleton write fence.
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let q = Select::from_table(JitTarget::TABLE)
            .select("id")
            .where_eq("scope_id", id(r.scope_id))
            .where_eq("name", r.name.as_str())
            .where_null("revoked_at");
        let (sql, opts) = render(&q, self.dialect)?;
        if tx
            .fetch_first_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let (sql, opts) = render(&r.insert()?, self.dialect)?;
        tx.execute_async(&sql, opts).await.map_err(map_db_error)?;
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Soft revoke, serialized with issuance reservations.
    pub async fn revoke_target(
        &self,
        scope_id: Id,
        key: Id,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let q = Update::table(JitTarget::TABLE)
            .set("status", "revoked")
            .set("revoked_at", ts(now)?)
            .set("updated_at", ts(now)?)
            .set("row_version", col("row_version").plus(1_i64))
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key))
            .where_null("revoked_at");
        let (sql, opts) = render(&q, self.dialect)?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Create a pending request only on a live target.
    pub async fn create_request(&self, r: &JitRequest) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let target: JitTarget = get_tx(&mut *tx, r.scope_id, r.target_id, self.dialect).await?;
        if target.status != "active" || r.requested_ttl_secs > target.max_ttl_secs {
            return Err(StoreError::Denied);
        }
        target
            .config()?
            .clamp_ttl(r.requested_ttl_secs)
            .map_err(|_| StoreError::Invalid)?;
        insert(&mut *tx, r, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Atomic pending -> approved/denied; self-approval is denied in persistence too.
    pub async fn decide(
        &self,
        scope_id: Id,
        key: Id,
        approver: Id,
        approve: bool,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let r: JitRequest = get_tx(&mut *tx, scope_id, key, self.dialect).await?;
        if approve && r.requester_id == approver {
            return Err(StoreError::Denied);
        }
        let target: JitTarget = get_tx(&mut *tx, scope_id, r.target_id, self.dialect).await?;
        if target.status != "active" {
            return Err(StoreError::Denied);
        }
        let q = Update::table(JitRequest::TABLE)
            .set("status", if approve { "approved" } else { "denied" })
            .set("approver_id", id(approver))
            .set("decided_at", ts(now)?)
            .set("updated_at", ts(now)?)
            .set("row_version", col("row_version").plus(1_i64))
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key))
            .where_eq("status", "pending");
        let (sql, opts) = render(&q, self.dialect)?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Commit the recovery row BEFORE dispatch. Approval is consumed in this
    /// same transaction and cannot be reused, including after provider failure.
    pub async fn reserve(&self, r: &JitLease, ttl: u64) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let target: JitTarget = get_tx(&mut *tx, r.scope_id, r.target_id, self.dialect).await?;
        if target.status != "active"
            || target.revoked_at.is_some()
            || target.target_kind != r.lease_kind
            || ttl == 0
            || ttl > target.max_ttl_secs
            || r.expires_at
                > r.created_at
                    + time::Duration::seconds(i64::try_from(ttl).map_err(|_| StoreError::Invalid)?)
        {
            return Err(StoreError::Denied);
        }
        if target.approval_required || r.request_id.is_some() {
            let key = r.request_id.ok_or(StoreError::Denied)?;
            let request: JitRequest = get_tx(&mut *tx, r.scope_id, key, self.dialect).await?;
            if request.target_id != r.target_id
                || request.requester_id != r.principal_id
                || request.requester_kind != r.principal_kind
                || ttl > request.requested_ttl_secs
            {
                return Err(StoreError::Denied);
            }
            let q = Update::table(JitRequest::TABLE)
                .set("status", "consumed")
                .set("updated_at", ts(r.created_at)?)
                .set("row_version", col("row_version").plus(1_i64))
                .where_eq("scope_id", id(r.scope_id))
                .where_eq("id", id(key))
                .where_eq("status", "approved");
            let (sql, opts) = render(&q, self.dialect)?;
            if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
                return Err(StoreError::Conflict);
            }
        }
        insert(&mut *tx, r, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Activate only a pending reservation on a still-live target.
    pub async fn activate(
        &self,
        r: &JitLease,
        hash: [u8; 32],
        expires: Timestamp,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if expires > r.expires_at || expires <= now {
            return Err(StoreError::Invalid);
        }
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let target: JitTarget = get_tx(&mut *tx, r.scope_id, r.target_id, self.dialect).await?;
        if target.status != "active" {
            return Err(StoreError::Denied);
        }
        let q = Update::table(JitLease::TABLE)
            .set("status", "active")
            .set("credential_hash", hash.bind()?)
            .set("expires_at", ts(expires)?)
            .set("updated_at", ts(now)?)
            .where_eq("scope_id", id(r.scope_id))
            .where_eq("id", id(r.id))
            .where_eq("status", "pending")
            .where_null("revoked_at");
        let (sql, opts) = render(&q, self.dialect)?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Overdue active AND stale pending rows. Pending reservations are recovery
    /// work after a crash, never assumed successfully issued.
    pub async fn overdue(
        &self,
        now: Timestamp,
        after: Option<Id>,
    ) -> Result<Vec<JitLease>, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut q = Select::from_table(JitLease::TABLE)
            .select_all()
            .where_in("status", ["active", "pending"])
            .where_expr(
                col("expires_at")
                    .le(ts(now)?)
                    .or(col("revoked_at").is_not_null())
                    .or(col("status")
                        .eq("pending")
                        .and(col("updated_at").le(ts(now - time::Duration::seconds(30))?))),
            )
            .order_asc("id")
            .limit(500);
        if let Some(after) = after {
            q = q.where_expr(col("id").gt(id(after)));
        }
        self.fetch(&q).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_insert_bindings_are_native_in_seven_dialects() {
        let scope_id = Id::now_v7();
        let now = vaelguard_core::floor_micros(Timestamp::now_utc()).unwrap();
        let target = JitTarget {
            id:Id::now_v7(),scope_id,name:"postgres".into(),target_kind:"postgres".into(),
            config_json:r#"{"max_ttl_secs":3600,"provider":{"kind":"postgres","config":{"endpoint_id":"appdb","database":"appdb","grant_roles":["readonly"]}}}"#.into(),
            credential_env:Some("JIT_DB_URL".into()),approval_required:true,max_ttl_secs:3600,
            status:"active".into(),created_at:now,updated_at:now,revoked_at:None,row_version:0,
        };
        let request = JitRequest {
            id: Id::now_v7(),
            scope_id,
            target_id: target.id,
            requester_kind: "user".into(),
            requester_id: Id::now_v7(),
            reason: "maintenance".into(),
            requested_ttl_secs: 60,
            status: "pending".into(),
            approver_id: None,
            decided_at: None,
            created_at: now,
            updated_at: now,
            row_version: 0,
        };
        let lease = JitLease {
            id: Id::now_v7(),
            scope_id,
            target_id: target.id,
            request_id: Some(request.id),
            endpoint_fingerprint: Some([1; 32]),
            principal_kind: "user".into(),
            principal_id: request.requester_id,
            external_username: "vg_jit_0123456789abcdef01234567".into(),
            lease_kind: "postgres".into(),
            ssh_ca_id: None,
            ssh_cert_serial: None,
            expires_at: now + time::Duration::seconds(60),
            revoked_at: None,
            status: "pending".into(),
            credential_hash: [0; 32],
            created_at: now,
            updated_at: now,
            row_version: 0,
        };
        for dialect in vaelguard_migrations::PORTABLE_DIALECTS {
            for insert in [
                target.insert().unwrap(),
                request.insert().unwrap(),
                lease.insert().unwrap(),
            ] {
                let built = insert.render(dialect).unwrap();
                let options = QueryOptions::new().bind_all(built.parameters());
                let (sql, params) = options.resolve_for_dialect(built.sql(), dialect).unwrap();
                assert_eq!(sql, built.sql());
                assert_eq!(params, built.parameters());
            }
        }
    }
}
