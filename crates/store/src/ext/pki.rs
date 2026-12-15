//! Scope-bound PKI persistence. Issuer mutations serialize on the vault singleton.
//!
//! Revocation and CRL publication commit together; SSH serial selection, signing,
//! and insertion share the same transaction. No issuer key is stored in plaintext.
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]
use crate::params::{
    map_db_error, read_bool, read_bytes32, read_id, read_opt_id, read_opt_ts, read_ts, read_u64,
};
use neotales_dbapi::query::prelude::{Expr, Insert, Query, Select, Update, col};
use neotales_dbapi::{DbType, Dialect, Pool, QueryOptions, Row, RowLimit, TxOptions, Value};
use serde::{Serialize, Serializer};
use std::sync::Arc;
use vaelguard_core::{Id, StoreError, StoreFormat, Timestamp, validate_uuid_v7};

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
field!(Id, |v: &Id| Ok(id(*v)), read_id);
field!(Timestamp, |v: &Timestamp| ts_p(*v), read_ts);
field!(String, |v: &String| Ok(text(v)), |r: &Row, n| r
    .read(n)
    .map_err(map_db_error));
field!(Vec<u8>, |v: &Vec<u8>| Ok(bytes(v)), |r: &Row, n| r
    .read(n)
    .map_err(map_db_error));
field!([u8; 32], |v: &[u8; 32]| Ok(bytes(v)), read_bytes32);
field!(u64, |v: &u64| u64_p(*v), read_u64);
field!(bool, |v: &bool| Ok(bool_p(*v)), read_bool);
field!(Option<Id>, |v: &Option<Id>| Ok(opt_id(*v)), read_opt_id);
field!(
    Option<Timestamp>,
    |v: &Option<Timestamp>| opt_ts_p(*v),
    read_opt_ts
);
field!(
    Option<String>,
    |v: &Option<String>| Ok(opt_text(v.as_deref())),
    |r: &Row, n| r.read(n).map_err(map_db_error)
);
field!(
    Option<Vec<u8>>,
    |v: &Option<Vec<u8>>| Ok(opt_bytes(v.as_deref())),
    |r: &Row, n| r.read(n).map_err(map_db_error)
);
field!(
    Option<u64>,
    |v: &Option<u64>| match v {
        Some(v) => u64_p(*v),
        None => Ok(Expr::Param(Value::Null(DbType::I64))),
    },
    |r: &Row, n| {
        let v: Option<i64> = r.read(n).map_err(map_db_error)?;
        v.map(|v| u64::try_from(v).map_err(|_| StoreError::Corrupt))
            .transpose()
    }
);

fn id(v: Id) -> Expr {
    Expr::Param(Value::Bytes(v.as_bytes().to_vec()))
}
fn bytes(v: &[u8]) -> Expr {
    Expr::Param(Value::Bytes(v.to_vec()))
}
fn text(v: &str) -> Expr {
    Expr::Param(Value::Text(v.to_owned()))
}
fn bool_p(v: bool) -> Expr {
    Expr::Param(Value::I64(i64::from(v)))
}
fn u64_p(v: u64) -> Result<Expr, StoreError> {
    Ok(Expr::Param(Value::I64(
        i64::try_from(v).map_err(|_| StoreError::Invalid)?,
    )))
}
fn ts_p(v: Timestamp) -> Result<Expr, StoreError> {
    Ok(Expr::Param(Value::I64(
        vaelguard_core::timestamp_to_unix_micros(v)?,
    )))
}
fn opt_id(v: Option<Id>) -> Expr {
    v.map_or(Expr::Param(Value::Null(DbType::Bytes)), id)
}
fn opt_text(v: Option<&str>) -> Expr {
    v.map_or(Expr::Param(Value::Null(DbType::Text)), text)
}
fn opt_bytes(v: Option<&[u8]>) -> Expr {
    v.map_or(Expr::Param(Value::Null(DbType::Bytes)), bytes)
}
fn opt_ts_p(v: Option<Timestamp>) -> Result<Expr, StoreError> {
    v.map_or(Ok(Expr::Param(Value::Null(DbType::I64))), ts_p)
}

mod sealed {
    pub trait Sealed {}
}
/// Closed set of PKI row types. Table and column names are compile-time constants.
pub trait Record: sealed::Sealed + Sized + Send + Sync {
    /// Owned table.
    const TABLE: &'static str;
    /// Scope boundary.
    fn scope_id(&self) -> Id;
    /// Row identifier.
    fn id(&self) -> Id;
    /// Decode a typed row.
    fn from_row(row: &Row) -> Result<Self, StoreError>;
    /// Validated insert statement.
    fn insert(&self) -> Result<Insert, StoreError>;
    /// Column expressions for optimistic role replacement.
    fn fields(&self) -> Result<Vec<(&'static str, Expr)>, StoreError>;
}
macro_rules! record {
    ($(#[$meta:meta])* $name:ident, $table:literal, { $($(#[$attr:meta])* $f:ident: $ty:ty),* $(,)? }, $v:ident => $valid:expr) => {
        $(#[$meta])*
        #[derive(Clone, Serialize)]
        pub struct $name {
            /// Row identifier.
            pub id: Id,
            /// Scope boundary.
            pub scope_id: Id,
            $(
                #[doc = stringify!($f)]
                $(#[$attr])*
                pub $f: $ty,
            )*
        }
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).field("id", &self.id)
                    .field("key_material", &"[redacted]").finish_non_exhaustive()
            }
        }
        impl sealed::Sealed for $name {}
        impl Record for $name {
            const TABLE: &'static str = $table;
            fn scope_id(&self) -> Id { self.scope_id }
            fn id(&self) -> Id { self.id }
            fn from_row(row: &Row) -> Result<Self, StoreError> {
                Ok(Self { id: read_id(row, "id")?, scope_id: read_id(row, "scope_id")?,
                    $($f: <$ty as Field>::read(row, stringify!($f))?,)* })
            }
            fn insert(&self) -> Result<Insert, StoreError> {
                let $v = self;
                if !validate_uuid_v7(self.id) || self.scope_id.is_nil() || !($valid) {
                    return Err(StoreError::Invalid);
                }
                let mut q = Insert::into(Self::TABLE)
                    .set("id", id(self.id)).set("scope_id", id(self.scope_id));
                $(q = q.set(stringify!($f), self.$f.bind()?);)*
                Ok(q)
            }
            fn fields(&self) -> Result<Vec<(&'static str, Expr)>, StoreError> {
                Ok(vec![$((stringify!($f), self.$f.bind()?),)*])
            }
        }
    };
}
fn envelope(v: &[u8]) -> bool {
    (73..=65536).contains(&v.len()) && v.starts_with(b"VG01")
}
fn name(v: &str) -> bool {
    !v.is_empty() && v.len() <= 128 && !v.chars().any(char::is_control)
}
fn json(v: &str) -> bool {
    (2..=16384).contains(&v.len())
}
fn serialize_ts<S: Serializer>(value: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(
        &vaelguard_core::format_rfc3339_micros(*value).map_err(serde::ser::Error::custom)?,
    )
}
// Serde's serialize_with callback borrows the complete field type.
#[allow(clippy::ref_option)]
fn serialize_opt_ts<S: Serializer>(
    value: &Option<Timestamp>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_some(
            &vaelguard_core::format_rfc3339_micros(*value).map_err(serde::ser::Error::custom)?,
        ),
        None => serializer.serialize_none(),
    }
}

record!(
    /// Sealed X.509 CA; serialization and diagnostics exclude its key.
    PkiCa, "vault_pki_ca", {
        name: String, ca_level: String, parent_ca_id: Option<Id>, algorithm: String,
        cert_der: Vec<u8>, cert_sha256: [u8;32], serial: String, subject: String,
        #[serde(serialize_with = "serialize_ts")] not_before: Timestamp,
        #[serde(serialize_with = "serialize_ts")] not_after: Timestamp, path_len: Option<u64>,
        #[serde(skip)] ca_key_cipher: Vec<u8>, #[serde(skip)] kek_id: String,
        status: String, created_by_kind: String, created_by_id: Option<Id>,
        #[serde(serialize_with = "serialize_ts")] created_at: Timestamp,
        #[serde(serialize_with = "serialize_ts")] updated_at: Timestamp,
        #[serde(serialize_with = "serialize_opt_ts")] revoked_at: Option<Timestamp>, row_version: u64
    }, v => name(&v.name) && envelope(&v.ca_key_cipher) && v.row_version == 0 && v.status == "active" && v.revoked_at.is_none()
);
record!(
    /// X.509 issuance policy.
    PkiRole, "vault_pki_role", {
        ca_id: Id, name: String, ttl_secs: u64, max_ttl_secs: u64,
        algorithms_json: String, allowed_domains_json: String, allow_any_name: bool,
        server_flag: bool, client_flag: bool, status: String,
        #[serde(serialize_with = "serialize_ts")] created_at: Timestamp,
        #[serde(serialize_with = "serialize_ts")] updated_at: Timestamp,
        #[serde(serialize_with = "serialize_opt_ts")] revoked_at: Option<Timestamp>, row_version: u64
    }, v => name(&v.name) && json(&v.algorithms_json) && json(&v.allowed_domains_json)
        && v.row_version == 0 && v.status == "active" && v.revoked_at.is_none()
);
record!(
    /// Issued X.509 certificate. Optional encrypted subject key is never serialized.
    PkiCert, "vault_pki_cert", {
        ca_id: Id, role_id: Id, serial: String, cert_der: Vec<u8>, cert_sha256: [u8;32],
        subject: String, sans_json: String,
        #[serde(serialize_with = "serialize_ts")] not_before: Timestamp,
        #[serde(serialize_with = "serialize_ts")] not_after: Timestamp,
        #[serde(skip)] subject_key_cipher: Option<Vec<u8>>, #[serde(skip)] kek_id: Option<String>,
        status: String, #[serde(serialize_with = "serialize_opt_ts")] revoked_at: Option<Timestamp>, revocation_reason: Option<String>,
        #[serde(serialize_with = "serialize_ts")] created_at: Timestamp,
        #[serde(serialize_with = "serialize_ts")] updated_at: Timestamp
    }, v => json(&v.sans_json) && v.subject_key_cipher.as_deref().is_none_or(envelope)
        && v.subject_key_cipher.is_some() == v.kek_id.is_some() && v.status == "good" && v.revoked_at.is_none()
);
record!(
    /// Signed, append-only issuer-wide CRL.
    PkiCrl, "vault_pki_crl", {
        ca_id: Id, crl_seq: u64, crl_der: Vec<u8>, crl_sha256: [u8;32],
        #[serde(serialize_with = "serialize_ts")] this_update: Timestamp,
        #[serde(serialize_with = "serialize_ts")] next_update: Timestamp,
        #[serde(serialize_with = "serialize_ts")] created_at: Timestamp
    }, v => v.crl_seq > 0 && (64..=1_048_576).contains(&v.crl_der.len()) && v.next_update > v.this_update
);
record!(
    /// Sealed OpenSSH CA.
    SshCa, "vault_ssh_ca", {
        name: String, algorithm: String, public_key_wire: Vec<u8>, public_key_line: String,
        #[serde(skip)] ca_key_cipher: Vec<u8>, #[serde(skip)] kek_id: String,
        status: String, #[serde(serialize_with = "serialize_ts")] created_at: Timestamp,
        #[serde(serialize_with = "serialize_ts")] updated_at: Timestamp,
        #[serde(serialize_with = "serialize_opt_ts")] revoked_at: Option<Timestamp>, row_version: u64
    }, v => name(&v.name) && envelope(&v.ca_key_cipher) && v.row_version == 0 && v.status == "active" && v.revoked_at.is_none()
);
record!(
    /// OpenSSH issuance policy.
    SshRole, "vault_ssh_role", {
        ca_id: Id, name: String, cert_type: String, ttl_secs: u64, max_ttl_secs: u64,
        allowed_principals_json: String, allowed_extensions_json: String,
        force_command: Option<String>, source_address: Option<String>, status: String,
        #[serde(serialize_with = "serialize_ts")] created_at: Timestamp,
        #[serde(serialize_with = "serialize_ts")] updated_at: Timestamp,
        #[serde(serialize_with = "serialize_opt_ts")] revoked_at: Option<Timestamp>, row_version: u64
    }, v => name(&v.name) && json(&v.allowed_principals_json) && json(&v.allowed_extensions_json)
        && v.row_version == 0 && v.status == "active" && v.revoked_at.is_none()
);
record!(
    /// Signed OpenSSH certificate index; never contains a subject private key.
    SshCert, "vault_ssh_cert", {
        ca_id: Id, role_id: Id, serial: u64, cert_type: String, key_id: String,
        principals_json: String, valid_after: u64, valid_before: u64,
        force_command: Option<String>, source_address: Option<String>, cert_blob: Vec<u8>,
        status: String, #[serde(serialize_with = "serialize_opt_ts")] revoked_at: Option<Timestamp>,
        #[serde(serialize_with = "serialize_ts")] created_at: Timestamp,
        #[serde(serialize_with = "serialize_ts")] updated_at: Timestamp
    }, v => v.serial > 0 && json(&v.principals_json) && v.status == "good" && v.revoked_at.is_none()
);

/// Vault database extension, independent of identity storage.
#[derive(Clone)]
pub struct PkiStore {
    pool: Arc<dyn Pool>,
    dialect: Dialect,
    store_format: StoreFormat,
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
fn render(q: &dyn Query, dialect: Dialect) -> Result<(String, QueryOptions), StoreError> {
    let b = q.render(dialect).map_err(map_db_error)?;
    Ok((
        b.sql().to_owned(),
        QueryOptions::new().bind_all(b.parameters()),
    ))
}
/// Attach an explicit domain-sized row limit to a rendered query.
fn bounded(opts: QueryOptions, rows: usize, bytes: usize) -> Result<QueryOptions, StoreError> {
    Ok(opts.limit(RowLimit::new(rows, bytes).map_err(map_db_error)?))
}
async fn insert<R: Record>(
    tx: &mut dyn neotales_dbapi::Transaction<'_>,
    row: &R,
    d: Dialect,
) -> Result<(), StoreError> {
    let (sql, opts) = render(&row.insert()?, d)?;
    tx.execute_async(&sql, opts).await.map_err(map_db_error)?;
    Ok(())
}
async fn live(
    tx: &mut dyn neotales_dbapi::Transaction<'_>,
    table: &str,
    scope_id: Id,
    ca: Id,
    d: Dialect,
) -> Result<(), StoreError> {
    let q = Select::from_table(table)
        .select("id")
        .where_eq("scope_id", id(scope_id))
        .where_eq("id", id(ca))
        .where_eq("status", "active")
        .where_null("revoked_at");
    let (sql, opts) = render(&q, d)?;
    tx.fetch_first_async(&sql, opts)
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Denied)?;
    Ok(())
}
async fn budget(
    tx: &mut dyn neotales_dbapi::Transaction<'_>,
    table: &str,
    scope_id: Id,
    ca: Id,
    cap: u64,
    d: Dialect,
) -> Result<(), StoreError> {
    let q = Select::from_table(table)
        .select(Expr::count_all().as_("cnt"))
        .where_eq("scope_id", id(scope_id))
        .where_eq("ca_id", id(ca));
    let (sql, opts) = render(&q, d)?;
    let row = tx
        .fetch_first_async(&sql, opts)
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Corrupt)?;
    if read_u64(&row, "cnt")? >= cap {
        return Err(StoreError::Refused);
    }
    Ok(())
}
async fn live_role(
    tx: &mut dyn neotales_dbapi::Transaction<'_>,
    table: &str,
    scope_id: Id,
    role: Id,
    expected: u64,
    d: Dialect,
) -> Result<(), StoreError> {
    let q = Select::from_table(table)
        .select("id")
        .where_eq("scope_id", id(scope_id))
        .where_eq("id", id(role))
        .where_eq("row_version", u64_p(expected)?)
        .where_eq("status", "active")
        .where_null("revoked_at");
    let (sql, opts) = render(&q, d)?;
    tx.fetch_first_async(&sql, opts)
        .await
        .map_err(map_db_error)?
        .ok_or(StoreError::Conflict)?;
    Ok(())
}
impl PkiStore {
    /// Replace a live role using a validated revision-zero draft. Issuer and
    /// creation time are immutable; the persisted revision advances by one.
    pub async fn update_role<R: Record>(&self, draft: &R, expected: u64) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if !matches!(R::TABLE, "vault_pki_role" | "vault_ssh_role") {
            return Err(StoreError::Invalid);
        }
        draft.insert()?;
        let mut q = Update::table(R::TABLE)
            .where_eq("scope_id", id(draft.scope_id()))
            .where_eq("id", id(draft.id()))
            .where_eq("row_version", u64_p(expected)?)
            .where_null("revoked_at")
            .set(
                "row_version",
                u64_p(expected.checked_add(1).ok_or(StoreError::Invalid)?)?,
            );
        for (field, value) in draft.fields()? {
            match field {
                "ca_id" => q = q.where_eq(field, value),
                "row_version" | "created_at" | "revoked_at" => {}
                _ => q = q.set(field, value),
            }
        }
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Rename a live CA without modifying its immutable certificate/key pair.
    pub async fn rename_ca<R: Record>(
        &self,
        scope_id: Id,
        key: Id,
        new_name: &str,
        expected: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if !matches!(R::TABLE, "vault_pki_ca" | "vault_ssh_ca") || !name(new_name) {
            return Err(StoreError::Invalid);
        }
        let q = Update::table(R::TABLE)
            .set("name", new_name)
            .set("updated_at", ts_p(now)?)
            .set(
                "row_version",
                u64_p(expected.checked_add(1).ok_or(StoreError::Invalid)?)?,
            )
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key))
            .where_eq("row_version", u64_p(expected)?)
            .where_null("revoked_at");
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Use the vault pool, including when identity uses another database
    /// (remote-server topology).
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

    /// Whether rotating only legacy key slots would strand any CA envelopes.
    pub async fn has_ca_keys(&self) -> Result<bool, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        for table in [PkiCa::TABLE, SshCa::TABLE] {
            let q = Select::from_table(table).select("id").limit(1);
            let (sql, opts) = render(&q, self.dialect)?;
            if s.fetch_first_async(&sql, opts)
                .await
                .map_err(map_db_error)?
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// Bounded, indexed keyset listing for HTTP metadata endpoints.
    pub async fn list_page<R: Record>(
        &self,
        scope_id: Id,
        ca: Option<Id>,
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
        if let Some(ca) = ca {
            q = q.where_eq("ca_id", id(ca));
        }
        if let Some(after) = after {
            q = q.where_expr(col("id").gt(id(after)));
        }
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        s.fetch_all_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .iter()
            .map(R::from_row)
            .collect()
    }
    async fn status(
        &self,
        table: &str,
        scope_id: Id,
        ca: Id,
        serial: Expr,
    ) -> Result<&'static str, StoreError> {
        let q = Select::from_table(table)
            .select("status")
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("serial", serial);
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let Some(row) = s
            .fetch_first_async(&sql, opts)
            .await
            .map_err(map_db_error)?
        else {
            return Ok("unknown");
        };
        match row.read::<String>("status").map_err(map_db_error)?.as_str() {
            "good" => Ok("good"),
            "revoked" => Ok("revoked"),
            _ => Err(StoreError::Corrupt),
        }
    }
    /// Status-only lookup against the unique scope/issuer/serial index.
    pub async fn pki_status(
        &self,
        scope_id: Id,
        ca: Id,
        serial: &str,
    ) -> Result<&'static str, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        self.status(PkiCert::TABLE, scope_id, ca, text(serial))
            .await
    }
    /// Status-only SSH lookup. Missing serials are never reported good.
    pub async fn ssh_status(
        &self,
        scope_id: Id,
        ca: Id,
        serial: u64,
    ) -> Result<&'static str, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if serial > i64::MAX.unsigned_abs() {
            return Ok("unknown");
        }
        self.status(SshCert::TABLE, scope_id, ca, u64_p(serial)?)
            .await
    }
    /// Only revoked serials, not certificate blobs, for complete KRL publication.
    pub async fn revoked_ssh_serials(&self, scope_id: Id, ca: Id) -> Result<Vec<u64>, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let q = Select::from_table(SshCert::TABLE)
            .select("serial")
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("status", "revoked")
            .order_asc("serial");
        let (sql, opts) = render(&q, self.dialect)?;
        let opts = bounded(opts, 100_000, 8 * 1024 * 1024)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        s.fetch_all_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .iter()
            .map(|r| read_u64(r, "serial"))
            .collect()
    }
    /// Scope-bound point lookup.
    pub async fn get<R: Record>(&self, scope_id: Id, key: Id) -> Result<R, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let q = Select::from_table(R::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key));
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let row = s
            .fetch_first_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .ok_or(StoreError::NotFound)?;
        R::from_row(&row)
    }
    /// List scope rows, optionally restricted to an issuer.
    pub async fn list<R: Record>(
        &self,
        scope_id: Id,
        ca: Option<Id>,
    ) -> Result<Vec<R>, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut q = Select::from_table(R::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .order_asc("id");
        if let Some(ca) = ca {
            q = q.where_eq("ca_id", id(ca));
        }
        let (sql, opts) = render(&q, self.dialect)?;
        let opts = bounded(opts, 10_000, 32 * 1024 * 1024)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        s.fetch_all_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .iter()
            .map(R::from_row)
            .collect()
    }
    /// Insert a role or SSH CA. Certificates and CRLs use transactional methods below.
    pub async fn create<R: Record>(&self, row: &R) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if !matches!(
            R::TABLE,
            "vault_pki_role" | "vault_ssh_role" | "vault_ssh_ca"
        ) {
            return Err(StoreError::Invalid);
        }
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        insert(&mut *tx, row, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Atomically create a CA and its initial empty CRL.
    pub async fn create_ca(&self, ca: &PkiCa, crl: &PkiCrl) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if ca.scope_id != crl.scope_id || ca.id != crl.ca_id || crl.crl_seq != 1 {
            return Err(StoreError::Invalid);
        }
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        if let Some(parent) = ca.parent_ca_id {
            live(&mut *tx, PkiCa::TABLE, ca.scope_id, parent, self.dialect).await?;
        }
        insert(&mut *tx, ca, self.dialect).await?;
        insert(&mut *tx, crl, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Insert a newly issued leaf only while its issuer and role remain active.
    pub async fn issue(&self, cert: &PkiCert, role_version: u64) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        live(
            &mut *tx,
            PkiCa::TABLE,
            cert.scope_id,
            cert.ca_id,
            self.dialect,
        )
        .await?;
        live_role(
            &mut *tx,
            PkiRole::TABLE,
            cert.scope_id,
            cert.role_id,
            role_version,
            self.dialect,
        )
        .await?;
        // A 10,000-certificate issuer remains revocable even at worst-case
        // serial/reason size under the engine's complete 1 MiB CRL limit.
        budget(
            &mut *tx,
            PkiCert::TABLE,
            cert.scope_id,
            cert.ca_id,
            10_000,
            self.dialect,
        )
        .await?;
        insert(&mut *tx, cert, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)
    }
    /// Latest signed issuer-wide CRL.
    pub async fn latest_crl(&self, scope_id: Id, ca: Id) -> Result<PkiCrl, StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let q = Select::from_table(PkiCrl::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .order_desc("crl_seq")
            .limit(1);
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        PkiCrl::from_row(
            &s.fetch_first_async(&sql, opts)
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::NotFound)?,
        )
    }
    /// Refresh a CRL within one hour of expiry, rebuilding its complete revoked
    /// set under the same write lock and monotonically advancing the sequence.
    pub async fn refresh_crl<F>(&self, scope_id: Id, ca: Id, build: F) -> Result<PkiCrl, StoreError>
    where
        F: FnOnce(u64, Timestamp, &[PkiCert]) -> Result<PkiCrl, StoreError> + Send,
    {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let now = vaelguard_core::floor_micros(Timestamp::now_utc())?;
        let q = Select::from_table(PkiCrl::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .order_desc("crl_seq")
            .limit(1);
        let (sql, opts) = render(&q, self.dialect)?;
        let last = PkiCrl::from_row(
            &tx.fetch_first_async(&sql, opts)
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::NotFound)?,
        )?;
        if last.next_update > now + time::Duration::hours(1) && last.this_update <= now {
            tx.commit_async().await.map_err(map_db_error)?;
            return Ok(last);
        }
        let q = Select::from_table(PkiCert::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("status", "revoked");
        let (sql, opts) = render(&q, self.dialect)?;
        let opts = bounded(opts, 10_000, 32 * 1024 * 1024)?;
        let revoked = tx
            .fetch_all_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .iter()
            .map(PkiCert::from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let seq = last.crl_seq.checked_add(1).ok_or(StoreError::Invalid)?;
        if now < last.this_update {
            return Err(StoreError::Refused);
        }
        let crl = build(seq, now, &revoked)?;
        if crl.scope_id != scope_id
            || crl.ca_id != ca
            || crl.crl_seq != seq
            || crl.this_update > now
            || crl.next_update <= now
        {
            return Err(StoreError::Invalid);
        }
        insert(&mut *tx, &crl, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(crl)
    }
    /// Revoke and sign a complete CRL under a database write lock. A failed
    /// signer or insert rolls back both revocation and publication.
    pub async fn revoke_pki<F>(
        &self,
        scope_id: Id,
        ca: Id,
        serial: &str,
        reason: Option<&str>,
        build: F,
    ) -> Result<PkiCrl, StoreError>
    where
        F: FnOnce(u64, Timestamp, &[PkiCert]) -> Result<PkiCrl, StoreError> + Send,
    {
        super::ensure_remote_server(self.store_format)?;
        if reason.is_some_and(|v| {
            v.parse::<u8>()
                .map_or(true, |v| !matches!(v, 0..=6 | 9..=10))
        }) {
            return Err(StoreError::Invalid);
        }
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        let now = vaelguard_core::floor_micros(Timestamp::now_utc())?;
        let q = Update::table(PkiCert::TABLE)
            .set("status", "revoked")
            .set("revoked_at", ts_p(now)?)
            .set("updated_at", ts_p(now)?)
            .set("revocation_reason", opt_text(reason))
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("serial", serial)
            .where_eq("status", "good");
        let (sql, opts) = render(&q, self.dialect)?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        let q = Select::from_table(PkiCert::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("status", "revoked");
        let (sql, opts) = render(&q, self.dialect)?;
        let opts = bounded(opts, 10_000, 32 * 1024 * 1024)?;
        let revoked = tx
            .fetch_all_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .iter()
            .map(PkiCert::from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let q = Select::from_table(PkiCrl::TABLE)
            .select_all()
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .order_desc("crl_seq")
            .limit(1);
        let (sql, opts) = render(&q, self.dialect)?;
        let last = PkiCrl::from_row(
            &tx.fetch_first_async(&sql, opts)
                .await
                .map_err(map_db_error)?
                .ok_or(StoreError::Corrupt)?,
        )?;
        let seq = last.crl_seq.checked_add(1).ok_or(StoreError::Invalid)?;
        if now < last.this_update {
            return Err(StoreError::Refused);
        }
        let crl = build(seq, now, &revoked)?;
        if crl.scope_id != scope_id || crl.ca_id != ca || crl.crl_seq != seq {
            return Err(StoreError::Invalid);
        }
        insert(&mut *tx, &crl, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(crl)
    }
    /// Allocate a monotonic SSH serial and persist the self-verified certificate
    /// produced by the caller, atomically. Failed signing consumes no serial.
    pub async fn sign_ssh<F>(
        &self,
        scope_id: Id,
        ca: Id,
        role: Id,
        role_version: u64,
        build: F,
    ) -> Result<SshCert, StoreError>
    where
        F: FnOnce(u64) -> Result<SshCert, StoreError> + Send,
    {
        super::ensure_remote_server(self.store_format)?;
        self.sign_ssh_linked(scope_id, ca, role, role_version, None, build)
            .await
    }
    /// As `sign_ssh`, but atomically records the certificate serial on a pending
    /// JIT lease. A crash cannot strand a certificate outside the recovery index.
    #[allow(clippy::too_many_arguments)]
    pub async fn sign_ssh_linked<F>(
        &self,
        scope_id: Id,
        ca: Id,
        role: Id,
        role_version: u64,
        jit_lease: Option<Id>,
        build: F,
    ) -> Result<SshCert, StoreError>
    where
        F: FnOnce(u64) -> Result<SshCert, StoreError> + Send,
    {
        super::ensure_remote_server(self.store_format)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        live(&mut *tx, SshCa::TABLE, scope_id, ca, self.dialect).await?;
        live_role(
            &mut *tx,
            SshRole::TABLE,
            scope_id,
            role,
            role_version,
            self.dialect,
        )
        .await?;
        budget(
            &mut *tx,
            SshCert::TABLE,
            scope_id,
            ca,
            100_000,
            self.dialect,
        )
        .await?;
        let q = Select::from_table(SshCert::TABLE)
            .select("serial")
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .order_desc("serial")
            .limit(1);
        let (sql, opts) = render(&q, self.dialect)?;
        let seq = tx
            .fetch_first_async(&sql, opts)
            .await
            .map_err(map_db_error)?
            .map_or(Ok(0), |r| read_u64(&r, "serial"))?
            .checked_add(1)
            .ok_or(StoreError::Invalid)?;
        if let Some(lease) = jit_lease {
            let q = Update::table("vault_jit_lease")
                .set("ssh_cert_serial", u64_p(seq)?)
                .where_eq("scope_id", id(scope_id))
                .where_eq("id", id(lease))
                .where_eq("ssh_ca_id", id(ca))
                .where_eq("status", "pending")
                .where_null("revoked_at")
                .where_null("ssh_cert_serial");
            let (sql, opts) = render(&q, self.dialect)?;
            if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
                return Err(StoreError::Conflict);
            }
        }
        let cert = build(seq)?;
        if cert.scope_id != scope_id
            || cert.ca_id != ca
            || cert.role_id != role
            || cert.serial != seq
        {
            return Err(StoreError::Invalid);
        }
        insert(&mut *tx, &cert, self.dialect).await?;
        tx.commit_async().await.map_err(map_db_error)?;
        Ok(cert)
    }
    /// Atomic scope/issuer-bound SSH certificate revocation. An already
    /// revoked or missing serial returns a conflict without changing history.
    pub async fn revoke_ssh(
        &self,
        scope_id: Id,
        ca: Id,
        serial: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        let q = Update::table(SshCert::TABLE)
            .set("status", "revoked")
            .set("revoked_at", ts_p(now)?)
            .set("updated_at", ts_p(now)?)
            .where_eq("scope_id", id(scope_id))
            .where_eq("ca_id", id(ca))
            .where_eq("serial", u64_p(serial)?)
            .where_eq("status", "good");
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        if s.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
    /// Optimistic soft-revocation of CAs or roles; append-only certificate
    /// history is retained. No hard delete is exposed.
    pub async fn revoke<R: Record>(
        &self,
        scope_id: Id,
        key: Id,
        expected: u64,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        super::ensure_remote_server(self.store_format)?;
        if !matches!(
            R::TABLE,
            "vault_pki_ca" | "vault_pki_role" | "vault_ssh_ca" | "vault_ssh_role"
        ) {
            return Err(StoreError::Invalid);
        }
        let q = Update::table(R::TABLE)
            .set("status", "revoked")
            .set("revoked_at", ts_p(now)?)
            .set("updated_at", ts_p(now)?)
            .set("row_version", col("row_version").plus(1_i64))
            .where_eq("scope_id", id(scope_id))
            .where_eq("id", id(key))
            .where_eq("row_version", u64_p(expected)?)
            .where_null("revoked_at");
        let (sql, opts) = render(&q, self.dialect)?;
        let mut s = self.pool.acquire_async().await.map_err(map_db_error)?;
        let mut tx = s
            .begin_async(TxOptions::default())
            .await
            .map_err(map_db_error)?;
        lock(&mut *tx).await?;
        if tx.execute_async(&sql, opts).await.map_err(map_db_error)? != 1 {
            return Err(StoreError::Conflict);
        }
        tx.commit_async().await.map_err(map_db_error)
    }
}
