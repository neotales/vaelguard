//! Laravel Rust [`DbModel`] projections over `neotales-dbapi` (`FromRow` / `Table`) for
//! `vaelguard-server` identity, bootstrap, and vault metadata tables.

use neotales_dbapi::{DbError, ErrorKind, FromRow, Pool, Row, Value};
use serde::{Deserialize, Serialize};
use vaelguard_core::Id;
use vaelx_laravel_auth::models::id_query_value;
use vaelx_laravel_dbapi::{DbModel, Table};

pub use vaelx_laravel_auth::models::{
    VaelApiKeyModel, VaelGroupModel, VaelRoleModel, VaelTenantModel, VaelUserModel,
};

fn decode_id_value(value: &Value) -> Result<Id, DbError> {
    match value {
        Value::Uuid(bytes) => Ok(Id::from_bytes(*bytes)),
        Value::Bytes(bytes) => Id::from_slice(bytes).map_err(|_| DbError::new(ErrorKind::Decode)),
        Value::Text(text) => Id::parse_str(text).map_err(|_| DbError::new(ErrorKind::Decode)),
        Value::Null(_) => Err(DbError::new(ErrorKind::Null)),
        _ => Err(DbError::new(ErrorKind::WrongType)),
    }
}

fn find_cell<'a>(row: &'a Row, col: &str) -> Result<&'a Value, DbError> {
    let mut found: Option<&'a Value> = None;
    for (name, value) in row.columns() {
        if name == col {
            if found.is_some() {
                return Err(DbError::new(ErrorKind::Ambiguous));
            }
            found = Some(value);
        }
    }
    found.ok_or_else(|| DbError::new(ErrorKind::Missing))
}

fn decode_id(row: &Row, col: &str) -> Result<Id, DbError> {
    decode_id_value(find_cell(row, col)?)
}

/// Laravel [`DbModel`] projection for `auth_permission`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "auth_permission")]
pub struct VaelPermissionModel {
    /// Permission primary key (`UUIDv7`).
    #[db(primary_key)]
    pub id: Id,
    /// Owning tenant (`UUIDv7`).
    pub tenant_id: Id,
    /// Permission name.
    pub name: String,
}

impl FromRow for VaelPermissionModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        Ok(Self {
            id: decode_id(row, "id")?,
            tenant_id: decode_id(row, "tenant_id")?,
            name: row.get("name")?,
        })
    }
}

impl DbModel for VaelPermissionModel {
    type Key = Id;
    const TABLE: &'static str = "auth_permission";

    fn primary_key(&self) -> &Self::Key {
        &self.id
    }
}

impl VaelPermissionModel {
    /// List all permissions in `tenant_id` ordered by name.
    ///
    /// # Errors
    /// Returns [`DbError`] on query or decode failure.
    pub async fn list_for_tenant(pool: &dyn Pool, tenant_id: Id) -> Result<Vec<Self>, DbError> {
        Self::query(pool)
            .where_eq("tenant_id", id_query_value(pool, tenant_id))
            .order_asc("name")
            .get()
            .await
    }
}

/// Laravel [`DbModel`] projection for the singleton `vg_system_bootstrap` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "vg_system_bootstrap")]
pub struct VaultBootstrapModel {
    /// Singleton key (`1`).
    #[db(primary_key)]
    pub singleton: i64,
    /// Bootstrapped administrator account ID (`UUIDv7`).
    pub user_id: Id,
    /// RFC 3339 completion timestamp.
    pub completed_at: String,
}

impl FromRow for VaultBootstrapModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        Ok(Self {
            singleton: row.get("singleton")?,
            user_id: decode_id(row, "user_id")?,
            completed_at: row.get("completed_at")?,
        })
    }
}

impl DbModel for VaultBootstrapModel {
    type Key = i64;
    const TABLE: &'static str = "vg_system_bootstrap";
    const PRIMARY_KEY: &'static str = "singleton";

    fn primary_key(&self) -> &Self::Key {
        &self.singleton
    }
}

/// Non-secret Laravel [`DbModel`] projection for `vault` rows (zero secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Table)]
#[db(table = "vault")]
pub struct VaultSummaryModel {
    /// Vault primary key (`UUIDv7`).
    #[db(primary_key)]
    pub id: Id,
    /// Owning tenant (`UUIDv7`).
    pub tenant_id: Id,
    /// Validated vault slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Encryption mode (`server_sealed` / `client_e2ee_double`).
    pub encryption_mode: String,
    /// Creation timestamp string.
    pub created_at: String,
    /// Last update timestamp string.
    pub updated_at: String,
    /// Optional soft-delete timestamp.
    pub deleted_at: Option<String>,
}

impl FromRow for VaultSummaryModel {
    fn from_row(row: &Row) -> Result<Self, DbError> {
        let deleted_at = match find_cell(row, "deleted_at")? {
            Value::Null(_) => None,
            Value::Text(s) => Some(s.clone()),
            _ => return Err(DbError::new(ErrorKind::WrongType)),
        };
        Ok(Self {
            id: decode_id(row, "id")?,
            tenant_id: decode_id(row, "tenant_id")?,
            slug: row.get("slug")?,
            name: row.get("name")?,
            encryption_mode: row.get("encryption_mode")?,
            created_at: row.get("created_at")?,
            updated_at: row.get("updated_at")?,
            deleted_at,
        })
    }
}

impl DbModel for VaultSummaryModel {
    type Key = Id;
    const TABLE: &'static str = "vault";
    const CREATED_AT: Option<&'static str> = Some("created_at");
    const UPDATED_AT: Option<&'static str> = Some("updated_at");
    const DELETED_AT: Option<&'static str> = Some("deleted_at");

    fn primary_key(&self) -> &Self::Key {
        &self.id
    }
}
