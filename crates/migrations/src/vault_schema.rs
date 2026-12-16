//! DB-agnostic Rust schema definitions for the clean-slate Mark 2 vault.
//!
//! This module is the single source of truth for `vaelguard`'s vault DDL
//! across SQLite, PostgreSQL, MySQL, MariaDB, MSSQL, libSQL/Turso, and
//! Cloudflare D1 (`vaelguard-vault/mark2`, `schema_family = 'vgmk2'`,
//! `schema_version = 1`). No `vault_*` table carries a hard SQL foreign key
//! into `auth_*`, keeping single-DB and split-DB deployments identical
//! across every provider.
//!
//! [`StoreFormat::LocalSqlite`] is strictly one vault in one scope per
//! database file: `vault_scope` and `vault` gain a `singleton` column
//! (`NOT NULL DEFAULT 1 UNIQUE CHECK (singleton = 1)`) so a second scope or
//! vault is impossible at the SQL engine level. [`StoreFormat::RemoteServer`]
//! is the single-instance multi-vault server layout and additionally
//! carries the member/sharing, access-policy, PKI/SSH-CA, JIT, and wrapping
//! tables consolidated from the former additive extensions. Agent policy
//! and token tables are shared: local `.vgdb` files carry them for the
//! local daemon's `AgentExec` path as well as the server.

use neotales_dbapi::Dialect;

use crate::schema::{CheckExpr, ColumnDef, OnDelete, TableBlueprint};

/// Physical store topology a vault schema is rendered for.
///
/// The value is persisted verbatim in `vault_meta.store_format` and in the
/// `vault_meta` seed row; offline clients refuse `remote_server` databases
/// and the server refuses `local_sqlite` databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoreFormat {
    /// Strictly one vault per local SQLite database (`.vgdb` / CLI /
    /// desktop / local `ssh-agent`).
    LocalSqlite,
    /// Single-instance multi-vault server deployment (one `vault_scope`,
    /// many `vault` rows), served over `/api/v1`.
    RemoteServer,
}

impl StoreFormat {
    /// Every supported store format.
    pub const ALL: [Self; 2] = [Self::LocalSqlite, Self::RemoteServer];

    /// Persisted `vault_meta.store_format` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalSqlite => "local_sqlite",
            Self::RemoteServer => "remote_server",
        }
    }
}

/// All shared vault tables present in both store formats, in dependency order.
pub const LOCAL_VAULT_TABLE_NAMES: [&str; 27] = [
    "vault_meta",
    "vault_scope",
    "vault",
    "vault_key_epoch",
    "vault_key_slot",
    "vault_local_unlock_slot",
    "vault_icon",
    "vault_group",
    "vault_secret_template",
    "vault_secret_template_field",
    "vault_secret_template_alias",
    "vault_key",
    "vault_cert",
    "vault_secret",
    "vault_secret_field",
    "vault_secret_tag",
    "vault_attachment_blob",
    "vault_attachment",
    "vault_secret_version",
    "vault_secret_version_field",
    "vault_secret_version_tag",
    "vault_secret_version_attachment",
    "vault_audit",
    "vault_change_log",
    "vault_sync_cursor",
    "vault_agent_policy",
    "vault_agent_token",
];

/// All vault tables in the `remote_server` format (shared core plus the
/// server-only member, policy, CA, JIT, and wrapping tables), in
/// dependency order.
pub const REMOTE_VAULT_TABLE_NAMES: [&str; 46] = [
    "vault_meta",
    "vault_scope",
    "vault",
    "vault_key_epoch",
    "vault_key_slot",
    "vault_local_unlock_slot",
    "vault_icon",
    "vault_group",
    "vault_secret_template",
    "vault_secret_template_field",
    "vault_secret_template_alias",
    "vault_key",
    "vault_cert",
    "vault_secret",
    "vault_secret_field",
    "vault_secret_tag",
    "vault_attachment_blob",
    "vault_attachment",
    "vault_secret_version",
    "vault_secret_version_field",
    "vault_secret_version_tag",
    "vault_secret_version_attachment",
    "vault_audit",
    "vault_change_log",
    "vault_sync_cursor",
    "vault_agent_policy",
    "vault_agent_token",
    "vault_member",
    "vault_member_group",
    "vault_member_group_member",
    "vault_grant",
    "vault_member_share",
    "vault_access_policy",
    "vault_access_policy_binding",
    "vault_kdbx_blob",
    "vault_pki_ca",
    "vault_pki_role",
    "vault_pki_cert",
    "vault_pki_crl",
    "vault_ssh_ca",
    "vault_ssh_role",
    "vault_ssh_cert",
    "vault_jit_target",
    "vault_jit_request",
    "vault_jit_lease",
    "vault_wrapped_response",
];

/// All vault tables managed by the `remote_server` schema, in dependency
/// order. Kept as the historical name for the full server table set; use
/// [`vault_table_names`] for a format-specific list.
pub const VAULT_TABLE_NAMES: &[&str] = &REMOTE_VAULT_TABLE_NAMES;

/// Return the vault table names for `format`, in dependency order.
#[must_use]
pub fn vault_table_names(format: StoreFormat) -> &'static [&'static str] {
    match format {
        StoreFormat::LocalSqlite => &LOCAL_VAULT_TABLE_NAMES,
        StoreFormat::RemoteServer => &REMOTE_VAULT_TABLE_NAMES,
    }
}

fn flag_col(name: &str, default_zero: bool) -> ColumnDef {
    let mut col = TableBlueprint::bigint(name)
        .not_null()
        .check(format!("{name} IN (0, 1)"));
    if default_zero {
        col = col.default_raw("0");
    }
    col
}

pub(crate) fn row_version_col() -> ColumnDef {
    TableBlueprint::bigint("row_version")
        .not_null()
        .default_raw("0")
        .check("row_version >= 0")
}

/// Mark 2 `I64` timestamp column (UTC Unix microseconds).
pub(crate) fn epoch_col(name: &str, required: bool) -> ColumnDef {
    let mut col = TableBlueprint::bigint(name).check(format!("{name} IS NULL OR {name} >= 0"));
    if required {
        col = col.not_null().default_raw("0");
    }
    col
}

/// Required `VarBinary` column with a byte-length window.
fn vb_col(name: &str, len: usize, min: usize, max: usize) -> ColumnDef {
    TableBlueprint::var_binary(name, len)
        .not_null()
        .check_expr(CheckExpr::ByteLenBetween(name.to_owned(), min, max))
}

/// Nullable `VarBinary` column with a byte-length window.
fn vb_opt_col(name: &str, len: usize, min: usize, max: usize) -> ColumnDef {
    TableBlueprint::var_binary(name, len).check_expr(CheckExpr::NullableByteLenBetween(
        name.to_owned(),
        min,
        max,
    ))
}

/// Bounded required text code column (`S(n)` shorthand).
fn code_col(name: &str, len: usize) -> ColumnDef {
    TableBlueprint::string(name, len)
        .not_null()
        .check_expr(CheckExpr::ByteLenBetween(name.to_owned(), 1, len))
}

/// Bounded optional text code column.
fn code_opt_col(name: &str, len: usize) -> ColumnDef {
    TableBlueprint::string(name, len).check_expr(CheckExpr::NullableByteLenBetween(
        name.to_owned(),
        1,
        len,
    ))
}

/// Required unbounded text column with a byte-length window. Used instead
/// of `String(n)` for `n > 450` so MSSQL `NVARCHAR(450)` clamping never
/// conflicts with the `CHECK` bound.
fn text_col(name: &str, len: usize) -> ColumnDef {
    TableBlueprint::text(name)
        .not_null()
        .check_expr(CheckExpr::ByteLenBetween(name.to_owned(), 1, len))
}

/// Nullable unbounded text column with a byte-length window (see
/// [`text_col`]).
fn text_opt_col(name: &str, len: usize) -> ColumnDef {
    TableBlueprint::nullable_text(name).check_expr(CheckExpr::NullableByteLenBetween(
        name.to_owned(),
        1,
        len,
    ))
}

fn actor_kind_col(name: &str) -> ColumnDef {
    TableBlueprint::string(name, 32)
        .not_null()
        .default_raw("'system'")
        .check(format!("{name} IN ('user', 'service_account', 'system')"))
}

/// Build all Mark 2 `vault_*` [`TableBlueprint`]s for `format` in
/// foreign-key dependency order.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn vault_blueprints(format: StoreFormat) -> Vec<TableBlueprint> {
    let mut tables = vec![
        vault_meta_bp(),
        vault_scope_bp(format),
        vault_bp(format),
        vault_key_epoch_bp(),
        vault_key_slot_bp(),
        vault_local_unlock_slot_bp(),
        vault_icon_bp(),
        vault_group_bp(),
        vault_secret_template_bp(),
        vault_secret_template_field_bp(),
        vault_secret_template_alias_bp(),
        vault_key_bp(),
        vault_cert_bp(),
        vault_secret_bp(),
        vault_secret_field_bp(),
        vault_secret_tag_bp(),
        vault_attachment_blob_bp(),
        vault_attachment_bp(),
        vault_secret_version_bp(),
        vault_secret_version_field_bp(),
        vault_secret_version_tag_bp(),
        vault_secret_version_attachment_bp(),
        vault_audit_bp(),
        vault_change_log_bp(),
        vault_sync_cursor_bp(),
        vault_agent_policy_bp(),
        vault_agent_token_bp(),
    ];
    if format == StoreFormat::RemoteServer {
        tables.extend([
            vault_member_bp(),
            vault_member_group_bp(),
            vault_member_group_member_bp(),
            vault_grant_bp(),
            vault_member_share_bp(),
        ]);
        tables.extend(crate::ext::access::blueprints());
        tables.extend(crate::ext::remote::blueprints());
        tables.extend(crate::ext::pki::blueprints());
        tables.extend(crate::ext::jit::blueprints());
        tables.extend(crate::ext::wrap::blueprints());
    }
    tables
}

/// Render all Mark 2 `vault_*` `CREATE TABLE` and `CREATE [UNIQUE] INDEX`
/// statements for `dialect` and `format`.
///
/// Returns `None` (fail-closed, emitting no SQL) when `dialect` is not in
/// [`crate::PORTABLE_DIALECTS`]; never panics.
#[must_use]
pub fn render_vault_schema(dialect: Dialect, format: StoreFormat) -> Option<String> {
    if !crate::schema::PORTABLE_DIALECTS.contains(&dialect) {
        return None;
    }
    vault_blueprints(format)
        .iter()
        .map(|bp| bp.render_create(dialect))
        .collect::<Option<Vec<_>>>()
        .map(|parts| parts.join("\n\n"))
}

/// Render the singleton `vault_meta` bootstrap `INSERT` for `dialect` and
/// `format` (`schema_family = 'vgmk2'`, `schema_version = 1`,
/// `min_reader_version = 1`).
///
/// Returns `None` (fail-closed, emitting no SQL) when `dialect` is not in
/// [`crate::PORTABLE_DIALECTS`]; never panics.
#[must_use]
pub fn render_vault_meta_seed(dialect: Dialect, format: StoreFormat) -> Option<String> {
    if !crate::schema::PORTABLE_DIALECTS.contains(&dialect) {
        return None;
    }
    let table = if dialect == Dialect::Postgres {
        "public.vault_meta"
    } else {
        "vault_meta"
    };
    Some(format!(
        "INSERT INTO {table} (singleton, schema_family, schema_version, min_reader_version, store_format, updated_at)\n\
         VALUES (1, 'vgmk2', 1, 1, '{}', 0);",
        format.as_str()
    ))
}

/// Render a `vault_meta` version update for `dialect`. Mark 2 is a
/// clean slate at `schema_version = 1`; this helper only exists so older
/// callers keep compiling and now preserve `min_reader_version = 1`.
///
/// Returns `None` (fail-closed, emitting no SQL) when `dialect` is not in
/// [`crate::PORTABLE_DIALECTS`]; never panics.
#[must_use]
pub fn render_vault_meta_version_update(dialect: Dialect, schema_version: i64) -> Option<String> {
    if !crate::schema::PORTABLE_DIALECTS.contains(&dialect) {
        return None;
    }
    let table = if dialect == Dialect::Postgres {
        "public.vault_meta"
    } else {
        "vault_meta"
    };
    Some(format!(
        "UPDATE {table} SET schema_version = {schema_version}, min_reader_version = 1, updated_at = 0 WHERE singleton = 1;"
    ))
}

/// Render `DROP TABLE` statements for all Mark 2 `vault_*` tables of
/// `format` in reverse dependency order.
///
/// Returns `None` (fail-closed, emitting no SQL) when `dialect` is not in
/// [`crate::PORTABLE_DIALECTS`]; never panics.
#[must_use]
pub fn render_vault_drop(dialect: Dialect, format: StoreFormat) -> Option<String> {
    if !crate::schema::PORTABLE_DIALECTS.contains(&dialect) {
        return None;
    }
    vault_blueprints(format)
        .iter()
        .rev()
        .map(|bp| bp.render_drop(dialect))
        .collect::<Option<Vec<_>>>()
        .map(|parts| parts.join("\n"))
}

/// Return every declared `remote_server` `vault_*` index name.
#[must_use]
pub fn vault_index_names() -> Vec<String> {
    vault_index_names_for(StoreFormat::RemoteServer)
}

/// Return every declared `vault_*` index name for `format`.
#[must_use]
pub fn vault_index_names_for(format: StoreFormat) -> Vec<String> {
    vault_blueprints(format)
        .into_iter()
        .flat_map(|bp| {
            bp.index_names()
                .map(ToOwned::to_owned)
                .collect::<Vec<String>>()
        })
        .collect()
}

fn vault_meta_bp() -> TableBlueprint {
    TableBlueprint::new("vault_meta")
        .column(
            TableBlueprint::bigint("singleton")
                .primary_key()
                .check("singleton = 1"),
        )
        .column(
            TableBlueprint::string("schema_family", 16)
                .not_null()
                .default_raw("'vgmk2'")
                .check("schema_family = 'vgmk2'"),
        )
        .column(
            TableBlueprint::bigint("schema_version")
                .not_null()
                .default_raw("1")
                .check("schema_version >= 1"),
        )
        .column(
            TableBlueprint::bigint("min_reader_version")
                .not_null()
                .default_raw("1")
                .check("min_reader_version >= 1 AND min_reader_version <= schema_version"),
        )
        .column(
            TableBlueprint::string("store_format", 16)
                .not_null()
                .check("store_format IN ('local_sqlite', 'remote_server')"),
        )
        .column(epoch_col("updated_at", true))
}

fn singleton_col() -> ColumnDef {
    TableBlueprint::bigint("singleton")
        .not_null()
        .default_raw("1")
        .unique()
        .check("singleton = 1")
}

fn vault_scope_bp(format: StoreFormat) -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault_scope")
        .column(
            TableBlueprint::uuid_bytes("id")
                .primary_key()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(
            code_col("flavor", 16)
                .default_raw("'user'")
                .check("flavor IN ('user', 'family', 'business')"),
        )
        .column(
            code_col("status", 16)
                .default_raw("'active'")
                .check("status IN ('active', 'suspended')"),
        )
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(row_version_col());
    if format == StoreFormat::LocalSqlite {
        bp = bp.column(singleton_col());
    }
    bp
}

fn vault_bp(format: StoreFormat) -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault")
        .column(
            TableBlueprint::uuid_bytes("id")
                .primary_key()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(
            TableBlueprint::uuid_bytes("scope_id")
                .not_null()
                .references("vault_scope", "id"),
        )
        .column(code_col("slug", 64))
        .column(TableBlueprint::text("name").not_null())
        .column(TableBlueprint::text("description"))
        .column(
            code_col("vault_kind", 16)
                .default_raw("'personal'")
                .check("vault_kind IN ('personal', 'shared', 'service')"),
        )
        .column(
            code_col("encryption_mode", 32)
                .default_raw("'server_sealed'")
                .check("encryption_mode IN ('server_sealed', 'client_e2ee_double')"),
        )
        .column(TableBlueprint::uuid_bytes("current_inner_key_id").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("current_outer_key_id"))
        .column(flag_col("rekey_required", true))
        .column(
            TableBlueprint::bigint("sync_seq")
                .not_null()
                .default_raw("0")
                .check("sync_seq >= 0"),
        )
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(epoch_col("deleted_at", false))
        .column(row_version_col())
        .unique_columns(["scope_id", "slug"])
        .unique_columns(["scope_id", "id"]);
    if format == StoreFormat::LocalSqlite {
        bp = bp.column(singleton_col());
    }
    bp
}

fn vault_key_epoch_bp() -> TableBlueprint {
    TableBlueprint::new("vault_key_epoch")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(code_col("layer", 16).check("layer IN ('inner', 'outer')"))
        .column(
            TableBlueprint::bigint("epoch")
                .not_null()
                .check("epoch >= 1"),
        )
        .column(epoch_col("created_at", true))
        .column(epoch_col("retired_at", false))
        .composite_primary_key(["vault_id", "id"])
        .unique_columns(["vault_id", "layer", "epoch"])
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
}

fn vault_key_slot_bp() -> TableBlueprint {
    TableBlueprint::new("vault_key_slot")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(TableBlueprint::uuid_bytes("key_id").not_null())
        .column(
            code_col("layer", 16).check("layer IN ('inner', 'outer')"),
        )
        .column(
            TableBlueprint::bigint("epoch")
                .not_null()
                .check("epoch >= 1"),
        )
        .column(
            code_col("principal_kind", 32)
                .check("principal_kind IN ('user', 'service_account', 'system', 'server_kek', 'recovery', 'local_mk')"),
        )
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("recipient_key_id"))
        .column(
            TableBlueprint::binary("wrapped_key")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("wrapped_key".to_owned(), 62)),
        )
        .column(
            code_col("status", 16)
                .default_raw("'active'")
                .check("status IN ('active', 'rotated', 'revoked')"),
        )
        .column(epoch_col("expires_at", false))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(epoch_col("revoked_at", false))
        .column(row_version_col())
        .composite_primary_key(["vault_id", "id"])
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["vault_id", "key_id"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_key_slot_epoch_lookup",
            ["vault_id", "layer", "epoch", "status"],
            false,
        )
        .index(
            "vault_key_slot_principal_lookup",
            ["vault_id", "principal_kind", "principal_id", "status"],
            false,
        )
}

fn vault_local_unlock_slot_bp() -> TableBlueprint {
    TableBlueprint::new("vault_local_unlock_slot")
        .column(
            TableBlueprint::uuid_bytes("id")
                .primary_key()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(code_col("slot_label", 128))
        .column(
            TableBlueprint::binary("factor_manifest")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween(
                    "factor_manifest".to_owned(),
                    2,
                    4096,
                )),
        )
        .column(TableBlueprint::binary("wrapped_local_mk"))
        .column(
            code_col("status", 16)
                .default_raw("'active'")
                .check("status IN ('active', 'revoked')"),
        )
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(epoch_col("revoked_at", false))
        .column(row_version_col())
        .table_check_expr(CheckExpr::DialectSpecific {
            sqlite: "(status = 'active' AND wrapped_local_mk IS NOT NULL AND length(wrapped_local_mk) >= 62) OR (status = 'revoked' AND wrapped_local_mk IS NULL)".to_owned(),
            postgres: "(status = 'active' AND wrapped_local_mk IS NOT NULL AND octet_length(wrapped_local_mk) >= 62) OR (status = 'revoked' AND wrapped_local_mk IS NULL)".to_owned(),
            other: Some("(status = 'active' AND wrapped_local_mk IS NOT NULL) OR (status = 'revoked' AND wrapped_local_mk IS NULL)".to_owned()),
        })
        .index("vault_local_unlock_slot_active", ["status"], false)
}

fn vault_icon_bp() -> TableBlueprint {
    TableBlueprint::new("vault_icon")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(code_col("id", 64))
        .column(
            code_col("kind", 16).check("kind IN ('built_in', 'custom_png')"),
        )
        .column(
            TableBlueprint::binary("png_bytes").check_expr(CheckExpr::NullableByteLenBetween(
                "png_bytes".to_owned(),
                67,
                131_072,
            )),
        )
        .column(
            TableBlueprint::bigint("width").check("width IS NULL OR width BETWEEN 1 AND 256"),
        )
        .column(
            TableBlueprint::bigint("height").check("height IS NULL OR height BETWEEN 1 AND 256"),
        )
        .column(
            TableBlueprint::fixed_binary("sha256", 32)
                .check_expr(CheckExpr::NullableByteLenEq("sha256".to_owned(), 32)),
        )
        .column(epoch_col("created_at", true))
        .composite_primary_key(["vault_id", "id"])
        .table_check(
            "(kind = 'built_in' AND png_bytes IS NULL AND width IS NULL AND height IS NULL AND sha256 IS NULL) OR (kind = 'custom_png' AND png_bytes IS NOT NULL AND width IS NOT NULL AND height IS NOT NULL AND sha256 IS NOT NULL)",
        )
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
}

fn vault_group_bp() -> TableBlueprint {
    TableBlueprint::new("vault_group")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(TableBlueprint::nullable_uuid_bytes("parent_id"))
        .column(TableBlueprint::uuid_bytes("parent_slot").not_null())
        .column(TableBlueprint::text("name").not_null())
        .column(vb_col("slug", 128, 1, 128))
        .column(code_opt_col("icon_id", 64))
        .column(
            TableBlueprint::bigint("sort_order")
                .not_null()
                .default_raw("0"),
        )
        .column(vb_col("full_prefix", 1024, 1, 1024))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(row_version_col())
        .composite_primary_key(["vault_id", "id"])
        .table_check_expr(CheckExpr::ZeroUuidSlot {
            nullable_col: "parent_id".to_owned(),
            slot_col: "parent_slot".to_owned(),
        })
        .unique_columns(["vault_id", "parent_slot", "slug"])
        .unique_columns(["vault_id", "full_prefix"])
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["vault_id", "parent_id"],
            "vault_group",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "icon_id"],
            "vault_icon",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_group_parent_order",
            ["vault_id", "parent_slot", "sort_order", "id"],
            false,
        )
}

fn vault_secret_template_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_template")
        .column(code_col("secret_type", 64))
        .column(
            TableBlueprint::bigint("revision")
                .not_null()
                .check("revision >= 1"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("owner_scope_id"))
        .column(TableBlueprint::text("display_name").not_null())
        .column(TableBlueprint::text("leaf_label").not_null())
        .column(TableBlueprint::text("value_label").not_null())
        .column(
            code_col("state", 16)
                .default_raw("'published'")
                .check("state IN ('published', 'retired')"),
        )
        .column(epoch_col("created_at", true))
        .composite_primary_key(["secret_type", "revision"])
        .foreign_key(
            ["owner_scope_id"],
            "vault_scope",
            ["id"],
            OnDelete::Restrict,
        )
}

fn vault_secret_template_field_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_template_field")
        .column(code_col("secret_type", 64))
        .column(TableBlueprint::bigint("revision").not_null())
        .column(code_col("field_key", 64))
        .column(
            code_col("target", 16)
                .check("target IN ('value', 'username', 'url', 'notes', 'custom')"),
        )
        .column(TableBlueprint::text("label").not_null())
        .column(code_col("type_hint", 32))
        .column(code_col("storage", 16).check("storage IN ('plain', 'sealed')"))
        .column(flag_col("required", true))
        .column(flag_col("featured", true))
        .column(
            TableBlueprint::bigint("sort_order")
                .not_null()
                .default_raw("0"),
        )
        .column(TableBlueprint::text("value_rule"))
        .composite_primary_key(["secret_type", "revision", "field_key"])
        .table_check(
            "storage = 'sealed' OR type_hint NOT IN ('secret', 'password', 'totp', 'hotp', 'passkey', 'recovery_codes')",
        )
        .table_check(
            "(target NOT IN ('value', 'notes') OR storage = 'sealed') AND (target NOT IN ('username', 'url') OR storage = 'plain')",
        )
        .foreign_key(
            ["secret_type", "revision"],
            "vault_secret_template",
            ["secret_type", "revision"],
            OnDelete::Restrict,
        )
}

fn vault_secret_template_alias_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_template_alias")
        .column(code_col("secret_type", 64))
        .column(TableBlueprint::bigint("revision").not_null())
        .column(code_col("alias", 64))
        .column(code_col("field_key", 64))
        .composite_primary_key(["secret_type", "revision", "alias"])
        .foreign_key(
            ["secret_type", "revision", "field_key"],
            "vault_secret_template_field",
            ["secret_type", "revision", "field_key"],
            OnDelete::Restrict,
        )
}

/// Data columns shared by `vault_secret` and `vault_secret_version`.
fn secret_columns() -> Vec<ColumnDef> {
    vec![
        TableBlueprint::uuid_bytes("vault_id").not_null(),
        TableBlueprint::uuid_bytes("id")
            .not_null()
            .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        TableBlueprint::nullable_uuid_bytes("group_id"),
        TableBlueprint::uuid_bytes("group_slot").not_null(),
        vb_col("leaf_key", 128, 1, 128),
        code_col("secret_type", 64),
        TableBlueprint::bigint("template_revision")
            .not_null()
            .check("template_revision >= 1"),
        TableBlueprint::text("url")
            .check_expr(CheckExpr::NullableByteLenMax("url".to_owned(), 2048)),
        vb_opt_col("url_origin", 320, 1, 320),
        TableBlueprint::text("username")
            .check_expr(CheckExpr::NullableByteLenMax("username".to_owned(), 1024)),
        TableBlueprint::bigint("sort_order")
            .not_null()
            .default_raw("0"),
        code_opt_col("icon_id", 64),
        row_version_col(),
        epoch_col("created_at", true),
        epoch_col("updated_at", true),
        epoch_col("deleted_at", false),
        epoch_col("expires_at", false),
        flag_col("disabled", true),
        actor_kind_col("created_by_kind"),
        TableBlueprint::nullable_uuid_bytes("created_by_id"),
        actor_kind_col("updated_by_kind"),
        TableBlueprint::nullable_uuid_bytes("updated_by_id"),
        TableBlueprint::binary("value_cipher")
            .not_null()
            .check_expr(CheckExpr::ByteLenMin("value_cipher".to_owned(), 1)),
        TableBlueprint::uuid_bytes("value_seal_id").not_null(),
        TableBlueprint::uuid_bytes("value_key_id").not_null(),
        TableBlueprint::nullable_uuid_bytes("value_outer_key_id"),
        TableBlueprint::binary("notes_cipher")
            .check_expr(CheckExpr::NullableByteLenMin("notes_cipher".to_owned(), 1)),
        TableBlueprint::nullable_uuid_bytes("notes_seal_id"),
        TableBlueprint::nullable_uuid_bytes("notes_key_id"),
        TableBlueprint::nullable_uuid_bytes("notes_outer_key_id"),
    ]
}

fn vault_secret_bp() -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault_secret");
    for col in secret_columns() {
        bp = bp.column(col);
    }
    bp.composite_primary_key(["vault_id", "id"])
        .table_check_expr(CheckExpr::ZeroUuidSlot {
            nullable_col: "group_id".to_owned(),
            slot_col: "group_slot".to_owned(),
        })
        .table_check(
            "(notes_cipher IS NULL AND notes_seal_id IS NULL AND notes_key_id IS NULL AND notes_outer_key_id IS NULL) OR (notes_cipher IS NOT NULL AND notes_seal_id IS NOT NULL AND notes_key_id IS NOT NULL)",
        )
        .unique_columns(["vault_id", "group_slot", "leaf_key"])
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["vault_id", "group_id"],
            "vault_group",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["secret_type", "template_revision"],
            "vault_secret_template",
            ["secret_type", "revision"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "value_key_id"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "notes_key_id"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_secret_list",
            ["vault_id", "group_slot", "sort_order", "id"],
            false,
        )
        .index("vault_secret_url_origin", ["vault_id", "url_origin"], false)
}

fn vault_secret_version_bp() -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault_secret_version");
    for col in secret_columns() {
        bp = bp.column(col);
    }
    bp.column(epoch_col("recorded_at", true))
        .composite_primary_key(["vault_id", "id", "row_version"])
        .table_check_expr(CheckExpr::ZeroUuidSlot {
            nullable_col: "group_id".to_owned(),
            slot_col: "group_slot".to_owned(),
        })
        .table_check(
            "(notes_cipher IS NULL AND notes_seal_id IS NULL AND notes_key_id IS NULL AND notes_outer_key_id IS NULL) OR (notes_cipher IS NOT NULL AND notes_seal_id IS NOT NULL AND notes_key_id IS NOT NULL)",
        )
        .foreign_key(
            ["vault_id", "id"],
            "vault_secret",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["secret_type", "template_revision"],
            "vault_secret_template",
            ["secret_type", "revision"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "value_key_id"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "notes_key_id"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_secret_version_history",
            ["vault_id", "id", "row_version"],
            false,
        )
}

/// Field columns shared by live and historical secret fields. When
/// `version` is set, `row_version` follows `secret_id` (snapshot keying).
fn field_columns(version: bool) -> Vec<ColumnDef> {
    let mut cols = vec![
        TableBlueprint::uuid_bytes("vault_id").not_null(),
        TableBlueprint::uuid_bytes("secret_id").not_null(),
    ];
    if version {
        cols.push(TableBlueprint::bigint("row_version").not_null());
    }
    cols.extend([
        TableBlueprint::uuid_bytes("field_id")
            .not_null()
            .check_expr(CheckExpr::NonZeroUuid("field_id".to_owned())),
        vb_col("field_key", 64, 1, 64),
        TableBlueprint::text("label"),
        code_col("type_hint", 32)
            .check("type_hint IN ('text', 'secret', 'password', 'date', 'number', 'totp', 'hotp', 'url', 'email', 'multiline', 'passkey', 'recovery_codes', 'ssh_public_key')"),
        TableBlueprint::bigint("sort_order")
            .not_null()
            .default_raw("0"),
        code_col("storage", 16).check("storage IN ('plain', 'sealed')"),
        TableBlueprint::text("plain_value"),
        TableBlueprint::fixed_binary("plain_digest", 32)
            .check_expr(CheckExpr::NullableByteLenEq("plain_digest".to_owned(), 32)),
        TableBlueprint::binary("sealed_value")
            .check_expr(CheckExpr::NullableByteLenMin("sealed_value".to_owned(), 1)),
        TableBlueprint::nullable_uuid_bytes("seal_id"),
        TableBlueprint::nullable_uuid_bytes("key_id"),
        TableBlueprint::nullable_uuid_bytes("outer_key_id"),
    ]);
    cols
}

const FIELD_STORAGE_CHECKS: [&str; 2] = [
    "(storage = 'plain' AND plain_value IS NOT NULL AND sealed_value IS NULL AND seal_id IS NULL AND key_id IS NULL AND outer_key_id IS NULL) OR (storage = 'sealed' AND plain_value IS NULL AND plain_digest IS NULL AND sealed_value IS NOT NULL AND seal_id IS NOT NULL AND key_id IS NOT NULL)",
    "storage = 'sealed' OR type_hint NOT IN ('secret', 'password', 'totp', 'hotp', 'passkey', 'recovery_codes')",
];

fn vault_secret_field_bp() -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault_secret_field");
    for col in field_columns(false) {
        bp = bp.column(col);
    }
    bp.composite_primary_key(["vault_id", "secret_id", "field_id"])
        .table_check(FIELD_STORAGE_CHECKS[0])
        .table_check(FIELD_STORAGE_CHECKS[1])
        .unique_columns(["vault_id", "secret_id", "field_key"])
        .foreign_key(
            ["vault_id", "secret_id"],
            "vault_secret",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_secret_field_lookup",
            ["vault_id", "field_key", "plain_digest", "secret_id"],
            false,
        )
}

fn vault_secret_version_field_bp() -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault_secret_version_field");
    for col in field_columns(true) {
        bp = bp.column(col);
    }
    bp.composite_primary_key(["vault_id", "secret_id", "row_version", "field_id"])
        .table_check(FIELD_STORAGE_CHECKS[0])
        .table_check(FIELD_STORAGE_CHECKS[1])
        .unique_columns(["vault_id", "secret_id", "row_version", "field_key"])
        .foreign_key(
            ["vault_id", "secret_id", "row_version"],
            "vault_secret_version",
            ["vault_id", "id", "row_version"],
            OnDelete::Restrict,
        )
}

fn vault_secret_tag_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_tag")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("secret_id").not_null())
        .column(vb_col("tag_key", 64, 1, 64))
        .column(vb_col("tag_value", 128, 1, 128))
        .composite_primary_key(["vault_id", "secret_id", "tag_key", "tag_value"])
        .foreign_key(
            ["vault_id", "secret_id"],
            "vault_secret",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_secret_tag_by_key",
            ["vault_id", "tag_key", "tag_value", "secret_id"],
            false,
        )
        .index(
            "vault_secret_tag_by_value",
            ["vault_id", "tag_value", "tag_key", "secret_id"],
            false,
        )
}

fn vault_secret_version_tag_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_version_tag")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("secret_id").not_null())
        .column(TableBlueprint::bigint("row_version").not_null())
        .column(vb_col("tag_key", 64, 1, 64))
        .column(vb_col("tag_value", 128, 1, 128))
        .composite_primary_key([
            "vault_id",
            "secret_id",
            "row_version",
            "tag_key",
            "tag_value",
        ])
        .foreign_key(
            ["vault_id", "secret_id", "row_version"],
            "vault_secret_version",
            ["vault_id", "id", "row_version"],
            OnDelete::Restrict,
        )
}

fn vault_attachment_blob_bp() -> TableBlueprint {
    TableBlueprint::new("vault_attachment_blob")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("secret_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("attachment_id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("attachment_id".to_owned())),
        )
        .column(TableBlueprint::uuid_bytes("seal_id").not_null())
        .column(TableBlueprint::uuid_bytes("key_id").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("outer_key_id"))
        .column(
            TableBlueprint::binary("ciphertext")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("ciphertext".to_owned(), 1)),
        )
        .composite_primary_key(["vault_id", "secret_id", "attachment_id", "seal_id"])
        .foreign_key(
            ["vault_id", "secret_id"],
            "vault_secret",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "key_id"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
}

/// Attachment manifest columns shared by live and historical tables.
fn attachment_columns(version: bool) -> Vec<ColumnDef> {
    let mut cols = vec![
        TableBlueprint::uuid_bytes("vault_id").not_null(),
        TableBlueprint::uuid_bytes("secret_id").not_null(),
    ];
    if version {
        cols.push(TableBlueprint::bigint("row_version").not_null());
    }
    cols.extend([
        TableBlueprint::uuid_bytes("attachment_id")
            .not_null()
            .check_expr(CheckExpr::NonZeroUuid("attachment_id".to_owned())),
        vb_col("name", 64, 1, 64),
        TableBlueprint::text("filename")
            .check_expr(CheckExpr::NullableByteLenMax("filename".to_owned(), 255)),
        TableBlueprint::text("media_type"),
        TableBlueprint::bigint("sort_order")
            .not_null()
            .default_raw("0"),
        TableBlueprint::bigint("byte_len")
            .not_null()
            .check("byte_len >= 0"),
        TableBlueprint::uuid_bytes("seal_id").not_null(),
    ]);
    cols
}

fn vault_attachment_bp() -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault_attachment");
    for col in attachment_columns(false) {
        bp = bp.column(col);
    }
    bp.composite_primary_key(["vault_id", "secret_id", "attachment_id"])
        .unique_columns(["vault_id", "secret_id", "name"])
        .foreign_key(
            ["vault_id", "secret_id"],
            "vault_secret",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "secret_id", "attachment_id", "seal_id"],
            "vault_attachment_blob",
            ["vault_id", "secret_id", "attachment_id", "seal_id"],
            OnDelete::Restrict,
        )
}

fn vault_secret_version_attachment_bp() -> TableBlueprint {
    let mut bp = TableBlueprint::new("vault_secret_version_attachment");
    for col in attachment_columns(true) {
        bp = bp.column(col);
    }
    bp.composite_primary_key(["vault_id", "secret_id", "row_version", "attachment_id"])
        .unique_columns(["vault_id", "secret_id", "row_version", "name"])
        .foreign_key(
            ["vault_id", "secret_id", "row_version"],
            "vault_secret_version",
            ["vault_id", "id", "row_version"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "secret_id", "attachment_id", "seal_id"],
            "vault_attachment_blob",
            ["vault_id", "secret_id", "attachment_id", "seal_id"],
            OnDelete::Restrict,
        )
}

fn vault_key_bp() -> TableBlueprint {
    TableBlueprint::new("vault_key")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(vb_col("name", 128, 1, 128))
        .column(TableBlueprint::text("description"))
        .column(
            code_col("key_usage", 32)
                .check("key_usage IN ('ssh', 'tls', 'signing', 'symmetric', 'age', 'pgp')"),
        )
        .column(code_opt_col("key_kind", 32))
        .column(
            code_col("visibility", 16).check("visibility IN ('public', 'private')"),
        )
        .column(code_col("algorithm", 64))
        .column(code_col("fingerprint", 64))
        .column(TableBlueprint::binary("public_blob"))
        .column(TableBlueprint::text("comment"))
        .column(TableBlueprint::binary("private_cipher"))
        .column(TableBlueprint::nullable_uuid_bytes("seal_id"))
        .column(TableBlueprint::nullable_uuid_bytes("key_id_dek"))
        .column(TableBlueprint::nullable_uuid_bytes("outer_key_id"))
        .column(epoch_col("revoked_at", false))
        .column(flag_col("disabled", true))
        .column(epoch_col("expires_at", false))
        .column(epoch_col("deleted_at", false))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(row_version_col())
        .composite_primary_key(["vault_id", "id"])
        .table_check(
            "(visibility = 'public' AND private_cipher IS NULL AND seal_id IS NULL AND key_id_dek IS NULL AND outer_key_id IS NULL) OR (visibility = 'private' AND private_cipher IS NOT NULL AND seal_id IS NOT NULL AND key_id_dek IS NOT NULL)",
        )
        .unique_columns(["vault_id", "name"])
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["vault_id", "key_id_dek"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
}

fn vault_cert_bp() -> TableBlueprint {
    TableBlueprint::new("vault_cert")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(vb_col("name", 128, 1, 128))
        .column(TableBlueprint::text("description"))
        .column(code_col("encoding", 32).check("encoding IN ('pem', 'der', 'openssh_cert')"))
        .column(code_col("fingerprint", 64))
        .column(text_col("subject", 512))
        .column(text_col("issuer", 512))
        .column(code_col("serial", 128))
        .column(epoch_col("not_before", true))
        .column(epoch_col("not_after", true))
        .column(TableBlueprint::nullable_uuid_bytes("key_id"))
        .column(
            TableBlueprint::binary("cert_cipher")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("cert_cipher".to_owned(), 1)),
        )
        .column(TableBlueprint::uuid_bytes("seal_id").not_null())
        .column(TableBlueprint::uuid_bytes("key_id_dek").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("outer_key_id"))
        .column(flag_col("disabled", true))
        .column(epoch_col("expires_at", false))
        .column(epoch_col("deleted_at", false))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(row_version_col())
        .composite_primary_key(["vault_id", "id"])
        .table_check("not_after >= not_before")
        .unique_columns(["vault_id", "name"])
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["vault_id", "key_id"],
            "vault_key",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "key_id_dek"],
            "vault_key_epoch",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
}

fn vault_audit_bp() -> TableBlueprint {
    TableBlueprint::new("vault_audit")
        .column(
            TableBlueprint::uuid_bytes("id")
                .primary_key()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(TableBlueprint::uuid_bytes("chain_scope").not_null())
        .column(
            TableBlueprint::bigint("chain_seq")
                .not_null()
                .check("chain_seq >= 1"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("scope_id"))
        .column(TableBlueprint::nullable_uuid_bytes("vault_id"))
        .column(
            code_col("actor_kind", 32)
                .check("actor_kind IN ('user', 'service_account', 'system', 'anonymous')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("actor_id"))
        .column(TableBlueprint::nullable_uuid_bytes("token_id"))
        .column(code_col("action", 128))
        .column(code_opt_col("subject_kind", 64))
        .column(TableBlueprint::nullable_uuid_bytes("subject_id"))
        .column(code_col("outcome", 16).check("outcome IN ('ok', 'denied', 'error')"))
        .column(code_opt_col("ip", 64))
        .column(text_opt_col("user_agent", 512))
        .column(code_opt_col("detail_code", 64))
        .column(
            TableBlueprint::fixed_binary("prev_hash", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("prev_hash".to_owned(), 32)),
        )
        .column(
            TableBlueprint::fixed_binary("entry_hash", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("entry_hash".to_owned(), 32)),
        )
        .column(epoch_col("created_at", true))
        .unique_columns(["chain_scope", "chain_seq"])
        .table_check_expr(CheckExpr::ZeroUuidSlot {
            nullable_col: "scope_id".to_owned(),
            slot_col: "chain_scope".to_owned(),
        })
        .index(
            "vault_audit_scope_time",
            ["scope_id", "created_at DESC", "id DESC"],
            false,
        )
        .index(
            "vault_audit_vault_time",
            ["vault_id", "created_at DESC", "id DESC"],
            false,
        )
}

fn vault_change_log_bp() -> TableBlueprint {
    TableBlueprint::new("vault_change_log")
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::bigint("sync_seq")
                .not_null()
                .check("sync_seq >= 1"),
        )
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("group_id"))
        .column(
            code_col("entity_kind", 32).check(
                "entity_kind IN ('vault', 'group', 'secret', 'secret_version', 'key_slot', 'cert', 'key', 'grant', 'attachment', 'icon', 'tag', 'agent_policy', 'member', 'template')",
            ),
        )
        .column(TableBlueprint::uuid_bytes("entity_id").not_null())
        .table_check_expr(CheckExpr::NonZeroUuid("entity_id".into()))
        .column(
            code_col("op", 16).check("op IN ('upsert', 'trash', 'restore', 'delete')"),
        )
        .column(epoch_col("created_at", true))
        .composite_primary_key(["vault_id", "sync_seq"])
        .foreign_key(
            ["scope_id"],
            "vault_scope",
            ["id"],
            OnDelete::Restrict,
        )
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .index(
            "vault_change_log_entity",
            ["scope_id", "vault_id", "entity_kind", "entity_id"],
            false,
        )
}

fn vault_sync_cursor_bp() -> TableBlueprint {
    TableBlueprint::new("vault_sync_cursor")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("device_id").not_null())
        .column(
            TableBlueprint::bigint("last_sync_seq")
                .not_null()
                .default_raw("0")
                .check("last_sync_seq >= 0"),
        )
        .column(epoch_col("last_synced_at", true))
        .composite_primary_key(["scope_id", "vault_id", "device_id"])
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
}

fn vault_member_bp() -> TableBlueprint {
    TableBlueprint::new("vault_member")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .column(code_col("role", 32))
        .column(
            code_col("state", 16)
                .default_raw("'active'")
                .check("state IN ('active', 'suspended', 'revoked')"),
        )
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(row_version_col())
        .composite_primary_key(["scope_id", "principal_id"])
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
}

fn vault_member_group_bp() -> TableBlueprint {
    TableBlueprint::new("vault_member_group")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(code_col("name", 128))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(row_version_col())
        .composite_primary_key(["scope_id", "id"])
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
}

fn vault_member_group_member_bp() -> TableBlueprint {
    TableBlueprint::new("vault_member_group_member")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(TableBlueprint::uuid_bytes("group_id").not_null())
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .composite_primary_key(["scope_id", "group_id", "principal_id"])
        .foreign_key(
            ["scope_id", "group_id"],
            "vault_member_group",
            ["scope_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["scope_id", "principal_id"],
            "vault_member",
            ["scope_id", "principal_id"],
            OnDelete::Restrict,
        )
}

fn vault_grant_bp() -> TableBlueprint {
    TableBlueprint::new("vault_grant")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(
            code_col("grant_scope", 16)
                .check("grant_scope IN ('vault', 'group', 'secret')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("group_id"))
        .column(TableBlueprint::nullable_uuid_bytes("secret_id"))
        .column(
            code_col("principal_kind", 32)
                .check("principal_kind IN ('user', 'group', 'service_account')"),
        )
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .column(
            code_col("effect", 16).check("effect IN ('allow', 'deny')"),
        )
        .column(
            TableBlueprint::text("permissions")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("permissions".to_owned(), 1, 2048)),
        )
        .column(epoch_col("expires_at", false))
        .column(actor_kind_col("granted_by_kind"))
        .column(TableBlueprint::nullable_uuid_bytes("granted_by_id"))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(epoch_col("revoked_at", false))
        .column(row_version_col())
        .composite_primary_key(["scope_id", "id"])
        .table_check(
            "(grant_scope = 'vault' AND group_id IS NULL AND secret_id IS NULL) OR (grant_scope = 'group' AND group_id IS NOT NULL AND secret_id IS NULL) OR (grant_scope = 'secret' AND group_id IS NULL AND secret_id IS NOT NULL)",
        )
        .foreign_key(
            ["scope_id"],
            "vault_scope",
            ["id"],
            OnDelete::Restrict,
        )
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["vault_id", "group_id"],
            "vault_group",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "secret_id"],
            "vault_secret",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_grant_principal",
            ["scope_id", "vault_id", "principal_kind", "principal_id"],
            false,
        )
}

fn vault_member_share_bp() -> TableBlueprint {
    TableBlueprint::new("vault_member_share")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(
            TableBlueprint::fixed_binary("token_digest", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("token_digest".to_owned(), 32)),
        )
        .column(TableBlueprint::uuid_bytes("issuer_principal_id").not_null())
        .column(TableBlueprint::uuid_bytes("recipient_principal_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(code_col("domain", 16).check("domain IN ('secret', 'cert', 'key')"))
        .column(TableBlueprint::uuid_bytes("item_id").not_null())
        .column(
            TableBlueprint::bigint("pinned_row_version")
                .not_null()
                .check("pinned_row_version >= 0"),
        )
        .column(
            TableBlueprint::text("projection_json")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween(
                    "projection_json".to_owned(),
                    1,
                    16384,
                )),
        )
        .column(epoch_col("created_at", true))
        .column(epoch_col("expires_at", true))
        .column(TableBlueprint::bigint("max_views").check("max_views IS NULL OR max_views >= 1"))
        .column(
            TableBlueprint::bigint("view_count")
                .not_null()
                .default_raw("0")
                .check("view_count >= 0"),
        )
        .column(epoch_col("revoked_at", false))
        .composite_primary_key(["scope_id", "id"])
        .table_check("expires_at > created_at")
        .table_check(
            "max_views IS NULL OR (max_views BETWEEN 1 AND 1000 AND view_count <= max_views)",
        )
        .unique_columns(["token_digest"])
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["scope_id", "issuer_principal_id"],
            "vault_member",
            ["scope_id", "principal_id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["scope_id", "recipient_principal_id"],
            "vault_member",
            ["scope_id", "principal_id"],
            OnDelete::Restrict,
        )
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .index(
            "vault_member_share_recipient",
            ["scope_id", "recipient_principal_id", "expires_at"],
            false,
        )
}

#[allow(clippy::too_many_lines)]
fn vault_agent_policy_bp() -> TableBlueprint {
    TableBlueprint::new("vault_agent_policy")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(code_col("name", 128))
        .column(text_opt_col("description", 512))
        .column(code_col("effect", 16).check("effect IN ('allow', 'deny')"))
        .column(TableBlueprint::nullable_uuid_bytes("group_id"))
        .column(flag_col("include_subgroups", true))
        .column(TableBlueprint::nullable_uuid_bytes("secret_id"))
        .column(text_opt_col("path_pattern", 1024))
        .column(vb_opt_col("tag_key", 64, 1, 64))
        .column(vb_opt_col("tag_value", 128, 1, 128))
        .column(
            TableBlueprint::text("allowed_fields")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween(
                    "allowed_fields".to_owned(),
                    2,
                    16384,
                )),
        )
        .column(flag_col("can_use", false))
        .column(flag_col("can_read_meta", false))
        .column(flag_col("can_reveal", false))
        .column(flag_col("can_write", false))
        .column(
            TableBlueprint::text("allowed_commands")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween(
                    "allowed_commands".to_owned(),
                    2,
                    16384,
                )),
        )
        .column(
            TableBlueprint::bigint("priority")
                .not_null()
                .default_raw("0"),
        )
        .column(flag_col("disabled", true))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(epoch_col("revoked_at", false))
        .column(row_version_col())
        .composite_primary_key(["scope_id", "id"])
        .table_check("tag_value IS NULL OR tag_key IS NOT NULL")
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .foreign_key(
            ["vault_id", "group_id"],
            "vault_group",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["vault_id", "secret_id"],
            "vault_secret",
            ["vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_agent_policy_vault",
            ["scope_id", "vault_id", "created_at"],
            false,
        )
}

fn vault_agent_token_bp() -> TableBlueprint {
    TableBlueprint::new("vault_agent_token")
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(code_col("label", 128))
        .column(
            code_col("token_prefix", 16)
                .check_expr(CheckExpr::ByteLenEq("token_prefix".to_owned(), 16)),
        )
        .column(
            TableBlueprint::fixed_binary("token_hash", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("token_hash".to_owned(), 32)),
        )
        .column(
            TableBlueprint::text("policy_ids")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("policy_ids".to_owned(), 38, 2048)),
        )
        .column(epoch_col("expires_at", false))
        .column(TableBlueprint::bigint("max_uses").check("max_uses IS NULL OR max_uses >= 1"))
        .column(
            TableBlueprint::bigint("used_count")
                .not_null()
                .default_raw("0")
                .check("used_count >= 0 AND (max_uses IS NULL OR used_count <= max_uses)"),
        )
        .column(epoch_col("last_used_at", false))
        .column(epoch_col("created_at", true))
        .column(epoch_col("revoked_at", false))
        .column(row_version_col())
        .composite_primary_key(["scope_id", "id"])
        .table_check("expires_at IS NULL OR expires_at > created_at")
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .index("vault_agent_token_prefix", ["token_prefix"], true)
        .index(
            "vault_agent_token_vault",
            ["scope_id", "vault_id", "created_at"],
            false,
        )
}

#[cfg(test)]
mod tests {
    use neotales_dbapi::Dialect;

    use crate::schema::{PORTABLE_DIALECTS, TableBlueprint};
    use crate::vault_schema::{
        LOCAL_VAULT_TABLE_NAMES, REMOTE_VAULT_TABLE_NAMES, StoreFormat, render_vault_drop,
        render_vault_meta_seed, render_vault_schema, vault_blueprints, vault_index_names,
        vault_index_names_for, vault_table_names,
    };

    #[test]
    fn blueprints_cover_mark2_tables_without_auth_fks() {
        for format in StoreFormat::ALL {
            let bps = vault_blueprints(format);
            let expected: &[&str] = match format {
                StoreFormat::LocalSqlite => &LOCAL_VAULT_TABLE_NAMES,
                StoreFormat::RemoteServer => &REMOTE_VAULT_TABLE_NAMES,
            };
            assert_eq!(bps.len(), expected.len(), "{format:?}");
            let names: Vec<&str> = bps.iter().map(TableBlueprint::name).collect();
            assert_eq!(names, expected, "{format:?}");
            assert_eq!(vault_table_names(format), expected);
            assert!(
                !vault_index_names_for(format).is_empty(),
                "{format:?} declares indexes"
            );

            for dialect in PORTABLE_DIALECTS {
                let ddl = render_vault_schema(dialect, format).expect("portable dialect renders");
                assert!(
                    !ddl.contains("REFERENCES auth_") && !ddl.contains("REFERENCES public.auth_"),
                    "vault_* must never carry SQL FKs into auth_* for {dialect:?}/{format:?}"
                );
                for table in expected {
                    assert!(
                        ddl.contains(&format!("CREATE TABLE {table} "))
                            || ddl.contains(&format!("CREATE TABLE public.{table} ")),
                        "missing table {table} for {dialect:?}/{format:?}"
                    );
                }
                for idx in vault_index_names_for(format) {
                    assert!(
                        ddl.contains(&format!("INDEX {idx} ON ")),
                        "missing index {idx} for {dialect:?}/{format:?}"
                    );
                }
                let drop_ddl =
                    render_vault_drop(dialect, format).expect("portable dialect renders");
                assert!(drop_ddl.contains("vault_meta"), "{dialect:?}/{format:?}");
                assert!(
                    drop_ddl.contains("vault_sync_cursor"),
                    "{dialect:?}/{format:?}"
                );
            }
        }
        assert_eq!(vault_blueprints(StoreFormat::LocalSqlite).len(), 27);
        assert_eq!(vault_blueprints(StoreFormat::RemoteServer).len(), 46);
        assert_eq!(
            vault_index_names(),
            vault_index_names_for(StoreFormat::RemoteServer)
        );

        // Singleton columns exist only in the local layout.
        let local = render_vault_schema(Dialect::Sqlite, StoreFormat::LocalSqlite)
            .expect("portable dialect renders");
        assert!(
            local.contains("singleton INTEGER NOT NULL UNIQUE DEFAULT 1 CHECK (singleton = 1)"),
            "{local}"
        );
        let remote = render_vault_schema(Dialect::Sqlite, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        assert!(
            !remote.contains("singleton INTEGER NOT NULL UNIQUE DEFAULT 1"),
            "{remote}"
        );
        assert!(remote.contains("CREATE TABLE vault_member "), "{remote}");

        // MySQL/MariaDB emit no partial WHERE clauses; MSSQL uses NO ACTION.
        let mysql = render_vault_schema(Dialect::MySql, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        assert!(!mysql.contains(") WHERE "), "{mysql}");
        assert!(mysql.contains("VARBINARY(1024)"), "{mysql}");
        assert!(mysql.contains("BINARY(16)"), "{mysql}");
        let sql_server = render_vault_schema(Dialect::Mssql, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        assert!(!sql_server.contains("ON DELETE RESTRICT"), "{sql_server}");
        assert!(sql_server.contains("ON DELETE NO ACTION"));
        assert!(sql_server.contains("VARBINARY(MAX)"), "{sql_server}");
        assert!(sql_server.contains("VARBINARY(1024)"), "{sql_server}");

        // Postgres qualifies every table reference and uses BYTEA.
        let pg = render_vault_schema(Dialect::Postgres, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        assert!(pg.contains("CREATE TABLE public.vault_meta"), "{pg}");
        assert!(pg.contains("BYTEA"), "{pg}");
        assert!(pg.contains("octet_length("), "{pg}");
        for unqualified in [
            "CREATE TABLE vault_",
            "REFERENCES vault_",
            " ON vault_",
            "INSERT INTO vault_",
            "UPDATE vault_",
        ] {
            assert!(
                !pg.contains(unqualified),
                "unqualified {unqualified} in Postgres DDL"
            );
        }
        let seed = render_vault_meta_seed(Dialect::Postgres, StoreFormat::LocalSqlite)
            .expect("portable dialect renders");
        assert!(seed.contains("INSERT INTO public.vault_meta"), "{seed}");
        assert!(seed.contains("'vgmk2', 1, 1, 'local_sqlite', 0"), "{seed}");
        let seed = render_vault_meta_seed(Dialect::Sqlite, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        assert!(seed.contains("'remote_server'"), "{seed}");
    }

    #[test]
    fn unsupported_dialect_renders_none_and_tightened_checks_are_present() {
        for format in StoreFormat::ALL {
            assert!(render_vault_schema(Dialect::ClickHouse, format).is_none());
            assert!(render_vault_drop(Dialect::ClickHouse, format).is_none());
            assert!(render_vault_meta_seed(Dialect::ClickHouse, format).is_none());
            for dialect in PORTABLE_DIALECTS {
                assert!(render_vault_schema(dialect, format).is_some());
                assert!(render_vault_drop(dialect, format).is_some());
                assert!(render_vault_meta_seed(dialect, format).is_some());
            }
        }
        let sqlite = render_vault_schema(Dialect::Sqlite, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        // FixedBinary blob guard on entity-id / digest columns.
        assert!(
            sqlite.contains("typeof(id) = 'blob' AND length(id) = 16"),
            "{sqlite}"
        );
        assert!(
            sqlite.contains(
                "(target NOT IN ('value', 'notes') OR storage = 'sealed') AND (target NOT IN ('username', 'url') OR storage = 'plain')"
            ),
            "{sqlite}"
        );
        assert!(
            sqlite.contains(
                "visibility = 'public' AND private_cipher IS NULL AND seal_id IS NULL AND key_id_dek IS NULL AND outer_key_id IS NULL"
            ),
            "{sqlite}"
        );
        assert!(
            sqlite.contains(
                "visibility = 'private' AND private_cipher IS NOT NULL AND seal_id IS NOT NULL AND key_id_dek IS NOT NULL"
            ),
            "{sqlite}"
        );
        assert!(
            sqlite.contains(
                "max_views IS NULL OR (max_views BETWEEN 1 AND 1000 AND view_count <= max_views)"
            ),
            "{sqlite}"
        );
        assert!(
            sqlite.contains(
                "FOREIGN KEY (vault_id, key_id_dek) REFERENCES vault_key_epoch(vault_id, id)"
            ),
            "{sqlite}"
        );
        // >450 columns are TEXT, never clamped NVARCHAR/VARCHAR(450).
        let mssql = render_vault_schema(Dialect::Mssql, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        for needle in [
            "subject NVARCHAR(MAX)",
            "issuer NVARCHAR(MAX)",
            "user_agent NVARCHAR(MAX)",
            "description NVARCHAR(MAX)",
            "path_pattern NVARCHAR(MAX)",
        ] {
            assert!(mssql.contains(needle), "{needle}: {mssql}");
        }
        assert!(!mssql.contains("NVARCHAR(450)"), "{mssql}");
    }
}
