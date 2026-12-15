//! DB-agnostic Rust schema definitions for all 27 `vault_*` tables and 51 indexes.
//!
//! This module is the single source of truth for `vaelguard`'s vault DDL across SQLite,
//! PostgreSQL, MySQL, MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1. No `vault_*` table
//! carries a hard SQL foreign key into `auth_*`, keeping single-DB and split-DB deployments
//! identical across every provider.

use neotales_dbapi::Dialect;

use crate::schema::{CheckExpr, ColumnDef, OnDelete, TableBlueprint};

/// All 27 vault tables managed by the `"vault"` migration ledger in dependency order.
pub const VAULT_TABLE_NAMES: [&str; 27] = [
    "vault_meta",
    "vault_encryption_policy",
    "vault_org_ca",
    "vault_org_ca_crl",
    "vault_principal_key",
    "vault",
    "vault_icons",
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
    "vault_secret_tags",
    "vault_secret_files",
    "vault_passkey_index",
    "vault_agent_policy",
    "vault_agent_token",
    "vault_local_factor_hint",
];

pub(crate) fn ts_col(name: &str, required: bool) -> ColumnDef {
    let sqlite = if required {
        format!(
            "{name} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'"
        )
    } else {
        format!(
            "{name} IS NULL OR {name} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]000Z'"
        )
    };
    let postgres = if required {
        format!(
            r"{name} ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}\.[0-9]{{6}}000Z$'"
        )
    } else {
        format!(
            r"{name} IS NULL OR {name} ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}\.[0-9]{{6}}000Z$'"
        )
    };
    let mut col = TableBlueprint::timestamp_text(name);
    if required {
        col = col.not_null();
    }
    col.check_expr(CheckExpr::DialectSpecific {
        sqlite,
        postgres,
        other: None,
    })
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

/// Build all 27 `vault_*` [`TableBlueprint`]s in foreign-key dependency order.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn vault_blueprints() -> Vec<TableBlueprint> {
    vec![
        vault_meta_bp(),
        vault_encryption_policy_bp(),
        vault_org_ca_bp(),
        vault_org_ca_crl_bp(),
        vault_principal_key_bp(),
        vault_bp(),
        vault_icons_bp(),
        vault_folder_bp(),
        vault_key_slot_bp(),
        vault_secrets_bp(),
        vault_secret_versions_bp(),
        vault_key_meta_bp(),
        vault_cert_meta_bp(),
        vault_login_index_bp(),
        vault_secret_links_bp(),
        vault_grant_bp(),
        vault_audit_bp(),
        vault_change_log_bp(),
        vault_sync_cursor_bp(),
        vault_local_unlock_slot_bp(),
        vault_sync_remote_bp(),
        vault_secret_tags_bp(),
        vault_secret_files_bp(),
        vault_passkey_index_bp(),
        vault_agent_policy_bp(),
        vault_agent_token_bp(),
        vault_local_factor_hint_bp(),
    ]
}

/// Render all 27 `vault_*` `CREATE TABLE` and 51 `CREATE [UNIQUE] INDEX` statements for `dialect`.
///
/// # Panics
///
/// Panics if `dialect` is not in [`crate::PORTABLE_DIALECTS`].
#[must_use]
pub fn render_vault_schema(dialect: Dialect) -> String {
    vault_blueprints()
        .iter()
        .map(|bp| bp.render_create(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Render the singleton `vault_meta` bootstrap `INSERT` statement for `dialect`.
#[must_use]
pub fn render_vault_meta_seed(dialect: Dialect, schema_version: i64) -> String {
    let table = if dialect == Dialect::Postgres {
        "public.vault_meta"
    } else {
        "vault_meta"
    };
    format!(
        "INSERT INTO {table} (singleton, schema_version, min_reader_version, store_kind, created_at, updated_at)\n\
         VALUES (1, {schema_version}, {schema_version}, 'server', '1970-01-01T00:00:00.000000000Z', '1970-01-01T00:00:00.000000000Z');"
    )
}

/// Render an extension's version update, preserving the base schema's reader minimum.
#[must_use]
pub fn render_vault_meta_version_update(dialect: Dialect, schema_version: i64) -> String {
    let table = if dialect == Dialect::Postgres {
        "public.vault_meta"
    } else {
        "vault_meta"
    };
    format!(
        "UPDATE {table} SET schema_version = {schema_version}, min_reader_version = 3, updated_at = '1970-01-01T00:00:00.000000000Z' WHERE singleton = 1;"
    )
}

/// Render `DROP TABLE` statements for all 27 `vault_*` tables in reverse dependency order.
///
/// # Panics
///
/// Panics if `dialect` is not in [`crate::PORTABLE_DIALECTS`].
#[must_use]
pub fn render_vault_drop(dialect: Dialect) -> String {
    vault_blueprints()
        .iter()
        .rev()
        .map(|bp| bp.render_drop(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Return all 51 declared `vault_*` index names.
#[must_use]
pub fn vault_index_names() -> Vec<String> {
    vault_blueprints()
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
            TableBlueprint::bigint("schema_version")
                .not_null()
                .check("schema_version >= 1"),
        )
        .column(
            TableBlueprint::bigint("min_reader_version")
                .not_null()
                .check("min_reader_version >= 1 AND min_reader_version <= schema_version"),
        )
        .column(
            TableBlueprint::string("store_kind", 32)
                .not_null()
                .check("store_kind IN ('server', 'offline_replica', 'local_single_user')"),
        )
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
}

fn vault_encryption_policy_bp() -> TableBlueprint {
    TableBlueprint::new("vault_encryption_policy")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(
            TableBlueprint::string("scope_kind", 16)
                .not_null()
                .check("scope_kind IN ('tenant', 'user')"),
        )
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(
            TableBlueprint::string("mode_policy", 32)
                .not_null()
                .default_raw("'allow_choice'")
                .check(
                    "mode_policy IN ('allow_choice', 'require_client_e2ee', 'require_server_sealed')",
                ),
        )
        .column(
            TableBlueprint::string("default_mode", 32)
                .not_null()
                .default_raw("'server_sealed'")
                .check("default_mode IN ('server_sealed', 'client_e2ee_double')"),
        )
        .column(flag_col("enforce_on_user_vaults", true))
        .column(flag_col("require_org_escrow", true))
        .column(flag_col("require_escrow_on_user_vaults", true))
        .column(flag_col("block_unmigrated_writes", true))
        .column(flag_col("block_dirty_epoch_writes", true))
        .column(
            TableBlueprint::string("updated_by_kind", 32)
                .not_null()
                .check("updated_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("updated_by_id"))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(row_version_col())
        .unique_columns(["tenant_id", "scope_kind", "scope_id"])
        .table_check("scope_kind <> 'tenant' OR scope_id = tenant_id")
        .table_check(
            "scope_kind = 'tenant' OR (enforce_on_user_vaults = 0 AND require_org_escrow = 0 AND require_escrow_on_user_vaults = 0 AND block_unmigrated_writes = 0 AND block_dirty_epoch_writes = 0)",
        )
        .table_check(
            "mode_policy = 'allow_choice' OR (mode_policy = 'require_client_e2ee' AND default_mode = 'client_e2ee_double') OR (mode_policy = 'require_server_sealed' AND default_mode = 'server_sealed')",
        )
}

#[allow(clippy::too_many_lines)]
fn vault_org_ca_bp() -> TableBlueprint {
    TableBlueprint::new("vault_org_ca")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(
            TableBlueprint::string("ca_level", 16)
                .not_null()
                .check("ca_level IN ('root', 'intermediate')"),
        )
        .column(
            TableBlueprint::nullable_uuid_bytes("parent_ca_id")
                .check("parent_ca_id IS NULL OR parent_ca_id <> id"),
        )
        .column(
            TableBlueprint::fixed_binary("ca_pub_ed25519", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("ca_pub_ed25519".to_owned(), 32)),
        )
        .column(
            TableBlueprint::binary("cert_der")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("cert_der".to_owned(), 64, 16384)),
        )
        .column(
            TableBlueprint::fixed_binary("cert_sha256", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("cert_sha256".to_owned(), 32)),
        )
        .column(
            TableBlueprint::string("serial", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("serial".to_owned(), 1, 64))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "serial NOT GLOB '*[^0-9a-f]*'".to_owned(),
                    postgres: "serial ~ '^[0-9a-f]+$'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("subject", 512)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("subject".to_owned(), 1, 512)),
        )
        .column(ts_col("not_before", true))
        .column(ts_col("not_after", true))
        .column(
            TableBlueprint::nullable_uuid_bytes("cross_signed_by_ca_id")
                .check("cross_signed_by_ca_id IS NULL OR cross_signed_by_ca_id <> id"),
        )
        .column(
            TableBlueprint::binary("cross_cert_der").check_expr(CheckExpr::NullableByteLenBetween(
                "cross_cert_der".to_owned(),
                64,
                16384,
            )),
        )
        .column(
            TableBlueprint::bigint("latest_crl_seq")
                .not_null()
                .default_raw("0")
                .check("latest_crl_seq >= 0"),
        )
        .column(
            TableBlueprint::string("status", 16)
                .not_null()
                .default_raw("'active'")
                .check("status IN ('active', 'rotated', 'revoked')"),
        )
        .column(
            TableBlueprint::string("created_by_kind", 32)
                .not_null()
                .check("created_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("created_by_id"))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .unique_columns(["tenant_id", "id"])
        .unique_columns(["tenant_id", "cert_sha256"])
        .table_check("not_before < not_after")
        .table_check(
            "(ca_level = 'root' AND parent_ca_id IS NULL) OR (ca_level = 'intermediate' AND parent_ca_id IS NOT NULL)",
        )
        .table_check(
            "(cross_signed_by_ca_id IS NULL AND cross_cert_der IS NULL) OR (cross_signed_by_ca_id IS NOT NULL AND cross_cert_der IS NOT NULL AND ca_level = 'root')",
        )
        .foreign_key(
            ["tenant_id", "parent_ca_id"],
            "vault_org_ca",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "cross_signed_by_ca_id"],
            "vault_org_ca",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .partial_index(
            "vault_org_ca_active_root",
            ["tenant_id"],
            true,
            "ca_level = 'root' AND status = 'active'",
        )
}

fn vault_org_ca_crl_bp() -> TableBlueprint {
    TableBlueprint::new("vault_org_ca_crl")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("ca_id").not_null())
        .column(
            TableBlueprint::bigint("crl_seq")
                .not_null()
                .check("crl_seq >= 1"),
        )
        .column(
            TableBlueprint::binary("crl_der")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween(
                    "crl_der".to_owned(),
                    64,
                    1_048_576,
                )),
        )
        .column(
            TableBlueprint::fixed_binary("crl_sha256", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("crl_sha256".to_owned(), 32)),
        )
        .column(ts_col("this_update", true))
        .column(ts_col("next_update", true))
        .column(ts_col("created_at", true))
        .unique_columns(["tenant_id", "ca_id", "crl_seq"])
        .table_check("this_update < next_update")
        .foreign_key(
            ["tenant_id", "ca_id"],
            "vault_org_ca",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
}

#[allow(clippy::too_many_lines)]
fn vault_principal_key_bp() -> TableBlueprint {
    TableBlueprint::new("vault_principal_key")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(
            TableBlueprint::string("principal_kind", 32)
                .not_null()
                .check("principal_kind IN ('user', 'service_account', 'org_escrow')"),
        )
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .column(
            TableBlueprint::bigint("key_epoch")
                .not_null()
                .default_raw("1")
                .check("key_epoch >= 1"),
        )
        .column(
            TableBlueprint::string("device_label", 128)
                .check_expr(CheckExpr::NullableByteLenBetween(
                    "device_label".to_owned(),
                    1,
                    128,
                )),
        )
        .column(
            TableBlueprint::fixed_binary("identity_pub", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("identity_pub".to_owned(), 32)),
        )
        .column(
            TableBlueprint::fixed_binary("encryption_pub", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("encryption_pub".to_owned(), 32)),
        )
        .column(
            TableBlueprint::fixed_binary("self_sig", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("self_sig".to_owned(), 64)),
        )
        .column(
            TableBlueprint::nullable_uuid_bytes("prev_key_id")
                .check("prev_key_id IS NULL OR prev_key_id <> id"),
        )
        .column(
            TableBlueprint::fixed_binary("prev_key_sig", 64)
                .check_expr(CheckExpr::NullableByteLenEq("prev_key_sig".to_owned(), 64)),
        )
        .column(
            TableBlueprint::nullable_uuid_bytes("delegating_key_id")
                .check("delegating_key_id IS NULL OR delegating_key_id <> id"),
        )
        .column(
            TableBlueprint::fixed_binary("delegating_sig", 64).check_expr(
                CheckExpr::NullableByteLenEq("delegating_sig".to_owned(), 64),
            ),
        )
        .column(TableBlueprint::nullable_uuid_bytes("ca_id"))
        .column(
            TableBlueprint::string("cert_serial", 64)
                .check_expr(CheckExpr::NullableByteLenBetween(
                    "cert_serial".to_owned(),
                    1,
                    64,
                ))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "cert_serial IS NULL OR cert_serial NOT GLOB '*[^0-9a-f]*'".to_owned(),
                    postgres: "cert_serial IS NULL OR cert_serial ~ '^[0-9a-f]+$'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::binary("cert_der").check_expr(CheckExpr::NullableByteLenBetween(
                "cert_der".to_owned(),
                64,
                16384,
            )),
        )
        .column(
            TableBlueprint::fixed_binary("cert_sha256", 32)
                .check_expr(CheckExpr::NullableByteLenEq("cert_sha256".to_owned(), 32)),
        )
        .column(ts_col("cert_not_before", false))
        .column(ts_col("cert_not_after", false))
        .column(
            TableBlueprint::binary("encrypted_private_bundle").check_expr(
                CheckExpr::NullableByteLenMin("encrypted_private_bundle".to_owned(), 135),
            ),
        )
        .column(ts_col("expires_at", false))
        .column(
            TableBlueprint::string("status", 16)
                .not_null()
                .default_raw("'active'")
                .check("status IN ('active', 'rotated', 'revoked')"),
        )
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("revoked_at", false))
        .column(
            TableBlueprint::string("revoked_reason", 128)
                .check_expr(CheckExpr::NullableByteLenMax("revoked_reason".to_owned(), 128)),
        )
        .column(row_version_col())
        .unique_columns(["tenant_id", "id"])
        .unique_columns(["tenant_id", "principal_kind", "principal_id", "id"])
        .table_check("principal_kind = 'user' OR encrypted_private_bundle IS NULL")
        .table_check("principal_kind <> 'org_escrow' OR principal_id = tenant_id")
        .table_check("expires_at IS NULL OR expires_at > created_at")
        .table_check(
            "(prev_key_id IS NULL AND prev_key_sig IS NULL) OR (prev_key_id IS NOT NULL AND prev_key_sig IS NOT NULL)",
        )
        .table_check(
            "(delegating_key_id IS NULL AND delegating_sig IS NULL) OR (delegating_key_id IS NOT NULL AND delegating_sig IS NOT NULL)",
        )
        .table_check(
            "(ca_id IS NULL AND cert_serial IS NULL AND cert_der IS NULL AND cert_sha256 IS NULL AND cert_not_before IS NULL AND cert_not_after IS NULL) OR (ca_id IS NOT NULL AND cert_serial IS NOT NULL AND cert_der IS NOT NULL AND cert_sha256 IS NOT NULL AND cert_not_before IS NOT NULL AND cert_not_after IS NOT NULL AND cert_not_before < cert_not_after)",
        )
        .foreign_key(
            ["tenant_id", "principal_kind", "principal_id", "prev_key_id"],
            "vault_principal_key",
            ["tenant_id", "principal_kind", "principal_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            [
                "tenant_id",
                "principal_kind",
                "principal_id",
                "delegating_key_id",
            ],
            "vault_principal_key",
            ["tenant_id", "principal_kind", "principal_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "ca_id"],
            "vault_org_ca",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .partial_index(
            "vault_principal_key_cert_serial_uniq",
            ["tenant_id", "ca_id", "cert_serial"],
            true,
            "ca_id IS NOT NULL",
        )
        .partial_index(
            "vault_principal_key_prev_uniq",
            ["tenant_id", "prev_key_id"],
            true,
            "prev_key_id IS NOT NULL",
        )
        .index(
            "vault_principal_key_lookup",
            ["tenant_id", "principal_kind", "principal_id", "status"],
            false,
        )
}

fn vault_bp() -> TableBlueprint {
    TableBlueprint::new("vault")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(
            TableBlueprint::string("vault_kind", 16)
                .not_null()
                .default_raw("'shared'")
                .check("vault_kind IN ('personal', 'shared', 'service')"),
        )
        .column(
            TableBlueprint::string("owner_kind", 32)
                .not_null()
                .check("owner_kind IN ('tenant', 'user', 'service_account')"),
        )
        .column(TableBlueprint::uuid_bytes("owner_id").not_null())
        .column(
            TableBlueprint::string("slug", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("slug".to_owned(), 1, 64))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "slug NOT GLOB '*[^a-z0-9-]*' AND substr(slug, 1, 1) <> '-' AND substr(slug, length(slug), 1) <> '-'".to_owned(),
                    postgres: "slug ~ '^[a-z0-9-]+$' AND left(slug, 1) <> '-' AND right(slug, 1) <> '-'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("name", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("name".to_owned(), 1, 128)),
        )
        .column(
            TableBlueprint::string("description", 512)
                .check_expr(CheckExpr::NullableByteLenMax("description".to_owned(), 512)),
        )
        .column(
            TableBlueprint::string("encryption_mode", 32)
                .not_null()
                .check("encryption_mode IN ('server_sealed', 'client_e2ee_double')"),
        )
        .column(TableBlueprint::uuid_bytes("current_dek_id").not_null())
        .column(
            TableBlueprint::bigint("current_dek_epoch")
                .not_null()
                .default_raw("1")
                .check("current_dek_epoch >= 1"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("outer_dek_id"))
        .column(
            TableBlueprint::bigint("outer_dek_epoch")
                .check("outer_dek_epoch IS NULL OR outer_dek_epoch >= 1"),
        )
        .column(flag_col("rekey_required", true))
        .column(
            TableBlueprint::bigint("sync_seq")
                .not_null()
                .default_raw("0")
                .check("sync_seq >= 0"),
        )
        .column(
            TableBlueprint::bigint("min_sync_seq")
                .not_null()
                .default_raw("0")
                .check("min_sync_seq >= 0 AND min_sync_seq <= sync_seq"),
        )
        .column(
            TableBlueprint::string("created_by_kind", 32)
                .not_null()
                .check("created_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("created_by_id"))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("deleted_at", false))
        .column(row_version_col())
        .unique_columns(["tenant_id", "id"])
        .table_check("owner_kind <> 'tenant' OR owner_id = tenant_id")
        .table_check(
            "(outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch >= 1)",
        )
        .table_check(
            "encryption_mode <> 'server_sealed' OR (outer_dek_id IS NULL AND outer_dek_epoch IS NULL AND rekey_required = 0)",
        )
        .partial_index(
            "vault_slug_live",
            ["tenant_id", "slug"],
            true,
            "deleted_at IS NULL",
        )
        .index(
            "vault_tenant_live",
            ["tenant_id", "deleted_at", "updated_at"],
            false,
        )
        .partial_index(
            "vault_tenant_owner",
            ["tenant_id", "owner_kind", "owner_id"],
            false,
            "deleted_at IS NULL",
        )
}

fn vault_icons_bp() -> TableBlueprint {
    TableBlueprint::new("vault_icons")
        .column(
            TableBlueprint::string("id", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("id".to_owned(), 1, 64))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "id NOT GLOB '*[\x01-\x1F\x7F]*'".to_owned(),
                    postgres: r"id !~ '[\x01-\x1F\x7F]'".to_owned(),
                    other: None,
                }),
        )
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("kind", 16)
                .not_null()
                .check("kind IN ('built_in', 'custom_png')"),
        )
        .column(
            TableBlueprint::string("slug", 32)
                .check_expr(CheckExpr::NullableByteLenBetween("slug".to_owned(), 1, 32))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "slug IS NULL OR (slug NOT GLOB '*[^a-z0-9_-]*' AND substr(slug, 1, 1) NOT IN ('-', '_') AND substr(slug, length(slug), 1) NOT IN ('-', '_'))".to_owned(),
                    postgres: "slug IS NULL OR (slug ~ '^[a-z0-9_-]+$' AND left(slug, 1) NOT IN ('-', '_') AND right(slug, 1) NOT IN ('-', '_'))".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::binary("png_bytes")
                .check_expr(CheckExpr::NullableByteLenBetween(
                    "png_bytes".to_owned(),
                    67,
                    131_072,
                ))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "png_bytes IS NULL OR substr(png_bytes, 1, 8) = X'89504E470D0A1A0A'".to_owned(),
                    postgres: r"png_bytes IS NULL OR substring(png_bytes FROM 1 FOR 8) = E'\\x89504e470d0a1a0a'::bytea".to_owned(),
                    other: None,
                }),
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
        .column(ts_col("created_at", true))
        .composite_primary_key(["tenant_id", "vault_id", "id"])
        .table_check(
            "(kind = 'built_in' AND slug IN ('dragon', 'shield', 'key', 'lock', 'ssh', 'cert', 'passkey', 'server', 'db', 'cloud', 'globe', 'terminal', 'folder', 'note', 'card', 'tag') AND id = slug AND png_bytes IS NULL AND width IS NULL AND height IS NULL AND sha256 IS NULL) OR (kind = 'custom_png' AND png_bytes IS NOT NULL AND width IS NOT NULL AND height IS NOT NULL AND sha256 IS NOT NULL)",
        )
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
}

fn vault_folder_bp() -> TableBlueprint {
    TableBlueprint::new("vault_folder")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::nullable_uuid_bytes("parent_id")
                .check("parent_id IS NULL OR parent_id <> id"),
        )
        .column(TableBlueprint::string("icon_id", 64).check_expr(
            CheckExpr::NullableByteLenBetween("icon_id".to_owned(), 1, 64),
        ))
        .column(
            TableBlueprint::binary("label_cipher")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("label_cipher".to_owned(), 73)),
        )
        .column(
            TableBlueprint::bigint("dek_epoch")
                .not_null()
                .default_raw("1")
                .check("dek_epoch >= 1"),
        )
        .column(
            TableBlueprint::bigint("outer_dek_epoch")
                .check("outer_dek_epoch IS NULL OR outer_dek_epoch >= 1"),
        )
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("deleted_at", false))
        .column(row_version_col())
        .unique_columns(["tenant_id", "vault_id", "id"])
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "parent_id"],
            "vault_folder",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .partial_index(
            "vault_folder_tree",
            ["tenant_id", "vault_id", "parent_id"],
            false,
            "deleted_at IS NULL",
        )
        .index(
            "vault_folder_dek_epoch",
            ["tenant_id", "vault_id", "dek_epoch"],
            false,
        )
        .index(
            "vault_folder_outer_dek_epoch",
            ["tenant_id", "vault_id", "outer_dek_epoch"],
            false,
        )
        .partial_index(
            "vault_folder_icon",
            ["tenant_id", "vault_id", "icon_id"],
            false,
            "icon_id IS NOT NULL",
        )
}

fn vault_key_slot_bp() -> TableBlueprint {
    TableBlueprint::new("vault_key_slot")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("slot_layer", 32)
                .not_null()
                .default_raw("'vault_dek'")
                .check("slot_layer IN ('vault_dek', 'outer_server_dek')"),
        )
        .column(TableBlueprint::uuid_bytes("dek_id").not_null())
        .column(
            TableBlueprint::bigint("dek_epoch")
                .not_null()
                .check("dek_epoch >= 1"),
        )
        .column(
            TableBlueprint::string("principal_kind", 32)
                .not_null()
                .check("principal_kind IN ('user', 'service_account', 'org_escrow', 'server_kek', 'recovery', 'local_mk')"),
        )
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("recipient_key_id"))
        .column(
            TableBlueprint::binary("wrapped_dek")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("wrapped_dek".to_owned(), 62)),
        )
        .column(
            TableBlueprint::string("status", 16)
                .not_null()
                .default_raw("'active'")
                .check("status IN ('active', 'rotated', 'revoked')"),
        )
        .column(ts_col("expires_at", false))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .table_check("slot_layer <> 'outer_server_dek' OR principal_kind = 'server_kek'")
        .table_check(
            "(principal_kind IN ('user', 'service_account', 'org_escrow') AND recipient_key_id IS NOT NULL AND slot_layer = 'vault_dek') OR (principal_kind IN ('server_kek', 'recovery', 'local_mk') AND recipient_key_id IS NULL)",
        )
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            [
                "tenant_id",
                "principal_kind",
                "principal_id",
                "recipient_key_id",
            ],
            "vault_principal_key",
            ["tenant_id", "principal_kind", "principal_id", "id"],
            OnDelete::Restrict,
        )
        .partial_index(
            "vault_key_slot_active_keyed_uniq",
            [
                "tenant_id",
                "vault_id",
                "slot_layer",
                "dek_epoch",
                "principal_kind",
                "principal_id",
                "recipient_key_id",
            ],
            true,
            "status = 'active' AND recipient_key_id IS NOT NULL",
        )
        .partial_index(
            "vault_key_slot_active_unkeyed_uniq",
            [
                "tenant_id",
                "vault_id",
                "slot_layer",
                "dek_epoch",
                "principal_kind",
                "principal_id",
            ],
            true,
            "status = 'active' AND recipient_key_id IS NULL",
        )
        .index(
            "vault_key_slot_epoch_lookup",
            ["tenant_id", "vault_id", "slot_layer", "dek_epoch", "status"],
            false,
        )
        .index(
            "vault_key_slot_principal_lookup",
            ["tenant_id", "principal_kind", "principal_id", "status"],
            false,
        )
}

#[allow(clippy::too_many_lines)]
fn vault_secrets_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secrets")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("folder_id"))
        .column(
            TableBlueprint::string("item_kind", 32)
                .not_null()
                .check("item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')"),
        )
        .column(
            TableBlueprint::string("path", 1024)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("path".to_owned(), 1, 1024))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "path NOT GLOB '*[\x01-\x1F\x7F]*' AND path NOT GLOB '*[?#]*' AND substr(path, 1, 1) <> '/' AND substr(path, length(path), 1) <> '/' AND instr(path, '//') = 0 AND path <> '.' AND instr('/' || path || '/', '/./') = 0 AND path <> '..' AND path NOT LIKE '../%' AND path NOT LIKE '%/..' AND path NOT LIKE '%/../%'".to_owned(),
                    postgres: r"path !~ '[\x01-\x1F\x7F]' AND path !~ '[?#]' AND left(path, 1) <> '/' AND right(path, 1) <> '/' AND position('//' IN path) = 0 AND path <> '.' AND position('/./' IN ('/' || path || '/')) = 0 AND path <> '..' AND path NOT LIKE '../%' AND path NOT LIKE '%/..' AND path NOT LIKE '%/../%'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("title", 256)
                .check_expr(CheckExpr::NullableByteLenMax("title".to_owned(), 256)),
        )
        .column(
            TableBlueprint::string("icon_id", 64)
                .check_expr(CheckExpr::NullableByteLenBetween(
                    "icon_id".to_owned(),
                    1,
                    64,
                )),
        )
        .column(
            TableBlueprint::binary("metadata_cipher")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("metadata_cipher".to_owned(), 73)),
        )
        .column(TableBlueprint::nullable_uuid_bytes("current_version_id"))
        .column(
            TableBlueprint::bigint("current_version_num")
                .not_null()
                .default_raw("0")
                .check("current_version_num >= 0"),
        )
        .column(
            TableBlueprint::bigint("dek_epoch")
                .not_null()
                .default_raw("1")
                .check("dek_epoch >= 1"),
        )
        .column(
            TableBlueprint::bigint("outer_dek_epoch")
                .check("outer_dek_epoch IS NULL OR outer_dek_epoch >= 1"),
        )
        .column(flag_col("disabled", true))
        .column(ts_col("expires_at", false))
        .column(ts_col("deleted_at", false))
        .column(
            TableBlueprint::string("created_by_kind", 32)
                .not_null()
                .check("created_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("created_by_id"))
        .column(
            TableBlueprint::string("updated_by_kind", 32)
                .not_null()
                .check("updated_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("updated_by_id"))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(row_version_col())
        .unique_columns(["tenant_id", "id", "item_kind"])
        .unique_columns(["tenant_id", "vault_id", "id"])
        .unique_columns(["tenant_id", "vault_id", "id", "item_kind"])
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "folder_id"],
            "vault_folder",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .partial_index(
            "vault_secrets_path_live",
            ["tenant_id", "vault_id", "item_kind", "path"],
            true,
            "deleted_at IS NULL",
        )
        .with_mysql_prefix("path", 255)
        .partial_index(
            "vault_secrets_folder_live",
            ["tenant_id", "vault_id", "folder_id", "item_kind"],
            false,
            "deleted_at IS NULL",
        )
        .index(
            "vault_secrets_dek_epoch",
            ["tenant_id", "vault_id", "dek_epoch"],
            false,
        )
        .index(
            "vault_secrets_outer_dek_epoch",
            ["tenant_id", "vault_id", "outer_dek_epoch"],
            false,
        )
        .index(
            "vault_secrets_updated",
            ["tenant_id", "vault_id", "updated_at"],
            false,
        )
        .partial_index(
            "vault_secrets_icon",
            ["tenant_id", "vault_id", "icon_id"],
            false,
            "icon_id IS NOT NULL",
        )
}

fn vault_secret_versions_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_versions")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("item_id").not_null())
        .column(
            TableBlueprint::string("item_kind", 32)
                .not_null()
                .check("item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')"),
        )
        .column(
            TableBlueprint::bigint("version_num")
                .not_null()
                .check("version_num >= 1"),
        )
        .column(TableBlueprint::uuid_bytes("dek_id").not_null())
        .column(
            TableBlueprint::bigint("dek_epoch")
                .not_null()
                .check("dek_epoch >= 1"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("outer_dek_id"))
        .column(
            TableBlueprint::bigint("outer_dek_epoch")
                .check("outer_dek_epoch IS NULL OR outer_dek_epoch >= 1"),
        )
        .column(
            TableBlueprint::binary("ciphertext")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("ciphertext".to_owned(), 73)),
        )
        .column(
            TableBlueprint::text("field_manifest")
                .check_expr(CheckExpr::NullableByteLenMax("field_manifest".to_owned(), 8192))
                .check("field_manifest IS NULL OR item_kind = 'secret'"),
        )
        .column(
            TableBlueprint::string("created_by_kind", 32)
                .not_null()
                .check("created_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("created_by_id"))
        .column(ts_col("created_at", true))
        .unique_columns(["item_id", "version_num"])
        .unique_columns(["tenant_id", "item_id", "id"])
        .table_check(
            "(outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch IS NOT NULL AND outer_dek_epoch >= 1)",
        )
        .foreign_key(
            ["tenant_id", "vault_id", "item_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "item_id", "item_kind"],
            "vault_secrets",
            ["tenant_id", "id", "item_kind"],
            OnDelete::Restrict,
        )
        .index(
            "vault_secret_versions_history",
            ["item_id", "version_num DESC", "id DESC"],
            false,
        )
        .index(
            "vault_secret_versions_dek_epoch",
            ["tenant_id", "vault_id", "dek_epoch"],
            false,
        )
        .index(
            "vault_secret_versions_outer_dek_epoch",
            ["tenant_id", "vault_id", "outer_dek_epoch"],
            false,
        )
}

fn vault_key_meta_bp() -> TableBlueprint {
    TableBlueprint::new("vault_key_meta")
        .column(TableBlueprint::uuid_bytes("item_id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("item_kind", 32)
                .not_null()
                .default_raw("'key'")
                .check("item_kind = 'key'"),
        )
        .column(
            TableBlueprint::string("key_usage", 32)
                .not_null()
                .check("key_usage IN ('ssh', 'tls', 'signing', 'symmetric', 'age', 'pgp')"),
        )
        .column(
            TableBlueprint::string("key_kind", 32).check(
                "key_kind IS NULL OR key_kind IN ('rsa-2048', 'rsa-3072', 'rsa-4096', 'ec-p256', 'ec-p384', 'ec-p521', 'ed25519', 'x25519', 'symmetric-128', 'symmetric-192', 'symmetric-256')",
            ),
        )
        .column(
            TableBlueprint::string("visibility", 16)
                .not_null()
                .check("visibility IN ('public', 'private')"),
        )
        .column(
            TableBlueprint::string("algorithm", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("algorithm".to_owned(), 1, 64)),
        )
        .column(
            TableBlueprint::string("fingerprint", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("fingerprint".to_owned(), 64))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "fingerprint NOT GLOB '*[^0-9a-f]*'".to_owned(),
                    postgres: "fingerprint ~ '^[0-9a-f]+$'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::binary("public_blob")
                .check_expr(CheckExpr::NullableByteLenMax("public_blob".to_owned(), 8192)),
        )
        .column(
            TableBlueprint::string("comment", 256)
                .check_expr(CheckExpr::NullableByteLenMax("comment".to_owned(), 256)),
        )
        .column(ts_col("revoked_at", false))
        .column(ts_col("updated_at", true))
        .column(row_version_col())
        .foreign_key(
            ["tenant_id", "vault_id", "item_id", "item_kind"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id", "item_kind"],
            OnDelete::Restrict,
        )
        .index(
            "vault_key_meta_fingerprint",
            ["tenant_id", "vault_id", "key_usage", "fingerprint"],
            false,
        )
}

fn vault_cert_meta_bp() -> TableBlueprint {
    TableBlueprint::new("vault_cert_meta")
        .column(TableBlueprint::uuid_bytes("item_id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("item_kind", 32)
                .not_null()
                .default_raw("'certificate'")
                .check("item_kind = 'certificate'"),
        )
        .column(
            TableBlueprint::string("encoding", 32)
                .not_null()
                .check("encoding IN ('pem', 'der', 'openssh_cert')"),
        )
        .column(
            TableBlueprint::string("fingerprint", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("fingerprint".to_owned(), 64))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "fingerprint NOT GLOB '*[^0-9a-f]*'".to_owned(),
                    postgres: "fingerprint ~ '^[0-9a-f]+$'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("subject", 512)
                .not_null()
                .check_expr(CheckExpr::ByteLenMax("subject".to_owned(), 512)),
        )
        .column(
            TableBlueprint::string("issuer", 512)
                .not_null()
                .check_expr(CheckExpr::ByteLenMax("issuer".to_owned(), 512)),
        )
        .column(
            TableBlueprint::string("serial", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("serial".to_owned(), 1, 128)),
        )
        .column(ts_col("not_before", true))
        .column(ts_col("not_after", true))
        .column(ts_col("updated_at", true))
        .foreign_key(
            ["tenant_id", "vault_id", "item_id", "item_kind"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id", "item_kind"],
            OnDelete::Restrict,
        )
        .index(
            "vault_cert_meta_fingerprint",
            ["tenant_id", "vault_id", "fingerprint"],
            false,
        )
        .index("vault_cert_meta_expiry", ["tenant_id", "not_after"], false)
}

fn vault_login_index_bp() -> TableBlueprint {
    TableBlueprint::new("vault_login_index")
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("item_id").not_null())
        .column(
            TableBlueprint::string("item_kind", 32)
                .not_null()
                .default_raw("'login'")
                .check("item_kind = 'login'"),
        )
        .column(
            TableBlueprint::bigint("dek_epoch")
                .not_null()
                .default_raw("1")
                .check("dek_epoch >= 1"),
        )
        .column(
            TableBlueprint::string("match_kind", 16)
                .not_null()
                .check("match_kind IN ('origin', 'etld1')"),
        )
        .column(
            TableBlueprint::fixed_binary("origin_hmac", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("origin_hmac".to_owned(), 32)),
        )
        .composite_primary_key(["item_id", "match_kind", "origin_hmac"])
        .foreign_key(
            ["tenant_id", "item_id", "item_kind"],
            "vault_secrets",
            ["tenant_id", "id", "item_kind"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "item_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_login_index_lookup",
            [
                "tenant_id",
                "vault_id",
                "match_kind",
                "origin_hmac",
                "dek_epoch",
            ],
            false,
        )
        .index(
            "vault_login_index_dek_epoch",
            ["tenant_id", "vault_id", "dek_epoch"],
            false,
        )
}

fn vault_secret_links_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_links")
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("link_kind", 32)
                .not_null()
                .check("link_kind IN ('cert_key', 'login_ssh_key', 'rotates_with', 'passphrase', 'login_passkey')"),
        )
        .column(TableBlueprint::uuid_bytes("source_id").not_null())
        .column(
            TableBlueprint::string("source_kind", 32)
                .not_null()
                .check("source_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')"),
        )
        .column(TableBlueprint::uuid_bytes("target_id").not_null())
        .column(
            TableBlueprint::string("target_kind", 32)
                .not_null()
                .check("target_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')"),
        )
        .column(ts_col("created_at", true))
        .composite_primary_key(["tenant_id", "link_kind", "source_id", "target_id"])
        .table_check("source_id <> target_id")
        .table_check("link_kind <> 'cert_key' OR (source_kind = 'certificate' AND target_kind = 'key')")
        .table_check("link_kind <> 'login_ssh_key' OR (source_kind = 'login' AND target_kind = 'key')")
        .table_check(
            "link_kind <> 'passphrase' OR (source_kind IN ('key', 'certificate') AND target_kind = 'secret')",
        )
        .table_check(
            "link_kind <> 'login_passkey' OR (source_kind = 'login' AND target_kind = 'passkey')",
        )
        .foreign_key(
            ["tenant_id", "source_id", "source_kind"],
            "vault_secrets",
            ["tenant_id", "id", "item_kind"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "target_id", "target_kind"],
            "vault_secrets",
            ["tenant_id", "id", "item_kind"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "source_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "target_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .partial_index(
            "vault_secret_links_cert_one_key",
            ["tenant_id", "source_id"],
            true,
            "link_kind = 'cert_key'",
        )
        .partial_index(
            "vault_secret_links_one_passphrase",
            ["tenant_id", "source_id"],
            true,
            "link_kind = 'passphrase'",
        )
        .index(
            "vault_secret_links_target",
            ["tenant_id", "target_id", "link_kind"],
            false,
        )
}

fn vault_grant_bp() -> TableBlueprint {
    TableBlueprint::new("vault_grant")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("scope_kind", 16)
                .not_null()
                .check("scope_kind IN ('vault', 'folder', 'item')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("folder_id"))
        .column(TableBlueprint::nullable_uuid_bytes("item_id"))
        .column(
            TableBlueprint::string("principal_kind", 32)
                .not_null()
                .check("principal_kind IN ('user', 'group', 'service_account')"),
        )
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .column(
            TableBlueprint::string("effect", 16)
                .not_null()
                .check("effect IN ('allow', 'deny')"),
        )
        .column(
            TableBlueprint::text("permissions")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("permissions".to_owned(), 2, 1024)),
        )
        .column(ts_col("expires_at", false))
        .column(
            TableBlueprint::string("granted_by_kind", 32)
                .not_null()
                .check("granted_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("granted_by_id"))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("revoked_at", false))
        .table_check(
            "(scope_kind = 'vault' AND folder_id IS NULL AND item_id IS NULL) OR (scope_kind = 'folder' AND folder_id IS NOT NULL AND item_id IS NULL) OR (scope_kind = 'item' AND folder_id IS NULL AND item_id IS NOT NULL)",
        )
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "folder_id"],
            "vault_folder",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "item_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .partial_index(
            "vault_grant_principal",
            ["tenant_id", "vault_id", "principal_kind", "principal_id"],
            false,
            "revoked_at IS NULL",
        )
        .partial_index(
            "vault_grant_scope",
            ["tenant_id", "vault_id", "scope_kind", "folder_id", "item_id"],
            false,
            "revoked_at IS NULL",
        )
}

fn vault_audit_bp() -> TableBlueprint {
    TableBlueprint::new("vault_audit")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("chain_scope").not_null())
        .column(
            TableBlueprint::bigint("chain_seq")
                .not_null()
                .check("chain_seq >= 1"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("tenant_id"))
        .column(TableBlueprint::nullable_uuid_bytes("vault_id"))
        .column(
            TableBlueprint::string("actor_kind", 32)
                .not_null()
                .check("actor_kind IN ('user', 'service_account', 'system', 'anonymous')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("actor_id"))
        .column(TableBlueprint::nullable_uuid_bytes("token_id"))
        .column(
            TableBlueprint::string("action", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("action".to_owned(), 1, 128)),
        )
        .column(
            TableBlueprint::string("subject_kind", 64)
                .check_expr(CheckExpr::NullableByteLenMax("subject_kind".to_owned(), 64)),
        )
        .column(TableBlueprint::nullable_uuid_bytes("subject_id"))
        .column(
            TableBlueprint::string("outcome", 16)
                .not_null()
                .check("outcome IN ('ok', 'denied', 'error')"),
        )
        .column(
            TableBlueprint::string("ip", 64)
                .check_expr(CheckExpr::NullableByteLenMax("ip".to_owned(), 64)),
        )
        .column(
            TableBlueprint::string("user_agent", 512)
                .check_expr(CheckExpr::NullableByteLenMax("user_agent".to_owned(), 512)),
        )
        .column(
            TableBlueprint::string("detail_code", 64)
                .check_expr(CheckExpr::NullableByteLenMax("detail_code".to_owned(), 64)),
        )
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
        .column(ts_col("created_at", true))
        .unique_columns(["chain_scope", "chain_seq"])
        .table_check_expr(CheckExpr::ZeroUuidScope {
            tenant_col: "tenant_id".to_owned(),
            scope_col: "chain_scope".to_owned(),
        })
        .index(
            "vault_audit_tenant_time",
            ["tenant_id", "created_at DESC", "id DESC"],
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
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::nullable_uuid_bytes("folder_id"))
        .column(
            TableBlueprint::string("entity_kind", 32).not_null().check(
                "entity_kind IN ('vault', 'folder', 'key_slot', 'item', 'item_version', 'item_link', 'grant', 'file', 'icon', 'tag', 'agent_policy')",
            ),
        )
        .column(TableBlueprint::uuid_bytes("entity_id").not_null())
        .column(
            TableBlueprint::string("item_kind", 32).check(
                "item_kind IS NULL OR item_kind IN ('secret', 'login', 'key', 'certificate', 'note', 'passkey')",
            ),
        )
        .column(
            TableBlueprint::string("op", 16)
                .not_null()
                .check("op IN ('upsert', 'trash', 'restore', 'delete')"),
        )
        .column(ts_col("created_at", true))
        .composite_primary_key(["vault_id", "sync_seq"])
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_change_log_entity",
            ["tenant_id", "vault_id", "entity_kind", "entity_id"],
            false,
        )
}

fn vault_sync_cursor_bp() -> TableBlueprint {
    TableBlueprint::new("vault_sync_cursor")
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("device_id").not_null())
        .column(
            TableBlueprint::bigint("last_sync_seq")
                .not_null()
                .default_raw("0")
                .check("last_sync_seq >= 0"),
        )
        .column(ts_col("last_synced_at", true))
        .composite_primary_key(["tenant_id", "vault_id", "device_id"])
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
}

fn vault_local_unlock_slot_bp() -> TableBlueprint {
    TableBlueprint::new("vault_local_unlock_slot")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(
            TableBlueprint::string("slot_label", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("slot_label".to_owned(), 1, 128)),
        )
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
            TableBlueprint::string("status", 16)
                .not_null()
                .default_raw("'active'")
                .check("status IN ('active', 'revoked')"),
        )
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .table_check_expr(CheckExpr::DialectSpecific {
            sqlite: "(status = 'active' AND wrapped_local_mk IS NOT NULL AND length(wrapped_local_mk) >= 62) OR (status = 'revoked' AND wrapped_local_mk IS NULL)".to_owned(),
            postgres: "(status = 'active' AND wrapped_local_mk IS NOT NULL AND octet_length(wrapped_local_mk) >= 62) OR (status = 'revoked' AND wrapped_local_mk IS NULL)".to_owned(),
            other: Some("(status = 'active' AND wrapped_local_mk IS NOT NULL) OR (status = 'revoked' AND wrapped_local_mk IS NULL)".to_owned()),
        })
        .index("vault_local_unlock_slot_active", ["status"], false)
}

fn vault_sync_remote_bp() -> TableBlueprint {
    TableBlueprint::new("vault_sync_remote")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(
            TableBlueprint::uuid_bytes("vault_id")
                .not_null()
                .references("vault", "id"),
        )
        .column(
            TableBlueprint::string("remote_url", 512)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("remote_url".to_owned(), 1, 512)),
        )
        .column(TableBlueprint::uuid_bytes("remote_tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("remote_vault_id").not_null())
        .column(
            TableBlueprint::bigint("last_pushed_seq")
                .not_null()
                .default_raw("0")
                .check("last_pushed_seq >= 0"),
        )
        .column(
            TableBlueprint::bigint("last_pulled_seq")
                .not_null()
                .default_raw("0")
                .check("last_pulled_seq >= 0"),
        )
        .column(ts_col("last_synced_at", false))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .unique_columns(["vault_id", "remote_url"])
        .index("vault_sync_remote_vault", ["vault_id"], false)
}

fn vault_secret_tags_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_tags")
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("item_id").not_null())
        .column(
            TableBlueprint::string("tag_key", 64)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("tag_key".to_owned(), 1, 64))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "instr(tag_key, '=') = 0 AND tag_key NOT GLOB '*[\x01-\x1F\x7F]*'"
                        .to_owned(),
                    postgres: r"position('=' IN tag_key) = 0 AND tag_key !~ '[\x01-\x1F\x7F]'"
                        .to_owned(),
                    other: None,
                }),
        )
        .column(flag_col("has_value", true))
        .column(
            TableBlueprint::string("tag_value", 128)
                .not_null()
                .default_raw("''")
                .check_expr(CheckExpr::ByteLenMax("tag_value".to_owned(), 128))
                .check("has_value = 1 OR tag_value = ''")
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "tag_value NOT GLOB '*[\x01-\x1F\x7F]*'".to_owned(),
                    postgres: r"tag_value !~ '[\x01-\x1F\x7F]'".to_owned(),
                    other: None,
                }),
        )
        .column(ts_col("created_at", true))
        .composite_primary_key(["tenant_id", "vault_id", "item_id", "tag_key"])
        .foreign_key(
            ["tenant_id", "vault_id", "item_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_secret_tags_lookup",
            ["tenant_id", "vault_id", "tag_key", "has_value", "tag_value"],
            false,
        )
}

fn vault_secret_files_bp() -> TableBlueprint {
    TableBlueprint::new("vault_secret_files")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(TableBlueprint::uuid_bytes("item_id").not_null())
        .column(TableBlueprint::uuid_bytes("dek_id").not_null())
        .column(
            TableBlueprint::bigint("dek_epoch")
                .not_null()
                .check("dek_epoch >= 1"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("outer_dek_id"))
        .column(
            TableBlueprint::bigint("outer_dek_epoch")
                .check("outer_dek_epoch IS NULL OR outer_dek_epoch >= 1"),
        )
        .column(
            TableBlueprint::binary("meta_cipher")
                .not_null()
                .check_expr(CheckExpr::ByteLenMin("meta_cipher".to_owned(), 73)),
        )
        .column(
            TableBlueprint::binary("ciphertext")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween(
                    "ciphertext".to_owned(),
                    73,
                    16_779_400,
                )),
        )
        .column(
            TableBlueprint::bigint("plaintext_size")
                .not_null()
                .check("plaintext_size BETWEEN 0 AND 16777216"),
        )
        .column(
            TableBlueprint::string("created_by_kind", 32)
                .not_null()
                .check("created_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("created_by_id"))
        .column(ts_col("created_at", true))
        .table_check(
            "(outer_dek_id IS NULL AND outer_dek_epoch IS NULL) OR (outer_dek_id IS NOT NULL AND outer_dek_epoch IS NOT NULL AND outer_dek_epoch >= 1)",
        )
        .foreign_key(
            ["tenant_id", "vault_id", "item_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_secret_files_item",
            ["tenant_id", "vault_id", "item_id", "created_at"],
            false,
        )
        .index(
            "vault_secret_files_dek_epoch",
            ["tenant_id", "vault_id", "dek_epoch"],
            false,
        )
        .index(
            "vault_secret_files_outer_dek_epoch",
            ["tenant_id", "vault_id", "outer_dek_epoch"],
            false,
        )
}

fn vault_passkey_index_bp() -> TableBlueprint {
    TableBlueprint::new("vault_passkey_index")
        .column(TableBlueprint::uuid_bytes("item_id").not_null())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("item_kind", 32)
                .not_null()
                .default_raw("'passkey'")
                .check("item_kind = 'passkey'"),
        )
        .column(
            TableBlueprint::bigint("dek_epoch")
                .not_null()
                .default_raw("1")
                .check("dek_epoch >= 1"),
        )
        .column(
            TableBlueprint::fixed_binary("rp_id_hmac", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("rp_id_hmac".to_owned(), 32)),
        )
        .column(
            TableBlueprint::fixed_binary("cred_id_hmac", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("cred_id_hmac".to_owned(), 32)),
        )
        .composite_primary_key(["tenant_id", "vault_id", "item_id", "cred_id_hmac"])
        .foreign_key(
            ["tenant_id", "item_id", "item_kind"],
            "vault_secrets",
            ["tenant_id", "id", "item_kind"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "item_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_passkey_index_lookup",
            ["tenant_id", "vault_id", "rp_id_hmac", "dek_epoch"],
            false,
        )
        .index(
            "vault_passkey_index_dek_epoch",
            ["tenant_id", "vault_id", "dek_epoch"],
            false,
        )
}

#[allow(clippy::too_many_lines)]
fn vault_agent_policy_bp() -> TableBlueprint {
    TableBlueprint::new("vault_agent_policy")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("name", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("name".to_owned(), 1, 128))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "name NOT GLOB '*[\x01-\x1F\x7F]*'".to_owned(),
                    postgres: r"name !~ '[\x01-\x1F\x7F]'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("description", 512)
                .check_expr(CheckExpr::NullableByteLenMax("description".to_owned(), 512))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "description IS NULL OR description NOT GLOB '*[\x01-\x1F\x7F]*'"
                        .to_owned(),
                    postgres: r"description IS NULL OR description !~ '[\x01-\x1F\x7F]'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("effect", 16)
                .not_null()
                .check("effect IN ('allow', 'deny')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("folder_id"))
        .column(flag_col("include_subfolders", true))
        .column(TableBlueprint::nullable_uuid_bytes("item_id"))
        .column(TableBlueprint::string("path_pattern", 1024).check_expr(
            CheckExpr::NullableByteLenBetween("path_pattern".to_owned(), 1, 1024),
        ))
        .column(
            TableBlueprint::string("tag_key", 64)
                .check_expr(CheckExpr::NullableByteLenBetween(
                    "tag_key".to_owned(),
                    1,
                    64,
                ))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "tag_key IS NULL OR instr(tag_key, '=') = 0".to_owned(),
                    postgres: "tag_key IS NULL OR position('=' IN tag_key) = 0".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("tag_value", 128)
                .check_expr(CheckExpr::NullableByteLenMax("tag_value".to_owned(), 128)),
        )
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
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .table_check("tag_value IS NULL OR tag_key IS NOT NULL")
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "folder_id"],
            "vault_folder",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .foreign_key(
            ["tenant_id", "vault_id", "item_id"],
            "vault_secrets",
            ["tenant_id", "vault_id", "id"],
            OnDelete::Restrict,
        )
        .index(
            "vault_agent_policy_vault",
            ["tenant_id", "vault_id", "created_at"],
            false,
        )
        .partial_index(
            "vault_agent_policy_item",
            ["tenant_id", "vault_id", "item_id"],
            false,
            "item_id IS NOT NULL",
        )
        .partial_index(
            "vault_agent_policy_folder",
            ["tenant_id", "vault_id", "folder_id"],
            false,
            "folder_id IS NOT NULL",
        )
        .partial_index(
            "vault_agent_policy_active_lookup",
            ["tenant_id", "vault_id", "effect"],
            false,
            "revoked_at IS NULL",
        )
}

fn vault_agent_token_bp() -> TableBlueprint {
    TableBlueprint::new("vault_agent_token")
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("vault_id").not_null())
        .column(
            TableBlueprint::string("label", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("label".to_owned(), 1, 128))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "label NOT GLOB '*[\x01-\x1F\x7F]*'".to_owned(),
                    postgres: r"label !~ '[\x01-\x1F\x7F]'".to_owned(),
                    other: None,
                }),
        )
        .column(
            TableBlueprint::string("token_prefix", 16)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("token_prefix".to_owned(), 16))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "token_prefix GLOB 'vgc_*'".to_owned(),
                    postgres: "token_prefix ~ '^vgc_[A-Za-z0-9_-]{12}$'".to_owned(),
                    other: None,
                }),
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
        .column(ts_col("expires_at", false))
        .column(TableBlueprint::bigint("max_uses").check("max_uses IS NULL OR max_uses >= 1"))
        .column(
            TableBlueprint::bigint("used_count")
                .not_null()
                .default_raw("0")
                .check("used_count >= 0 AND (max_uses IS NULL OR used_count <= max_uses)"),
        )
        .column(ts_col("last_used_at", false))
        .column(ts_col("created_at", true))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .table_check("expires_at IS NULL OR expires_at > created_at")
        .foreign_key(
            ["tenant_id", "vault_id"],
            "vault",
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
        .index("vault_agent_token_prefix", ["token_prefix"], true)
        .index(
            "vault_agent_token_vault",
            ["tenant_id", "vault_id", "created_at"],
            false,
        )
}

fn vault_local_factor_hint_bp() -> TableBlueprint {
    TableBlueprint::new("vault_local_factor_hint")
        .column(TableBlueprint::uuid_bytes("slot_id").not_null())
        .column(
            TableBlueprint::bigint("factor_idx")
                .not_null()
                .check("factor_idx BETWEEN 0 AND 7"),
        )
        .column(
            TableBlueprint::string("factor_kind", 32)
                .not_null()
                .check("factor_kind IN ('fido2_hmac_secret', 'os_keyring', 'yubikey_challenge')"),
        )
        .column(
            TableBlueprint::string("hint_json", 1024)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("hint_json".to_owned(), 2, 1024))
                .check_expr(CheckExpr::DialectSpecific {
                    sqlite: "hint_json NOT GLOB '*[\x01-\x1F\x7F]*'".to_owned(),
                    postgres: r"hint_json !~ '[\x01-\x1F\x7F]'".to_owned(),
                    other: None,
                }),
        )
        .column(ts_col("updated_at", true))
        .composite_primary_key(["slot_id", "factor_idx"])
        .foreign_key(
            ["slot_id"],
            "vault_local_unlock_slot",
            ["id"],
            OnDelete::Restrict,
        )
}

#[cfg(test)]
mod tests {
    use neotales_dbapi::Dialect;

    use crate::schema::{PORTABLE_DIALECTS, TableBlueprint};
    use crate::vault_schema::{
        VAULT_TABLE_NAMES, render_vault_drop, render_vault_schema, vault_blueprints,
        vault_index_names,
    };

    #[test]
    fn vault_blueprints_cover_all_27_tables_and_51_indexes_without_auth_fks() {
        let bps = vault_blueprints();
        assert_eq!(bps.len(), 27);
        let names: Vec<&str> = bps.iter().map(TableBlueprint::name).collect();
        assert_eq!(names, VAULT_TABLE_NAMES);
        assert_eq!(vault_index_names().len(), 51);

        for dialect in PORTABLE_DIALECTS {
            let ddl = render_vault_schema(dialect);
            assert!(
                !ddl.contains("REFERENCES auth_") && !ddl.contains("REFERENCES public.auth_"),
                "vault_* must never carry SQL FKs into auth_* for {dialect:?}"
            );
            for table in VAULT_TABLE_NAMES {
                assert!(
                    ddl.contains(&format!("CREATE TABLE {table} "))
                        || ddl.contains(&format!("CREATE TABLE public.{table} ")),
                    "missing table {table} for {dialect:?}"
                );
            }
            for idx in vault_index_names() {
                assert!(
                    ddl.contains(&format!("INDEX {idx} ON ")),
                    "missing index {idx} for {dialect:?}"
                );
            }
            let drop_ddl = render_vault_drop(dialect);
            assert!(drop_ddl.contains("vault_meta"));
            assert!(drop_ddl.contains("vault_local_factor_hint"));
        }

        // MySQL/MariaDB must not emit partial WHERE clauses on indexes and must apply path(255).
        let mysql = render_vault_schema(Dialect::MySql);
        assert!(!mysql.contains(") WHERE "));
        assert!(mysql.contains("path(255)"));
        assert!(mysql.contains("BINARY(16)"));

        // MSSQL must use ON DELETE NO ACTION, DATALENGTH, NVARCHAR, and VARBINARY(MAX).
        let sql_server = render_vault_schema(Dialect::Mssql);
        assert!(!sql_server.contains("ON DELETE RESTRICT"));
        assert!(sql_server.contains("ON DELETE NO ACTION"));
        assert!(sql_server.contains("DATALENGTH("));
        assert!(sql_server.contains("VARBINARY(MAX)"));

        // Postgres must use public. qualification and BYTEA / octet_length.
        let pg = render_vault_schema(Dialect::Postgres);
        assert!(pg.contains("CREATE TABLE public.vault_meta"));
        assert!(pg.contains("BYTEA"));
        assert!(pg.contains("octet_length("));
    }
}
