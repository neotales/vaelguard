//! Named access policy schema (vault migration 2).

use crate::vault_schema::{render_vault_meta_version_update, row_version_col, ts_col};
use crate::{CheckExpr, OnDelete, TableBlueprint};
use neotales_dbapi::Dialect;
use neotales_migration::Migration;

/// Tables owned by this extension.
pub const TABLES: [&str; 2] = ["vault_access_policy", "vault_access_policy_binding"];

/// Build tenant-isolated policy tables without identity foreign keys.
#[must_use]
pub fn blueprints() -> Vec<TableBlueprint> {
    let policy = TableBlueprint::new(TABLES[0])
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(
            TableBlueprint::string("name", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("name".into(), 1, 128)),
        )
        .column(
            TableBlueprint::string("description", 512)
                .check_expr(CheckExpr::NullableByteLenMax("description".into(), 512)),
        )
        .column(
            TableBlueprint::text("document")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("document".into(), 2, 16384)),
        )
        .column(
            TableBlueprint::bigint("priority")
                .not_null()
                .default_raw("0"),
        )
        .column(
            TableBlueprint::string("status", 16)
                .not_null()
                .default_raw("'active'")
                .check("status IN ('active', 'disabled', 'revoked')"),
        )
        .column(
            TableBlueprint::string("created_by_kind", 32)
                .not_null()
                .check("created_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::uuid_bytes("created_by_id"))
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .unique_columns(["tenant_id", "id"])
        .index(
            "vault_access_policy_tenant",
            ["tenant_id", "status", "priority"],
            false,
        )
        .partial_index(
            "vault_access_policy_name",
            ["tenant_id", "name"],
            true,
            "revoked_at IS NULL",
        );
    let binding = TableBlueprint::new(TABLES[1])
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .column(TableBlueprint::uuid_bytes("policy_id").not_null())
        .column(TableBlueprint::string("principal_kind", 32).not_null().check("principal_kind IN ('user', 'group', 'service_account', 'agent_token')"))
        .column(TableBlueprint::uuid_bytes("principal_id"))
        .column(TableBlueprint::string("external_name", 256).check_expr(CheckExpr::NullableByteLenBetween("external_name".into(), 1, 256)))
        .column(ts_col("created_at", true))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .table_check("(principal_id IS NOT NULL AND external_name IS NULL) OR (principal_id IS NULL AND external_name IS NOT NULL AND principal_kind = 'group')")
        .foreign_key(["tenant_id", "policy_id"], TABLES[0], ["tenant_id", "id"], OnDelete::Restrict)
        .partial_index("vault_access_binding_id", ["tenant_id", "policy_id", "principal_kind", "principal_id"], true, "principal_id IS NOT NULL AND revoked_at IS NULL")
        .partial_index("vault_access_binding_name", ["tenant_id", "policy_id", "principal_kind", "external_name"], true, "external_name IS NOT NULL AND revoked_at IS NULL");
    vec![policy, binding]
}

/// Render additive migration 2.
///
/// # Panics
/// Panics if the statically defined migration metadata is invalid or `dialect` is not in
/// [`crate::PORTABLE_DIALECTS`].
#[must_use]
pub fn migrations(dialect: Dialect) -> Vec<Migration> {
    let bp = blueprints();
    let mut up = bp
        .iter()
        .map(|b| b.render_create(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n\n");
    up.push('\n');
    up.push_str(&render_vault_meta_version_update(dialect, 4));
    let down = bp
        .iter()
        .rev()
        .map(|b| b.render_drop(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n");
    vec![Migration::new(2, "vault_access_policies", up, Some(down)).expect("static migration")]
}

/// Build the portable module, on the vault ledger.
///
/// # Errors
/// Returns an error for invalid static module definitions.
#[cfg(feature = "server")]
pub fn vaelguard_vault_ext_access() -> Result<vaelx_laravel_dbapi::MigrationModule, &'static str> {
    use neotales_migration::Migrations;
    let mut module = vaelx_laravel_dbapi::MigrationModule::new(
        "vaelguard_vault_ext_access",
        "vaelguard-vault-ext/access/v1",
    )
    .map_err(|_| "invalid access module")?
    .managed_objects(TABLES)
    .depends_on("vaelguard_vault");
    for dialect in crate::PORTABLE_DIALECTS {
        // A module has its own version sequence even though native drivers append v2.
        let migration = migrations(dialect).remove(0);
        module = module.dialect(
            dialect,
            Migrations::new(vec![migration]).map_err(|_| "invalid access migration")?,
        );
    }
    Ok(module)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "server")]
    #[test]
    fn portable_module_covers_seven_dialects() {
        let module = super::vaelguard_vault_ext_access().expect("access module");
        for dialect in crate::PORTABLE_DIALECTS {
            assert!(module.supports_dialect(dialect));
        }
    }

    #[test]
    fn seven_dialects_without_identity_foreign_keys() {
        for dialect in crate::PORTABLE_DIALECTS {
            let migrations = super::migrations(dialect);
            assert_eq!(migrations.len(), 1);
            for bp in super::blueprints() {
                let sql = bp.render_create(dialect).expect("dialect is portable");
                assert!(sql.contains(bp.name()));
                assert!(!sql.contains("REFERENCES auth_"));
                assert!(!sql.contains("REFERENCES public.auth_"));
            }
        }
    }
}
