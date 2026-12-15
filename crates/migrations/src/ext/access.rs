//! Named access policy schema, consolidated into Mark 2 (`schema_version = 1`).

use crate::vault_schema::{epoch_col, row_version_col};
use crate::{CheckExpr, OnDelete, TableBlueprint};
use neotales_dbapi::Dialect;
use neotales_migration::Migration;

/// Tables owned by this extension.
pub const TABLES: [&str; 2] = ["vault_access_policy", "vault_access_policy_binding"];

/// Build scope-isolated policy tables without identity foreign keys.
#[must_use]
pub fn blueprints() -> Vec<TableBlueprint> {
    let policy = TableBlueprint::new(TABLES[0])
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(TableBlueprint::nullable_uuid_bytes("vault_id"))
        .column(
            TableBlueprint::string("name", 128)
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("name".into(), 1, 128)),
        )
        .column(
            TableBlueprint::nullable_text("description")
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
                .default_raw("'system'")
                .check("created_by_kind IN ('user', 'service_account', 'system')"),
        )
        .column(TableBlueprint::nullable_uuid_bytes("created_by_id"))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
        .column(epoch_col("revoked_at", false))
        .column(row_version_col())
        .composite_primary_key(["scope_id", "id"])
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
        .foreign_key(["vault_id"], "vault", ["id"], OnDelete::Restrict)
        .index(
            "vault_access_policy_scope",
            ["scope_id", "status", "priority"],
            false,
        )
        .partial_index(
            "vault_access_policy_name",
            ["scope_id", "name"],
            true,
            "revoked_at IS NULL",
        );
    let binding = TableBlueprint::new(TABLES[1])
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .column(TableBlueprint::uuid_bytes("policy_id").not_null())
        .column(TableBlueprint::string("principal_kind", 32).not_null().check("principal_kind IN ('user', 'group', 'service_account', 'agent_token')"))
        .column(TableBlueprint::nullable_uuid_bytes("principal_id"))
        .column(TableBlueprint::string("external_name", 256).check_expr(CheckExpr::NullableByteLenBetween("external_name".into(), 1, 256)))
        .column(epoch_col("created_at", true))
        .column(epoch_col("revoked_at", false))
        .column(row_version_col())
        .composite_primary_key(["scope_id", "id"])
        .table_check("(principal_id IS NOT NULL AND external_name IS NULL) OR (principal_id IS NULL AND external_name IS NOT NULL AND principal_kind = 'group')")
        .foreign_key(["scope_id", "policy_id"], TABLES[0], ["scope_id", "id"], OnDelete::Restrict)
        .partial_index("vault_access_binding_id", ["scope_id", "policy_id", "principal_kind", "principal_id"], true, "principal_id IS NOT NULL AND revoked_at IS NULL")
        .partial_index("vault_access_binding_name", ["scope_id", "policy_id", "principal_kind", "external_name"], true, "external_name IS NOT NULL AND revoked_at IS NULL");
    vec![policy, binding]
}

/// Render the consolidated Mark 2 access-policy migration (no version bump).
///
/// # Panics
/// Panics if the statically defined migration metadata is invalid or `dialect` is not in
/// [`crate::PORTABLE_DIALECTS`].
#[must_use]
pub fn migrations(dialect: Dialect) -> Vec<Migration> {
    let bp = blueprints();
    let up = bp
        .iter()
        .map(|b| b.render_create(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n\n");
    let down = bp
        .iter()
        .rev()
        .map(|b| b.render_drop(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n");
    vec![Migration::new(1, "vault_access_policies", up, Some(down)).expect("static migration")]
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
    .depends_on("vaelguard_vault_mark2");
    for dialect in crate::PORTABLE_DIALECTS {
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
            assert_eq!(migrations[0].version(), 1);
            for bp in super::blueprints() {
                let sql = bp.render_create(dialect).expect("dialect is portable");
                assert!(sql.contains(bp.name()));
                assert!(!sql.contains("REFERENCES auth_"));
                assert!(!sql.contains("REFERENCES public.auth_"));
            }
        }
    }
}
