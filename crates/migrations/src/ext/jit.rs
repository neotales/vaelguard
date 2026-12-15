//! Additive JIT schema, migration 5. No identity database references.
use crate::vault_schema::{render_vault_meta_version_update, row_version_col, ts_col};
use crate::{CheckExpr, OnDelete, TableBlueprint};
use neotales_dbapi::Dialect;
use neotales_migration::Migration;

/// Objects exclusively managed by JIT.
pub const TABLES: [&str; 3] = ["vault_jit_target", "vault_jit_request", "vault_jit_lease"];
fn base(name: &str) -> TableBlueprint {
    TableBlueprint::new(name)
        .column(TableBlueprint::uuid_bytes("id").primary_key())
        .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
        .unique_columns(["tenant_id", "id"])
        .column(ts_col("created_at", true))
        .column(ts_col("updated_at", true))
}
fn target_ref(bp: TableBlueprint) -> TableBlueprint {
    bp.column(TableBlueprint::uuid_bytes("target_id").not_null())
        .foreign_key(
            ["tenant_id", "target_id"],
            TABLES[0],
            ["tenant_id", "id"],
            OnDelete::Restrict,
        )
}
fn text(name: &str, max: usize) -> crate::ColumnDef {
    TableBlueprint::string(name, max)
        .not_null()
        .check_expr(CheckExpr::ByteLenBetween(name.into(), 1, max))
}
/// Tenant-composite references; only hashes, never issued secrets, are persisted.
#[must_use]
pub fn blueprints() -> Vec<TableBlueprint> {
    let target = base(TABLES[0])
        .column(text("name", 64))
        .column(text("target_kind", 16).check("target_kind IN ('postgres','mysql','mariadb','mssql','aws_sts','gcp_iam','azure_oidc','ssh_vm')"))
        .column(TableBlueprint::text("config_json").not_null().check_expr(CheckExpr::ByteLenBetween("config_json".into(), 2, 8192)))
        .column(TableBlueprint::string("credential_env", 128).check_expr(CheckExpr::NullableByteLenBetween("credential_env".into(), 1, 128)))
        .column(TableBlueprint::bigint("approval_required").not_null().default_raw("1").check("approval_required IN (0,1)"))
        .column(TableBlueprint::bigint("max_ttl_secs").not_null().check("max_ttl_secs BETWEEN 1 AND 43200"))
        .column(text("status",16).check("status IN ('active','disabled','revoked')"))
        .column(ts_col("revoked_at", false))
        .column(row_version_col())
        .partial_index("vault_jit_target_name", ["tenant_id","name"], true, "revoked_at IS NULL");
    let request = target_ref(base(TABLES[1]))
        .unique_columns(["tenant_id", "target_id", "id"])
        .column(text("requester_kind", 32).check("requester_kind IN ('user','service_account')"))
        .column(TableBlueprint::uuid_bytes("requester_id").not_null())
        .column(text("reason", 512))
        .column(
            TableBlueprint::bigint("requested_ttl_secs")
                .not_null()
                .check("requested_ttl_secs BETWEEN 1 AND 43200"),
        )
        .column(
            text("status", 16)
                .check("status IN ('pending','approved','denied','consumed','expired')"),
        )
        .column(TableBlueprint::uuid_bytes("approver_id"))
        .column(ts_col("decided_at", false))
        .column(row_version_col())
        .index(
            "vault_jit_request_tenant",
            ["tenant_id", "status", "id"],
            false,
        );
    let lease = target_ref(base(TABLES[2]))
        .column(TableBlueprint::uuid_bytes("request_id"))
        .column(TableBlueprint::fixed_binary("endpoint_fingerprint",32).check_expr(CheckExpr::NullableByteLenBetween("endpoint_fingerprint".into(),32,32)))
        .foreign_key(["tenant_id","target_id","request_id"], TABLES[1], ["tenant_id","target_id","id"], OnDelete::Restrict)
        .column(text("principal_kind",32).check("principal_kind IN ('user','service_account')"))
        .column(TableBlueprint::uuid_bytes("principal_id").not_null())
        .column(TableBlueprint::string("external_username",64).not_null().check_expr(CheckExpr::ByteLenBetween("external_username".into(),0,64)))
        .column(text("lease_kind",16).check("lease_kind IN ('postgres','mysql','mariadb','mssql','aws_sts','gcp_iam','azure_oidc','ssh_vm')"))
        .column(TableBlueprint::uuid_bytes("ssh_ca_id"))
        .foreign_key(["tenant_id","ssh_ca_id"], "vault_ssh_ca", ["tenant_id","id"], OnDelete::Restrict)
        .column(TableBlueprint::bigint("ssh_cert_serial").check("ssh_cert_serial IS NULL OR ssh_cert_serial >= 1"))
        .column(ts_col("expires_at",true))
        .column(ts_col("revoked_at",false))
        .column(text("status",16).check("status IN ('pending','active','revoked','expired')"))
        .column(TableBlueprint::fixed_binary("credential_hash",32).not_null().check_expr(CheckExpr::ByteLenEq("credential_hash".into(),32)))
        .partial_index("vault_jit_lease_request", ["tenant_id","request_id"], true, "request_id IS NOT NULL")
        .index("vault_jit_lease_expiry", ["status","expires_at","id"], false)
        .index("vault_jit_lease_tenant", ["tenant_id","id"], false);
    vec![target, request, lease]
}
/// Render migration 5 while preserving all earlier migration bytes.
///
/// # Panics
/// Static metadata is invalid or `dialect` is not in [`crate::PORTABLE_DIALECTS`].
#[must_use]
pub fn migrations(dialect: Dialect) -> Vec<Migration> {
    let bp = blueprints();
    let mut up = bp
        .iter()
        .map(|b| b.render_create(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n\n");
    up.push('\n');
    up.push_str(&render_vault_meta_version_update(dialect, 7));
    let down = bp
        .iter()
        .rev()
        .map(|b| b.render_drop(dialect).expect("dialect is portable"))
        .collect::<Vec<_>>()
        .join("\n");
    vec![Migration::new(5, "vault_jit", up, Some(down)).expect("static JIT migration")]
}
/// JIT module on the vault ledger.
///
/// # Errors
/// Invalid static metadata.
#[cfg(feature = "server")]
pub fn vaelguard_vault_ext_jit() -> Result<vaelx_laravel_dbapi::MigrationModule, &'static str> {
    use neotales_migration::Migrations;
    let mut module = vaelx_laravel_dbapi::MigrationModule::new(
        "vaelguard_vault_ext_jit",
        "vaelguard-vault-ext/jit/v1",
    )
    .map_err(|_| "invalid jit module")?
    .managed_objects(TABLES)
    .depends_on("vaelguard_vault_ext_pki");
    for dialect in crate::PORTABLE_DIALECTS {
        module = module.dialect(
            dialect,
            Migrations::new(migrations(dialect)).map_err(|_| "invalid jit migration")?,
        );
    }
    Ok(module)
}
#[cfg(test)]
mod tests {
    #[test]
    fn seven_dialects_without_identity_references() {
        for dialect in crate::PORTABLE_DIALECTS {
            for (bp, name) in super::blueprints().iter().zip(super::TABLES) {
                let sql = bp.render_create(dialect).expect("dialect is portable");
                assert!(sql.contains(name));
                assert!(!sql.contains("REFERENCES auth_"));
                assert!(!sql.contains("REFERENCES public.auth_"));
            }
        }
    }
}
