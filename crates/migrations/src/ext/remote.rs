//! KDBX blob schema, consolidated into Mark 2 (`schema_version = 1`).
use crate::vault_schema::{epoch_col, row_version_col};
use crate::{CheckExpr, OnDelete, TableBlueprint};
use neotales_dbapi::Dialect;
use neotales_migration::Migration;

/// Objects owned by the remote extension.
pub const TABLES: [&str; 1] = ["vault_kdbx_blob"];

/// Scope-scoped ciphertext storage without identity foreign keys.
#[must_use]
pub fn blueprints() -> Vec<TableBlueprint> {
    vec![
        TableBlueprint::new(TABLES[0])
            .column(TableBlueprint::uuid_bytes("scope_id").not_null())
            .column(
                TableBlueprint::uuid_bytes("id")
                    .not_null()
                    .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
            )
            .column(
                TableBlueprint::string("backend_name", 64)
                    .not_null()
                    .check_expr(CheckExpr::ByteLenBetween("backend_name".into(), 1, 64)),
            )
            .column(
                TableBlueprint::string("kek_id", 64)
                    .not_null()
                    .check_expr(CheckExpr::ByteLenBetween("kek_id".into(), 1, 64)),
            )
            .column(
                TableBlueprint::binary("blob_cipher")
                    .not_null()
                    .check_expr(CheckExpr::ByteLenMin("blob_cipher".into(), 73)),
            )
            .column(
                TableBlueprint::binary("passphrase_cipher")
                    .not_null()
                    .check_expr(CheckExpr::ByteLenMin("passphrase_cipher".into(), 73)),
            )
            .column(TableBlueprint::binary("keyfile_cipher"))
            .column(
                TableBlueprint::fixed_binary("sha256", 32)
                    .not_null()
                    .check_expr(CheckExpr::ByteLenEq("sha256".into(), 32)),
            )
            .column(epoch_col("created_at", true))
            .column(epoch_col("updated_at", true))
            .column(epoch_col("deleted_at", false))
            .column(row_version_col())
            .composite_primary_key(["scope_id", "id"])
            .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
            .partial_index(
                "vault_kdbx_blob_backend",
                ["scope_id", "backend_name"],
                true,
                "deleted_at IS NULL",
            ),
    ]
}

/// Render the consolidated Mark 2 KDBX migration (no version bump).
///
/// # Panics
/// Static metadata is invalid or `dialect` is not in [`crate::PORTABLE_DIALECTS`].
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
    vec![Migration::new(1, "vault_remote_kdbx", up, Some(down)).expect("static migration")]
}

/// Portable remote module on the vault ledger.
///
/// # Errors
/// Invalid static module definitions.
#[cfg(feature = "server")]
pub fn vaelguard_vault_ext_remote() -> Result<vaelx_laravel_dbapi::MigrationModule, &'static str> {
    use neotales_migration::Migrations;
    let mut module = vaelx_laravel_dbapi::MigrationModule::new(
        "vaelguard_vault_ext_remote",
        "vaelguard-vault-ext/remote/v1",
    )
    .map_err(|_| "invalid remote module")?
    .managed_objects(TABLES)
    .depends_on("vaelguard_vault_ext_access");
    for dialect in crate::PORTABLE_DIALECTS {
        module = module.dialect(
            dialect,
            Migrations::new(migrations(dialect)).map_err(|_| "invalid remote migration")?,
        );
    }
    Ok(module)
}

#[cfg(test)]
mod tests {
    #[test]
    fn seven_dialects_without_identity_references() {
        for dialect in crate::PORTABLE_DIALECTS {
            for bp in super::blueprints() {
                let sql = bp.render_create(dialect).expect("dialect is portable");
                assert!(sql.contains("vault_kdbx_blob"));
                assert!(!sql.contains("REFERENCES auth_"));
                assert!(!sql.contains("REFERENCES public.auth_"));
                assert!(sql.contains("vault_kdbx_blob_backend"));
            }
        }
    }
}
