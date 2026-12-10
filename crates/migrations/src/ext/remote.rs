//! Additive KDBX blob schema (vault migration 3).
use crate::vault_schema::{row_version_col, ts_col};
use crate::{CheckExpr, TableBlueprint};
use neotales_dbapi::Dialect;
use neotales_migration::Migration;

/// Objects owned by the remote extension.
pub const TABLES: [&str; 1] = ["vault_kdbx_blob"];

/// Tenant-scoped ciphertext storage without identity foreign keys.
#[must_use]
pub fn blueprints() -> Vec<TableBlueprint> {
    vec![
        TableBlueprint::new(TABLES[0])
            .column(TableBlueprint::uuid_bytes("id").primary_key())
            .column(TableBlueprint::uuid_bytes("tenant_id").not_null())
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
                TableBlueprint::binary("sha256")
                    .not_null()
                    .check_expr(CheckExpr::ByteLenBetween("sha256".into(), 32, 32)),
            )
            .column(ts_col("created_at", true))
            .column(ts_col("updated_at", true))
            .column(ts_col("deleted_at", false))
            .column(row_version_col())
            .partial_index(
                "vault_kdbx_blob_backend",
                ["tenant_id", "backend_name"],
                true,
                "deleted_at IS NULL",
            ),
    ]
}

/// Render migration 3, preserving all prior migration bytes.
///
/// # Panics
/// Only if static metadata is invalid.
#[must_use]
pub fn migrations(dialect: Dialect) -> Vec<Migration> {
    let bp = blueprints();
    let mut up = bp
        .iter()
        .map(|b| b.render_create(dialect))
        .collect::<Vec<_>>()
        .join("\n\n");
    up.push_str("\nUPDATE vault_meta SET schema_version = 5, min_reader_version = 3, updated_at = '1970-01-01T00:00:00.000000000Z' WHERE singleton = 1;");
    let down = bp
        .iter()
        .rev()
        .map(|b| b.render_drop(dialect))
        .collect::<Vec<_>>()
        .join("\n");
    vec![Migration::new(3, "vault_remote_kdbx", up, Some(down)).expect("static migration")]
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
                let sql = bp.render_create(dialect);
                assert!(sql.contains("vault_kdbx_blob"));
                assert!(!sql.contains("REFERENCES auth_"));
                assert!(!sql.contains("REFERENCES public.auth_"));
                assert!(sql.contains("vault_kdbx_blob_backend"));
            }
        }
    }
}
