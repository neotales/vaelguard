//! Single-use wrapped-response schema, consolidated into Mark 2
//! (`schema_version = 1`). No identity database references.
//!
//! A wrapped response stores only a SHA-256 digest of the `vgw_` bearer token and an opaque
//! `VG01` ciphertext sealed under the active server KEK. Consuming a row is a conditional
//! update guarded by `consumed_at IS NULL` and `expires_at > now`, so a token is usable at
//! most once even under concurrent requests.
use crate::vault_schema::{epoch_col, row_version_col};
use crate::{CheckExpr, OnDelete, TableBlueprint};
use neotales_dbapi::Dialect;
use neotales_migration::Migration;

/// Objects exclusively managed by response wrapping.
pub const TABLES: [&str; 1] = ["vault_wrapped_response"];

fn text(name: &str, max: usize) -> crate::ColumnDef {
    TableBlueprint::string(name, max)
        .not_null()
        .check_expr(CheckExpr::ByteLenBetween(name.into(), 1, max))
}

/// Scope-scoped ciphertext and token digests without identity foreign keys.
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
                TableBlueprint::fixed_binary("token_digest", 32)
                    .not_null()
                    .check_expr(CheckExpr::ByteLenEq("token_digest".into(), 32)),
            )
            // SHA-256 of the raw `vgw_` token. A token is globally random, so the digest is
            // unique across scopes as well as within one.
            .unique_columns(["token_digest"])
            .column(text("kek_id", 128))
            .column(
                TableBlueprint::binary("payload_cipher")
                    .not_null()
                    .check_expr(CheckExpr::ByteLenBetween(
                        "payload_cipher".into(),
                        73,
                        128 * 1024,
                    )),
            )
            .column(text("created_by_kind", 16).check("created_by_kind IN ('user','service_account','system')"))
            .column(TableBlueprint::nullable_uuid_bytes("created_by_id"))
            .column(epoch_col("created_at", true))
            .column(epoch_col("expires_at", true))
            .column(epoch_col("consumed_at", false))
            .column(row_version_col())
            .composite_primary_key(["scope_id", "id"])
            .foreign_key(
                ["scope_id"],
                "vault_scope",
                ["id"],
                OnDelete::Restrict,
            )
            .index(
                "vault_wrapped_response_active",
                ["scope_id", "consumed_at", "expires_at"],
                false,
            ),
    ]
}

/// Render the consolidated Mark 2 wrap migration (no version bump).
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
    vec![
        Migration::new(1, "vault_wrapped_response", up, Some(down)).expect("static wrap migration"),
    ]
}

/// Portable wrap module on the vault ledger.
///
/// # Errors
/// Invalid static metadata.
#[cfg(feature = "server")]
pub fn vaelguard_vault_ext_wrap() -> Result<vaelx_laravel_dbapi::MigrationModule, &'static str> {
    use neotales_migration::Migrations;
    let mut module = vaelx_laravel_dbapi::MigrationModule::new(
        "vaelguard_vault_ext_wrap",
        "vaelguard-vault-ext/wrap/v1",
    )
    .map_err(|_| "invalid wrap module")?
    .managed_objects(TABLES)
    .depends_on("vaelguard_vault_ext_jit");
    for dialect in crate::PORTABLE_DIALECTS {
        module = module.dialect(
            dialect,
            Migrations::new(migrations(dialect)).map_err(|_| "invalid wrap migration")?,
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
                assert!(sql.contains("vault_wrapped_response"));
                assert!(sql.contains("token_digest"));
                assert!(sql.contains("vault_wrapped_response_active"));
                assert!(!sql.contains("REFERENCES auth_"));
                assert!(!sql.contains("REFERENCES public.auth_"));
            }
        }
    }
}
