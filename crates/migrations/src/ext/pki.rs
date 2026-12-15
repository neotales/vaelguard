//! PKI and OpenSSH CA schema, consolidated into Mark 2 (`schema_version = 1`).
use crate::vault_schema::{epoch_col, row_version_col};
use crate::{CheckExpr, OnDelete, TableBlueprint};
use neotales_dbapi::Dialect;
use neotales_migration::Migration;

/// Objects owned exclusively by this extension.
pub const TABLES: [&str; 7] = [
    "vault_pki_ca",
    "vault_pki_role",
    "vault_pki_cert",
    "vault_pki_crl",
    "vault_ssh_ca",
    "vault_ssh_role",
    "vault_ssh_cert",
];

fn hex_serial(col: crate::ColumnDef) -> crate::ColumnDef {
    col.check_expr(CheckExpr::DialectSpecific {
        sqlite: "serial NOT GLOB '*[^0-9a-f]*'".into(),
        postgres: "serial ~ '^[0-9a-f]+$'".into(),
        other: None,
    })
}

fn base(name: &str) -> TableBlueprint {
    TableBlueprint::new(name)
        .column(TableBlueprint::uuid_bytes("scope_id").not_null())
        .column(
            TableBlueprint::uuid_bytes("id")
                .not_null()
                .check_expr(CheckExpr::NonZeroUuid("id".to_owned())),
        )
        .composite_primary_key(["scope_id", "id"])
        .foreign_key(["scope_id"], "vault_scope", ["id"], OnDelete::Restrict)
}

fn name_col(bp: TableBlueprint, index: &str, role: bool) -> TableBlueprint {
    let mut bp = bp.column(
        TableBlueprint::string("name", 128)
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("name".into(), 1, 128)),
    );
    bp = if role {
        bp.partial_index(
            index,
            ["scope_id", "ca_id", "name"],
            true,
            "revoked_at IS NULL",
        )
    } else {
        bp.partial_index(index, ["scope_id", "name"], true, "revoked_at IS NULL")
    };
    bp
}

fn lifecycle(bp: TableBlueprint, ca: bool) -> TableBlueprint {
    bp.column(
        TableBlueprint::string("status", 16)
            .not_null()
            .default_raw("'active'")
            .check(if ca {
                "status IN ('active', 'rotated', 'revoked')"
            } else {
                "status IN ('active', 'disabled', 'revoked')"
            }),
    )
    .column(epoch_col("created_at", true))
    .column(epoch_col("updated_at", true))
    .column(epoch_col("revoked_at", false))
    .column(row_version_col())
}

fn ca_ref(bp: TableBlueprint, table: &str) -> TableBlueprint {
    bp.column(TableBlueprint::uuid_bytes("ca_id").not_null())
        .foreign_key(
            ["scope_id", "ca_id"],
            table,
            ["scope_id", "id"],
            OnDelete::Restrict,
        )
}

fn cipher(bp: TableBlueprint) -> TableBlueprint {
    bp.column(
        TableBlueprint::binary("ca_key_cipher")
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("ca_key_cipher".into(), 73, 65536)),
    )
    .column(
        TableBlueprint::string("kek_id", 64)
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("kek_id".into(), 1, 64)),
    )
}

fn algorithm(bp: TableBlueprint) -> TableBlueprint {
    bp.column(
        TableBlueprint::string("algorithm", 16)
            .not_null()
            .check("algorithm IN ('ed25519', 'ec-p256')"),
    )
}

fn json_col(bp: TableBlueprint, name: &str) -> TableBlueprint {
    bp.column(
        TableBlueprint::text(name)
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween(name.into(), 2, 16384)),
    )
}

fn cert_material(bp: TableBlueprint) -> TableBlueprint {
    bp.column(
        TableBlueprint::binary("cert_der")
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("cert_der".into(), 64, 65536)),
    )
    .column(
        TableBlueprint::fixed_binary("cert_sha256", 32)
            .not_null()
            .check_expr(CheckExpr::ByteLenEq("cert_sha256".into(), 32)),
    )
    .column(hex_serial(
        TableBlueprint::string("serial", 40)
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("serial".into(), 1, 40)),
    ))
    .column(
        TableBlueprint::text("subject")
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("subject".into(), 1, 512)),
    )
    .column(epoch_col("not_before", true))
    .column(epoch_col("not_after", true))
    .table_check("not_after > not_before")
}

fn role_base(name: &str, ca: &str, index: &str) -> TableBlueprint {
    lifecycle(name_col(ca_ref(base(name), ca), index, true), false)
        .unique_columns(["scope_id", "ca_id", "id"])
        .column(
            TableBlueprint::bigint("ttl_secs")
                .not_null()
                .check("ttl_secs >= 1"),
        )
        .column(
            TableBlueprint::bigint("max_ttl_secs")
                .not_null()
                .check("max_ttl_secs >= ttl_secs"),
        )
}

fn cert_base(name: &str, ca: &str, role: &str) -> TableBlueprint {
    ca_ref(base(name), ca)
        .column(TableBlueprint::uuid_bytes("role_id").not_null())
        .foreign_key(
            ["scope_id", "ca_id", "role_id"],
            role,
            ["scope_id", "ca_id", "id"],
            OnDelete::Restrict,
        )
        .column(
            TableBlueprint::string("status", 16)
                .not_null()
                .check("status IN ('good', 'revoked')"),
        )
        .column(epoch_col("revoked_at", false))
        .column(epoch_col("created_at", true))
        .column(epoch_col("updated_at", true))
}

/// Seven scope-isolated tables, without identity references.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn blueprints() -> Vec<TableBlueprint> {
    let ca = cert_material(cipher(algorithm(lifecycle(
        name_col(base(TABLES[0]), "vault_pki_ca_name", false),
        true,
    ))))
    .column(TableBlueprint::string("ca_level", 16).not_null().check("ca_level IN ('root', 'intermediate')"))
    .column(TableBlueprint::nullable_uuid_bytes("parent_ca_id"))
    .foreign_key(["scope_id", "parent_ca_id"], TABLES[0], ["scope_id", "id"], OnDelete::Restrict)
    .table_check("(ca_level = 'root' AND parent_ca_id IS NULL) OR (ca_level = 'intermediate' AND parent_ca_id IS NOT NULL)")
    .column(TableBlueprint::bigint("path_len").check("path_len IS NULL OR path_len BETWEEN 0 AND 255"))
    .column(TableBlueprint::string("created_by_kind", 32).not_null().default_raw("'system'").check("created_by_kind IN ('user', 'service_account', 'system')"))
    .column(TableBlueprint::nullable_uuid_bytes("created_by_id"));
    let mut role = role_base(TABLES[1], TABLES[0], "vault_pki_role_name")
        .table_check("max_ttl_secs <= 31536000");
    for field in ["algorithms_json", "allowed_domains_json"] {
        role = json_col(role, field);
    }
    for field in ["allow_any_name", "server_flag", "client_flag"] {
        role = role.column(
            TableBlueprint::bigint(field)
                .not_null()
                .check(format!("{field} IN (0, 1)")),
        );
    }
    let cert = json_col(cert_material(cert_base(TABLES[2], TABLES[0], TABLES[1])), "sans_json")
        .column(TableBlueprint::binary("subject_key_cipher")
            .check_expr(CheckExpr::NullableByteLenBetween("subject_key_cipher".into(), 73, 65536)))
        .column(TableBlueprint::string("kek_id", 64)
            .check_expr(CheckExpr::NullableByteLenBetween("kek_id".into(), 1, 64)))
        .table_check("(subject_key_cipher IS NULL AND kek_id IS NULL) OR (subject_key_cipher IS NOT NULL AND kek_id IS NOT NULL)")
        .column(TableBlueprint::string("revocation_reason", 64))
        .unique_columns(["scope_id", "ca_id", "serial"]);
    let crl = ca_ref(base(TABLES[3]), TABLES[0])
        .column(
            TableBlueprint::bigint("crl_seq")
                .not_null()
                .check("crl_seq >= 1"),
        )
        .column(
            TableBlueprint::binary("crl_der")
                .not_null()
                .check_expr(CheckExpr::ByteLenBetween("crl_der".into(), 64, 1_048_576)),
        )
        .column(
            TableBlueprint::fixed_binary("crl_sha256", 32)
                .not_null()
                .check_expr(CheckExpr::ByteLenEq("crl_sha256".into(), 32)),
        )
        .column(epoch_col("this_update", true))
        .column(epoch_col("next_update", true))
        .column(epoch_col("created_at", true))
        .table_check("next_update > this_update")
        .unique_columns(["scope_id", "ca_id", "crl_seq"]);
    let ssh_ca = cipher(algorithm(lifecycle(
        name_col(base(TABLES[4]), "vault_ssh_ca_name", false),
        true,
    )))
    .column(
        TableBlueprint::binary("public_key_wire")
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween(
                "public_key_wire".into(),
                32,
                16384,
            )),
    )
    .column(
        TableBlueprint::text("public_key_line")
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("public_key_line".into(), 1, 1024)),
    );
    let ssh_role = json_col(json_col(role_base(TABLES[5], TABLES[4], "vault_ssh_role_name"), "allowed_principals_json"), "allowed_extensions_json")
        .column(TableBlueprint::string("cert_type", 8).not_null().check("cert_type IN ('user', 'host')"))
        .table_check("(cert_type = 'user' AND max_ttl_secs <= 86400) OR (cert_type = 'host' AND max_ttl_secs <= 604800)")
        .column(TableBlueprint::nullable_text("force_command").check_expr(CheckExpr::NullableByteLenMax("force_command".into(), 1024)))
        .column(TableBlueprint::string("source_address", 256));
    let ssh_cert = json_col(
        cert_base(TABLES[6], TABLES[4], TABLES[5]),
        "principals_json",
    )
    .column(
        TableBlueprint::bigint("serial")
            .not_null()
            .check("serial >= 1"),
    )
    .column(
        TableBlueprint::string("cert_type", 8)
            .not_null()
            .check("cert_type IN ('user', 'host')"),
    )
    .column(TableBlueprint::string("key_id", 128).not_null())
    .column(epoch_col("valid_after", true))
    .column(epoch_col("valid_before", true).check("valid_before > valid_after"))
    .column(
        TableBlueprint::nullable_text("force_command")
            .check_expr(CheckExpr::NullableByteLenMax("force_command".into(), 1024)),
    )
    .column(TableBlueprint::string("source_address", 256))
    .column(
        TableBlueprint::binary("cert_blob")
            .not_null()
            .check_expr(CheckExpr::ByteLenBetween("cert_blob".into(), 64, 16384)),
    )
    .unique_columns(["scope_id", "ca_id", "serial"]);
    vec![ca, role, cert, crl, ssh_ca, ssh_role, ssh_cert]
}
/// Render the consolidated Mark 2 PKI/SSH migration (no version bump).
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
    vec![Migration::new(1, "vault_pki_ssh_ca", up, Some(down)).expect("static migration")]
}
/// Portable extension on the vault ledger.
///
/// # Errors
/// Invalid static module definitions.
#[cfg(feature = "server")]
pub fn vaelguard_vault_ext_pki() -> Result<vaelx_laravel_dbapi::MigrationModule, &'static str> {
    use neotales_migration::Migrations;
    let mut module = vaelx_laravel_dbapi::MigrationModule::new(
        "vaelguard_vault_ext_pki",
        "vaelguard-vault-ext/pki/v1",
    )
    .map_err(|_| "invalid pki module")?
    .managed_objects(TABLES)
    .depends_on("vaelguard_vault_ext_remote");
    for dialect in crate::PORTABLE_DIALECTS {
        module = module.dialect(
            dialect,
            Migrations::new(migrations(dialect)).map_err(|_| "invalid pki migration")?,
        );
    }
    Ok(module)
}
#[cfg(test)]
mod tests {
    #[test]
    fn seven_dialects_without_identity_references() {
        for dialect in crate::PORTABLE_DIALECTS {
            let bps = super::blueprints();
            assert_eq!(bps.len(), 7);
            for (bp, name) in bps.iter().zip(super::TABLES) {
                let sql = bp.render_create(dialect).expect("dialect is portable");
                assert!(sql.contains(name));
                assert!(!sql.contains("REFERENCES auth_"));
                assert!(!sql.contains("REFERENCES public.auth_"));
            }
        }
    }
}
