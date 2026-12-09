//! Executable compatibility boundaries for neotales-dbapi schema alpha.4.
//!
//! Keep these canaries alongside the local vault renderer so a later upstream
//! upgrade can make its removal an explicit, tested decision.

use neotales_dbapi::query::Expr;
use neotales_dbapi::schema::{ReferentialAction, SchemaBuilder};
use neotales_dbapi::{Dialect, ErrorKind};
use vaelguard_store_dbapi::schema::PORTABLE_DIALECTS;

#[test]
fn upstream_partial_indexes_need_an_explicit_mysql_fallback() {
    let plan = SchemaBuilder::new()
        .create("example", |table| {
            table.binary("tenant_id").length(16);
            table.string("slug").length(64);
            table.string("deleted_at").nullable();
            table
                .unique(["tenant_id", "slug"])
                .name("example_live")
                .where_expr(Expr::raw("deleted_at IS NULL", vec![]));
        })
        .build();
    for dialect in PORTABLE_DIALECTS {
        let result = plan.to_script(dialect);
        if matches!(dialect, Dialect::MySql | Dialect::MariaDb) {
            assert_eq!(
                result.expect_err("no fallback").kind(),
                ErrorKind::Unsupported
            );
        } else {
            let sql = result.expect("filtered unique index");
            assert!(sql.contains("create unique index"));
            assert!(sql.contains("where (deleted_at IS NULL)"));
        }
    }
}

#[test]
fn upstream_index_columns_cannot_encode_mysql_prefixes_as_names() {
    let plan = SchemaBuilder::new()
        .create("example", |table| {
            table.string("path").length(1024);
            table.index("path(255)");
        })
        .build();
    // IndexColumn has only name and direction: parentheses are not a prefix API.
    // They are safely quoted as part of the column name, not emitted as a prefix.
    for dialect in [Dialect::MySql, Dialect::MariaDb] {
        let sql = plan.to_script(dialect).expect("quoted identifier");
        assert!(sql.contains("`path(255)`"));
        assert!(!sql.contains("`path`(255)"));
    }
}

#[test]
fn upstream_supports_composite_keys_table_checks_and_qualified_references() {
    for dialect in PORTABLE_DIALECTS {
        let (table_name, parent) = if dialect == Dialect::Postgres {
            ("public.child", "public.parent")
        } else {
            ("child", "parent")
        };
        let plan = SchemaBuilder::new()
            .create(table_name, |table| {
                table.big_integer("tenant_id");
                table.big_integer("parent_id");
                table.big_integer("ceiling");
                table.big_integer("used").check(
                    "child_used_limit",
                    Expr::raw("used >= 0 AND used <= ceiling", vec![]),
                );
                table.primary(["tenant_id", "parent_id"]);
                table
                    .foreign(["tenant_id", "parent_id"])
                    .references(parent, ["tenant_id", "id"])
                    .on_delete(if dialect == Dialect::Mssql {
                        ReferentialAction::NoAction
                    } else {
                        ReferentialAction::Restrict
                    });
            })
            .build();
        let sql = plan.to_script(dialect).expect("supported constraints");
        assert!(sql.contains("primary key ("));
        assert!(sql.contains("foreign key ("));
        assert!(sql.contains("check ((used >= 0 AND used <= ceiling))"));
        if dialect == Dialect::Postgres {
            assert!(sql.contains("\"public\".\"child\""));
            assert!(sql.contains("references \"public\".\"parent\""));
        }
    }
}
