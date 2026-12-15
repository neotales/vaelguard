//! Executable compatibility boundaries for neotales-dbapi schema 0.1.2.
//!
//! Keep these canaries alongside the local vault renderer so a later upstream
//! upgrade can make its removal an explicit, tested decision.

use neotales_dbapi::query::Expr;
use neotales_dbapi::schema::{IndexColumn, PartialIndexFallback, ReferentialAction, SchemaBuilder};
use neotales_dbapi::{Dialect, ErrorKind};
use vaelguard_migrations::schema::PORTABLE_DIALECTS;

#[test]
fn upstream_partial_indexes_default_to_error_but_allow_explicit_mysql_fallback() {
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
    let fallback_plan = SchemaBuilder::new()
        .create("example", |table| {
            table.string("slug").length(64);
            table.string("deleted_at").nullable();
            table
                .unique(["slug"])
                .name("example_live")
                .where_expr(Expr::raw("deleted_at IS NULL", vec![]))
                .partial_index_fallback(PartialIndexFallback::DropPredicateNonUnique);
        })
        .build();
    for dialect in PORTABLE_DIALECTS {
        let result = plan.to_script(dialect);
        if matches!(dialect, Dialect::MySql | Dialect::MariaDb) {
            assert_eq!(
                result.expect_err("no fallback").kind(),
                ErrorKind::Unsupported
            );
            let fallback = fallback_plan
                .to_script(dialect)
                .expect("explicit non-unique fallback");
            assert!(
                fallback.contains("add index"),
                "expected non-unique fallback SQL: {fallback}"
            );
            assert!(!fallback.contains("add unique"), "{fallback}");
            assert!(!fallback.contains("where"), "{fallback}");
        } else {
            let sql = result.expect("filtered unique index");
            assert!(sql.contains("create unique index"));
            assert!(sql.contains("where (deleted_at IS NULL)"));
        }
    }
}

#[test]
fn upstream_index_columns_support_prefixes_and_quote_raw_parenthesized_names() {
    let prefix_plan = SchemaBuilder::new()
        .create("example", |table| {
            table.string("path").length(1024);
            table
                .index("path")
                .columns([IndexColumn::new("path").prefix(255)]);
        })
        .build();
    let raw_name_plan = SchemaBuilder::new()
        .create("example", |table| {
            table.string("path(255)").length(1024);
            table.index("path(255)");
        })
        .build();
    for dialect in [Dialect::MySql, Dialect::MariaDb] {
        let sql = prefix_plan.to_script(dialect).expect("prefix syntax");
        assert!(sql.contains("`path`(255)"));
        let raw_sql = raw_name_plan.to_script(dialect).expect("quoted identifier");
        assert!(raw_sql.contains("`path(255)`"));
        assert!(!raw_sql.contains("`path`(255)"));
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
