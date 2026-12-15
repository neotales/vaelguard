//! Binding compatibility canaries for the published DBAPI 0.1.1 compiler.
//!
//! Read SQL literals from production sources so new queries join this coverage
//! automatically. These check lexical compilation, not server SQL semantics.

use std::path::Path;

use neotales_dbapi::bind::{Params, compile};
use neotales_dbapi::query::prelude::{Delete, Expr, Insert, Query, Select, Update, col, qcol, tbl};
use neotales_dbapi::{DbType, Dialect, ErrorKind, Parameter, QueryOptions, Value};
use syn::visit::Visit;
use vaelguard_store::schema::PORTABLE_DIALECTS;

const MSSQL_LOCKS: [&str; 3] = [
    "EXEC sp_getapplock @Resource = @P1, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 5000",
    "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = 'vaelguard:bootstrap', @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 10000; SELECT CAST(@r AS BIGINT) AS ok",
    "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = @P1, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 10000; SELECT CAST(@r AS BIGINT) AS ok",
];

fn parameter() -> Parameter {
    Parameter::new(DbType::I64, Value::I64(1)).expect("parameter")
}

fn assert_native(query: &dyn Query, dialect: Dialect) -> String {
    let built = query.render(dialect).expect("portable AST");
    let options = QueryOptions::new().bind_all(built.parameters());
    let (sql, params) = options
        .resolve_for_dialect(built.sql(), dialect)
        .expect("native bindings");
    assert_eq!(sql, built.sql(), "{dialect:?}");
    assert_eq!(params, built.parameters(), "{dialect:?}");
    sql.into_owned()
}

#[test]
fn portable_ast_clauses_and_native_bindings_cover_all_seven_dialects() {
    let select = Select::from_table(tbl("vault_secrets").as_("s"))
        .select_table_all("s")
        .inner_join(
            tbl("vault").as_("v"),
            qcol("v", "id").eq(qcol("s", "vault_id")),
        )
        .where_eq(qcol("s", "tenant_id"), vec![7_u8; 16])
        .where_null(qcol("s", "deleted_at"))
        .where_not_null(qcol("v", "id"))
        .where_in(qcol("s", "item_kind"), ["login", "note"])
        .where_expr(
            qcol("s", "expires_at")
                .is_null()
                .or(qcol("s", "expires_at").gt(10_i64)),
        )
        .order_desc(qcol("s", "updated_at"))
        .order_desc(qcol("s", "id"))
        .limit(7);
    let insert = Insert::into("vault_folder")
        .set("id", vec![7_u8; 16])
        .set_typed_null("parent_id", DbType::Bytes);
    let update = Update::table("vault")
        .set("sync_seq", col("sync_seq").plus(1_i64))
        .where_eq("tenant_id", vec![7_u8; 16])
        .where_null("deleted_at");
    let delete = Delete::from("vault_secret_links")
        .where_eq("tenant_id", vec![7_u8; 16])
        .where_expr(
            col("source_id")
                .eq(vec![8_u8; 16])
                .or(col("target_id").eq(vec![8_u8; 16])),
        );
    let count = Select::from_table("vault")
        .select(Expr::count_all().as_("cnt"))
        .where_not_null("id");
    for dialect in PORTABLE_DIALECTS {
        let sql = assert_native(&select, dialect);
        assert!(sql.contains("IS NULL") && sql.contains("IS NOT NULL") && sql.contains(" IN "));
        assert!(sql.contains("INNER JOIN") && sql.contains("ORDER BY"));
        if dialect == Dialect::Mssql {
            assert!(sql.contains("TOP (7)"), "{sql}");
            assert!(sql.contains("@P1"), "{sql}");
            assert!(!sql.contains("LIMIT"));
        } else {
            assert!(sql.ends_with(" LIMIT 7"), "{sql}");
            if dialect == Dialect::Postgres {
                assert!(sql.contains("$1"), "{sql}");
            } else {
                assert!(sql.contains('?'), "{sql}");
            }
        }
        assert_native(&insert, dialect);
        assert_native(&update, dialect);
        assert_native(&delete, dialect);
        assert!(assert_native(&count, dialect).contains("COUNT(*)"));
        let paged = select.clone().offset(0);
        let sql = assert_native(&paged, dialect);
        if dialect == Dialect::Mssql {
            assert!(
                sql.ends_with(" OFFSET 0 ROWS FETCH NEXT 7 ROWS ONLY"),
                "{sql}"
            );
        }
    }
}

#[test]
fn upstream_returning_and_conflict_capability_gates_are_explicit() {
    let insert = Insert::into("vault").set("id", 1_i64);
    let update = Update::table("vault")
        .set("sync_seq", col("sync_seq").plus(1_i64))
        .where_eq("id", 1_i64);
    let conflict = insert
        .clone()
        .on_conflict(["id"])
        .do_update_excluded(["id"]);
    for dialect in PORTABLE_DIALECTS {
        let sqlite_or_pg = matches!(
            dialect,
            Dialect::Sqlite | Dialect::Postgres | Dialect::LibSql | Dialect::D1
        );
        let returning = update.clone().returning("sync_seq").render(dialect);
        if sqlite_or_pg || dialect == Dialect::Mssql {
            assert!(returning.expect("UPDATE RETURNING").sql().contains(
                if dialect == Dialect::Mssql {
                    "OUTPUT INSERTED."
                } else {
                    "RETURNING"
                }
            ));
        } else {
            assert_eq!(
                returning.expect_err("no UPDATE RETURNING").kind(),
                ErrorKind::Unsupported
            );
        }
        if sqlite_or_pg || dialect == Dialect::Mssql {
            assert_native(&conflict, dialect);
        } else {
            assert_eq!(
                conflict
                    .render(dialect)
                    .expect_err("targeted conflict is not portable")
                    .kind(),
                ErrorKind::Unsupported
            );
        }
        let returning = insert.clone().returning("id").render(dialect);
        if dialect == Dialect::MySql {
            assert_eq!(
                returning.expect_err("no INSERT RETURNING").kind(),
                ErrorKind::Unsupported
            );
        } else if dialect == Dialect::Mssql {
            assert!(
                returning
                    .expect("INSERT OUTPUT supported")
                    .sql()
                    .contains("OUTPUT INSERTED.")
            );
        } else {
            returning.expect("INSERT RETURNING supported");
        }
    }
}

#[test]
fn standalone_select_requires_an_explicit_projection() {
    for dialect in PORTABLE_DIALECTS {
        assert_eq!(
            Select::from_table("vault")
                .render(dialect)
                .expect_err("empty projection")
                .kind(),
            ErrorKind::InvalidArgument,
        );
        assert!(assert_native(&Select::from_table("vault").select_all(), dialect).contains('*'));
    }
}

fn assert_select_projection(mut expr: &syn::Expr) {
    let mut projected = false;
    loop {
        match expr {
            syn::Expr::Reference(reference) => expr = &reference.expr,
            syn::Expr::Paren(paren) => expr = &paren.expr,
            syn::Expr::MethodCall(call) => {
                projected |= matches!(
                    call.method.to_string().as_str(),
                    "select" | "select_all" | "select_expr" | "select_item" | "select_table_all"
                );
                expr = &call.receiver;
            }
            syn::Expr::Call(call) => {
                if let syn::Expr::Path(path) = &*call.func {
                    let names: Vec<_> = path
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    if names == ["Select", "from_table"] {
                        assert!(
                            projected,
                            "standalone production SELECT must explicitly project columns"
                        );
                    }
                }
                return;
            }
            _ => return,
        }
    }
}

#[test]
fn upstream_postgres_positional_rejects_anonymous_markers_but_indexed_works() {
    for sql in [
        "SELECT ?",
        "SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock(?)) AS _l",
    ] {
        let params = [parameter()];
        let error = compile(sql, &Params::Positional(&params), Dialect::Postgres)
            .expect_err("DBAPI 0.1.1 rejects bare ? on PostgreSQL");
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        let options = QueryOptions::new().indexed(params);
        let indexed = sql.replace('?', "?1");
        let (native, parameters) = options
            .resolve_for_dialect(&indexed, Dialect::Postgres)
            .expect("indexed workaround");
        assert_eq!(native, sql.replace('?', "$1"));
        assert_eq!(parameters.len(), 1);
    }
}

#[test]
fn upstream_mssql_variables_compile_and_batches_require_native_mode() {
    for sql in MSSQL_LOCKS {
        let params = if sql.contains("@P1") {
            vec![parameter()]
        } else {
            vec![]
        };
        if sql == MSSQL_LOCKS[0] {
            let portable = sql.replace("@P1", "?");
            compile(&portable, &Params::Positional(&params), Dialect::Mssql)
                .expect("single-statement T-SQL variable compiles");
            let options = QueryOptions::new().bind_all(&params);
            let (native, parameters) = options
                .resolve_for_dialect(sql, Dialect::Mssql)
                .expect("single-statement native SQL");
            assert_eq!(native, sql);
            assert_eq!(parameters.len(), params.len());
        } else {
            assert_eq!(
                compile(sql, &Params::Positional(&params), Dialect::Mssql)
                    .expect_err("multi-statement T-SQL batch rejected")
                    .kind(),
                ErrorKind::InvalidArgument
            );
            let options = QueryOptions::new().bind_all(&params);
            let (native, parameters) = options
                .resolve_for_dialect(sql, Dialect::Mssql)
                .expect("native binding preserves trusted T-SQL batches");
            assert_eq!(native, sql);
            assert_eq!(parameters.len(), params.len());
        }
    }
    // Variables are valid in one T-SQL statement; multi-statement batches fail closed.
    compile("SELECT @r", &Params::Positional(&[]), Dialect::Mssql)
        .expect("single-statement T-SQL variable");
    {
        let sql = "SELECT 1; SELECT 2";
        assert_eq!(
            compile(sql, &Params::Positional(&[]), Dialect::Mssql)
                .expect_err("multi-statement batch")
                .kind(),
            ErrorKind::InvalidArgument
        );
    }
}

#[derive(Default)]
struct SqlLiterals {
    queries: usize,
    builders: usize,
    native_locks: usize,
}

impl<'ast> Visit<'ast> for SqlLiterals {
    fn visit_expr_reference(&mut self, reference: &'ast syn::ExprReference) {
        assert_select_projection(&reference.expr);
        syn::visit::visit_expr_reference(self, reference);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init {
            assert_select_projection(&init.expr);
        }
        syn::visit::visit_local(self, local);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            let segments: Vec<_> = path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if matches!(segments.as_slice(), [kind, method]
                if matches!((kind.as_str(), method.as_str()),
                    ("Select", "from_table") | ("Insert", "into") | ("Update", "table") | ("Delete", "from")))
            {
                self.builders += 1;
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if matches!(
            call.method.to_string().as_str(),
            "from" | "insert_into" | "update" | "delete_from"
        ) {
            self.builders += 1;
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {
        // Doc comments are string-valued attributes, not executable SQL.
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !module.attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr.parse_args::<syn::Ident>().is_ok_and(|id| id == "test")
        }) {
            syn::visit::visit_item_mod(self, module);
        }
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        let sql = literal.value();
        let first = sql.split_whitespace().next().unwrap_or("");
        if ![
            "SELECT", "INSERT", "UPDATE", "DELETE", "EXEC", "DECLARE", "PRAGMA", "VACUUM",
        ]
        .iter()
        .any(|keyword| first.eq_ignore_ascii_case(keyword))
        {
            return;
        }
        if MSSQL_LOCKS.contains(&sql.as_str()) {
            self.native_locks += 1;
            return;
        }
        // Production query literals use consecutive static ?N markers. This
        // derives only test parameter counts; SQL compilation stays upstream.
        let indices: Vec<usize> = sql
            .split('?')
            .skip(1)
            .map(|suffix| {
                suffix
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .unwrap_or_else(|_| panic!("unindexed marker: {sql}"))
            })
            .collect();
        assert_eq!(indices, (1..=indices.len()).collect::<Vec<_>>(), "{sql}");
        let params: Vec<_> = indices
            .iter()
            .map(|index| {
                Parameter::new(
                    DbType::I64,
                    Value::I64(i64::try_from(*index).expect("parameter index fits i64")),
                )
                .expect("parameter")
            })
            .collect();
        for dialect in PORTABLE_DIALECTS {
            let compiled = compile(&sql, &Params::Indexed(&params), dialect)
                .unwrap_or_else(|error| panic!("{dialect:?}: {sql}: {error:?}"));
            assert_eq!(compiled.parameters(), params, "{dialect:?}: {sql}");
        }
        self.queries += 1;
    }
}

fn visit_sources(path: &Path, visitor: &mut SqlLiterals) {
    for entry in std::fs::read_dir(path).expect("source directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            // Dialect-native opening/migration SQL is not portable engine SQL.
            if !matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("sqlite" | "postgres")
            ) {
                visit_sources(&path, visitor);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let source = std::fs::read_to_string(&path).expect("source");
            let syntax = syn::parse_file(&source).expect("Rust source");
            visitor.visit_file(&syntax);
        }
    }
}

#[test]
fn all_production_store_and_server_queries_compile_for_all_seven_dialects() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut visitor = SqlLiterals::default();
    visit_sources(&root.join("crates/store/src"), &mut visitor);
    visit_sources(&root.join("server/src"), &mut visitor);
    assert!(
        visitor.queries > 0,
        "raw SQL exceptions must remain covered"
    );
    assert!(
        visitor.builders >= 150,
        "unexpectedly low builder coverage: {}",
        visitor.builders
    );
    assert!(
        visitor.queries + visitor.builders >= 200,
        "unexpectedly low total query coverage"
    );
    assert_eq!(visitor.native_locks, MSSQL_LOCKS.len());
    eprintln!(
        "compiled {} production SQL literals across seven dialects; {} production builder sites covered by the AST clause matrix and runtime suites",
        visitor.queries, visitor.builders
    );
}
