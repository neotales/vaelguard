//! Binding compatibility canaries for the published DBAPI alpha.4 compiler.
//!
//! Read SQL literals from production sources so new queries join this coverage
//! automatically. These check lexical compilation, not server SQL semantics.

use std::path::Path;

use neotales_dbapi::bind::{Params, compile};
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

#[test]
fn upstream_postgres_positional_rejects_anonymous_markers_but_indexed_works() {
    for sql in [
        "SELECT ?",
        "SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock(?)) AS _l",
    ] {
        let params = [parameter()];
        let error = compile(sql, &Params::Positional(&params), Dialect::Postgres)
            .expect_err("alpha.4 handle_question rejects bare ? on PostgreSQL");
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
fn upstream_mssql_variables_argument_names_and_batches_require_native_mode() {
    for sql in MSSQL_LOCKS {
        let params = if sql.contains("@P1") {
            vec![parameter()]
        } else {
            vec![]
        };
        let portable = sql.replace("@P1", "?");
        let error = compile(&portable, &Params::Positional(&params), Dialect::Mssql)
            .expect_err("alpha.4 rejects T-SQL tokens/batches");
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        let options = QueryOptions::new().bind_all(&params);
        let (native, parameters) = options
            .resolve_for_dialect(sql, Dialect::Mssql)
            .expect("native workaround");
        assert_eq!(native, sql);
        assert_eq!(parameters.len(), params.len());
    }
    // Isolate both causes rather than only observing the first batch failure.
    for sql in ["SELECT @r", "SELECT 1; SELECT 2"] {
        assert_eq!(
            compile(sql, &Params::Positional(&[]), Dialect::Mssql)
                .expect_err("variable or batch")
                .kind(),
            ErrorKind::InvalidArgument
        );
    }
}

#[derive(Default)]
struct SqlLiterals {
    queries: usize,
    native_locks: usize,
}

impl<'ast> Visit<'ast> for SqlLiterals {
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
    assert!(visitor.queries >= 250, "unexpectedly low SQL coverage");
    assert_eq!(visitor.native_locks, MSSQL_LOCKS.len());
    eprintln!(
        "compiled {} production SQL literals across seven dialects",
        visitor.queries
    );
}
