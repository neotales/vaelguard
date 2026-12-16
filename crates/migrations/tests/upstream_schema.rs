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

mod mark2_render {
    use neotales_dbapi::Dialect;
    use vaelguard_migrations::schema::PORTABLE_DIALECTS;
    use vaelguard_migrations::{
        StoreFormat, render_vault_drop, render_vault_meta_seed, render_vault_schema,
        vault_blueprints, vault_table_names,
    };

    #[test]
    fn all_dialects_render_both_formats() {
        assert_eq!(vault_blueprints(StoreFormat::LocalSqlite).len(), 27);
        assert_eq!(vault_blueprints(StoreFormat::RemoteServer).len(), 46);
        for format in StoreFormat::ALL {
            for dialect in PORTABLE_DIALECTS {
                let ddl = render_vault_schema(dialect, format).expect("portable dialect renders");
                assert!(!ddl.is_empty(), "{dialect:?}/{format:?}");
                assert!(
                    !ddl.contains("REFERENCES auth_") && !ddl.contains("REFERENCES public.auth_"),
                    "auth FK leak {dialect:?}/{format:?}"
                );
                for table in vault_table_names(format) {
                    assert!(
                        ddl.contains(&format!("CREATE TABLE {table} "))
                            || ddl.contains(&format!("CREATE TABLE public.{table} ")),
                        "missing {table} for {dialect:?}/{format:?}"
                    );
                }
                let drop_ddl =
                    render_vault_drop(dialect, format).expect("portable dialect renders");
                assert!(drop_ddl.contains("vault_meta"), "{dialect:?}/{format:?}");
                assert!(
                    drop_ddl.contains("vault_sync_cursor"),
                    "{dialect:?}/{format:?}"
                );
            }
        }
        // Local layout omits every multi-user/server-only table; remote
        // includes them. Agent policy/token tables are shared by both
        // formats (local `.vgdb` needs them for the daemon's `AgentExec`).
        let local = render_vault_schema(Dialect::Sqlite, StoreFormat::LocalSqlite)
            .expect("portable dialect renders");
        for server_table in [
            "vault_member",
            "vault_member_group",
            "vault_member_group_member",
            "vault_grant",
            "vault_member_share",
            "vault_access_policy",
            "vault_access_policy_binding",
            "vault_kdbx_blob",
            "vault_pki_ca",
            "vault_pki_role",
            "vault_pki_cert",
            "vault_pki_crl",
            "vault_ssh_ca",
            "vault_ssh_role",
            "vault_ssh_cert",
            "vault_jit_target",
            "vault_jit_request",
            "vault_jit_lease",
            "vault_wrapped_response",
        ] {
            assert!(
                !local.contains(&format!("CREATE TABLE {server_table} ")),
                "{server_table} must be remote_server-only"
            );
        }
        for shared_table in ["vault_agent_policy", "vault_agent_token"] {
            assert!(
                local.contains(&format!("CREATE TABLE {shared_table} ")),
                "{shared_table} must be present in local_sqlite"
            );
        }
        let remote = render_vault_schema(Dialect::Sqlite, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        assert!(remote.contains("CREATE TABLE vault_member "));
        assert!(remote.contains("CREATE TABLE vault_member_share "));
        for shared_table in ["vault_agent_policy", "vault_agent_token"] {
            assert!(
                remote.contains(&format!("CREATE TABLE {shared_table} ")),
                "{shared_table} must be present in remote_server"
            );
        }

        // VarBinary spot checks per dialect (vault_group.slug B(128)).
        let sqlite = render_vault_schema(Dialect::Sqlite, StoreFormat::LocalSqlite)
            .expect("portable dialect renders");
        assert!(sqlite.contains("slug BLOB NOT NULL"), "{sqlite}");
        assert!(sqlite.contains("typeof(slug) = 'blob'"), "{sqlite}");
        let pg = render_vault_schema(Dialect::Postgres, StoreFormat::LocalSqlite)
            .expect("portable dialect renders");
        assert!(pg.contains("slug BYTEA NOT NULL"), "{pg}");
        for dialect in [Dialect::MySql, Dialect::MariaDb, Dialect::Mssql] {
            let ddl = render_vault_schema(dialect, StoreFormat::LocalSqlite)
                .expect("portable dialect renders");
            assert!(ddl.contains("slug VARBINARY(128)"), "{dialect:?}");
        }
        // Full prefix stays inside MSSQL nonclustered limits and the PK leads.
        let mssql = render_vault_schema(Dialect::Mssql, StoreFormat::RemoteServer)
            .expect("portable dialect renders");
        let pk = mssql.find("PRIMARY KEY (vault_id, id)").expect("group pk");
        let uniq = mssql
            .find("UNIQUE (vault_id, full_prefix)")
            .expect("prefix unique");
        assert!(pk < uniq, "{mssql}");
    }

    #[test]
    fn postgres_render_has_no_unqualified_vault_references() {
        for format in StoreFormat::ALL {
            let pg =
                render_vault_schema(Dialect::Postgres, format).expect("portable dialect renders");
            let normalized = pg.split_whitespace().collect::<Vec<_>>().join(" ");
            for unqualified in [
                "CREATE TABLE vault_",
                "REFERENCES vault_",
                " ON vault_",
                "INSERT INTO vault_",
                "UPDATE vault_",
                "DROP TABLE IF EXISTS vault_",
            ] {
                assert!(
                    !normalized.contains(unqualified),
                    "{format:?}: {unqualified}"
                );
            }
            for table in vault_table_names(format) {
                assert!(
                    normalized.contains(&format!("CREATE TABLE public.{table} ")),
                    "{format:?} missing public.{table}"
                );
            }
            let seed = render_vault_meta_seed(Dialect::Postgres, format)
                .expect("portable dialect renders");
            assert!(seed.contains("INSERT INTO public.vault_meta"), "{seed}");
            assert!(seed.contains("'vgmk2'"), "{seed}");
            assert!(seed.contains(format.as_str()), "{seed}");
            let drop_ddl =
                render_vault_drop(Dialect::Postgres, format).expect("portable dialect renders");
            assert!(
                !drop_ddl.contains("DROP TABLE IF EXISTS vault_"),
                "{drop_ddl}"
            );
            assert!(
                drop_ddl.contains("DROP TABLE IF EXISTS public.vault_"),
                "{drop_ddl}"
            );
        }
    }

    #[test]
    fn unsupported_dialect_returns_none_from_all_vault_renderers() {
        for format in StoreFormat::ALL {
            assert!(render_vault_schema(Dialect::ClickHouse, format).is_none());
            assert!(render_vault_drop(Dialect::ClickHouse, format).is_none());
            assert!(render_vault_meta_seed(Dialect::ClickHouse, format).is_none());
            for dialect in PORTABLE_DIALECTS {
                assert!(render_vault_schema(dialect, format).is_some());
                assert!(render_vault_drop(dialect, format).is_some());
                assert!(render_vault_meta_seed(dialect, format).is_some());
            }
        }
    }
}

#[cfg(feature = "sqlite")]
mod live_sqlite_mark2 {
    use neotales_dbapi::{ErrorKind, Pool as _, QueryOptions};
    use neotales_dbapi_sqlite::{SqliteConfig, SqlitePoolProvider};
    use vaelguard_migrations::StoreFormat;
    use vaelguard_migrations::drivers::sqlite::migrate_with_pool;

    const ROOT: &str = "X'00000000000000000000000000000000'";
    const SCOPE: &str = "X'11111111111111111111111111111111'";
    const VAULT: &str = "X'33333333333333333333333333333333'";
    const VAULT2: &str = "X'55555555555555555555555555555555'";
    const EPOCH: &str = "X'44444444444444444444444444444444'";
    const GROUP: &str = "X'66666666666666666666666666666666'";
    const SECRET: &str = "X'77777777777777777777777777777777'";
    const SECRET2: &str = "X'88888888888888888888888888888888'";
    const SEAL: &str = "X'99999999999999999999999999999999'";

    async fn fresh_pool(format: StoreFormat) -> (tempfile::TempDir, SqlitePoolProvider) {
        let dir = tempfile::tempdir().expect("tempdir");
        let provider =
            SqlitePoolProvider::connect(SqliteConfig::new(dir.path().join("mark2.sqlite")))
                .await
                .expect("pool");
        migrate_with_pool(&provider, format)
            .await
            .expect("mark2 schema");
        (dir, provider)
    }

    async fn exec(provider: &SqlitePoolProvider, sql: &str) -> Result<(), ErrorKind> {
        let mut session = provider.acquire_async().await.expect("session");
        session
            .execute_async("PRAGMA foreign_keys = ON", QueryOptions::new())
            .await
            .expect("pragma");
        match session.execute_async(sql, QueryOptions::new()).await {
            Ok(_) => Ok(()),
            Err(error) => Err(error.kind()),
        }
    }

    async fn ok(provider: &SqlitePoolProvider, sql: &str) {
        assert_eq!(exec(provider, sql).await, Ok(()), "expected success: {sql}");
    }

    async fn rejected(provider: &SqlitePoolProvider, sql: &str) {
        assert_eq!(
            exec(provider, sql).await,
            Err(ErrorKind::Constraint),
            "expected constraint rejection: {sql}"
        );
    }

    fn scope_insert(id: &str) -> String {
        format!(
            "INSERT INTO vault_scope (id, flavor, status, created_at, updated_at, row_version) VALUES ({id}, 'user', 'active', 0, 0, 0)"
        )
    }

    fn vault_insert(id: &str, slug: &str) -> String {
        format!(
            "INSERT INTO vault (id, scope_id, slug, name, vault_kind, encryption_mode, current_inner_key_id, rekey_required, sync_seq, created_at, updated_at, row_version) VALUES ({id}, {SCOPE}, '{slug}', 'Main', 'personal', 'server_sealed', {EPOCH}, 0, 0, 0, 0, 0)"
        )
    }

    async fn seed_base(provider: &SqlitePoolProvider) {
        ok(provider, &scope_insert(SCOPE)).await;
        ok(provider, &vault_insert(VAULT, "main")).await;
        ok(
            provider,
            &format!(
                "INSERT INTO vault_key_epoch (vault_id, id, layer, epoch, created_at) VALUES ({VAULT}, {EPOCH}, 'inner', 1, 0)"
            ),
        )
        .await;
        ok(
            provider,
            "INSERT INTO vault_secret_template (secret_type, revision, owner_scope_id, display_name, leaf_label, value_label, state, created_at) VALUES ('login', 1, NULL, 'Login', 'Title', 'Password', 'published', 0)",
        )
        .await;
    }

    fn secret_insert(id: &str, group_id: &str, group_slot: &str, leaf_key: &str) -> String {
        format!(
            "INSERT INTO vault_secret (vault_id, id, group_id, group_slot, leaf_key, secret_type, template_revision, value_cipher, value_seal_id, value_key_id) VALUES ({VAULT}, {id}, {group_id}, {group_slot}, {leaf_key}, 'login', 1, X'01', {SEAL}, {EPOCH})"
        )
    }

    #[tokio::test]
    async fn local_singleton_rejects_second_scope_and_vault() {
        let (_dir, provider) = fresh_pool(StoreFormat::LocalSqlite).await;
        ok(&provider, &scope_insert(SCOPE)).await;
        rejected(
            &provider,
            &scope_insert("X'22222222222222222222222222222222'"),
        )
        .await;
        ok(&provider, &vault_insert(VAULT, "main")).await;
        rejected(&provider, &vault_insert(VAULT2, "second")).await;
    }

    #[tokio::test]
    async fn remote_allows_multiple_vaults_in_one_scope() {
        let (_dir, provider) = fresh_pool(StoreFormat::RemoteServer).await;
        ok(&provider, &scope_insert(SCOPE)).await;
        ok(&provider, &vault_insert(VAULT, "main")).await;
        ok(&provider, &vault_insert(VAULT2, "second")).await;
    }

    #[tokio::test]
    async fn zero_uuid_slot_and_nonzero_uuid_are_enforced() {
        let (_dir, provider) = fresh_pool(StoreFormat::LocalSqlite).await;
        seed_base(&provider).await;
        // A real group, then root + grouped secrets with matching slots.
        ok(
            &provider,
            &format!(
                "INSERT INTO vault_group (vault_id, id, parent_id, parent_slot, name, slug, sort_order, full_prefix, created_at, updated_at, row_version) VALUES ({VAULT}, {GROUP}, NULL, {ROOT}, 'Prod', X'70726f64', 0, X'70726f64', 0, 0, 0)"
            ),
        )
        .await;
        ok(
            &provider,
            &secret_insert(SECRET, "NULL", ROOT, "X'6c6f67696e'"),
        )
        .await;
        ok(
            &provider,
            &secret_insert(SECRET2, GROUP, GROUP, "X'617069'"),
        )
        .await;
        // Duplicate root leaf_key (group_id IS NULL) collides on the slot unique key.
        rejected(
            &provider,
            &secret_insert(
                "X'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
                "NULL",
                ROOT,
                "X'6c6f67696e'",
            ),
        )
        .await;
        // Mismatched slots: group present but slot = ROOT, and group NULL but slot = group.
        rejected(
            &provider,
            &secret_insert(
                "X'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'",
                GROUP,
                ROOT,
                "X'787878'",
            ),
        )
        .await;
        rejected(
            &provider,
            &secret_insert(
                "X'cccccccccccccccccccccccccccccccc'",
                "NULL",
                GROUP,
                "X'797979'",
            ),
        )
        .await;
        // ROOT is never a legitimate entity id.
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_group (vault_id, id, parent_id, parent_slot, name, slug, sort_order, full_prefix, created_at, updated_at, row_version) VALUES ({VAULT}, {ROOT}, NULL, {ROOT}, 'Root', X'726f6f74', 0, X'726f6f74', 0, 0, 0)"
            ),
        )
        .await;
        rejected(&provider, &vault_insert(ROOT, "rootvault")).await;
        rejected(&provider, &scope_insert(ROOT)).await;
    }

    #[tokio::test]
    async fn secret_field_storage_rules_are_enforced() {
        let (_dir, provider) = fresh_pool(StoreFormat::LocalSqlite).await;
        seed_base(&provider).await;
        ok(
            &provider,
            &secret_insert(SECRET, "NULL", ROOT, "X'6c6f67696e'"),
        )
        .await;
        // Valid plain and sealed rows (with seal/key columns for the sealed row).
        ok(
            &provider,
            &format!(
                "INSERT INTO vault_secret_field (vault_id, secret_id, field_id, field_key, type_hint, sort_order, storage, plain_value) VALUES ({VAULT}, {SECRET}, X'10101010101010101010101010101010', X'686f7374', 'text', 0, 'plain', 'db.internal')"
            ),
        )
        .await;
        ok(
            &provider,
            &format!(
                "INSERT INTO vault_secret_field (vault_id, secret_id, field_id, field_key, type_hint, sort_order, storage, sealed_value, seal_id, key_id) VALUES ({VAULT}, {SECRET}, X'20202020202020202020202020202020', X'70617373706872617365', 'password', 1, 'sealed', X'02', {SEAL}, {EPOCH})"
            ),
        )
        .await;
        // Every mandatory-sealed hint rejects storage='plain'.
        let hint_ids = [
            "X'30303030303030303030303030303030'",
            "X'31313131313131313131313131313131'",
            "X'32323232323232323232323232323232'",
            "X'33333333333333333333333333333333'",
            "X'34343434343434343434343434343434'",
            "X'35353535353535353535353535353535'",
        ];
        for (fid, hint) in hint_ids.iter().zip([
            "secret",
            "password",
            "totp",
            "hotp",
            "passkey",
            "recovery_codes",
        ]) {
            rejected(
                &provider,
                &format!(
                    "INSERT INTO vault_secret_field (vault_id, secret_id, field_id, field_key, type_hint, sort_order, storage, plain_value) VALUES ({VAULT}, {SECRET}, {fid}, X'6669', '{hint}', 0, 'plain', 'x')"
                ),
            )
            .await;
        }
        // Mixing plain_value with sealed_value/seal/key rejects.
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_secret_field (vault_id, secret_id, field_id, field_key, type_hint, sort_order, storage, plain_value, sealed_value, seal_id, key_id) VALUES ({VAULT}, {SECRET}, X'40404040404040404040404040404040', X'6d6978', 'text', 0, 'sealed', 'x', X'02', {SEAL}, {EPOCH})"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_secret_field (vault_id, secret_id, field_id, field_key, type_hint, sort_order, storage, plain_value, sealed_value) VALUES ({VAULT}, {SECRET}, X'50505050505050505050505050505050', X'6d697832', 'text', 0, 'plain', 'x', X'02')"
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn cert_and_key_insert_and_cert_key_fk_is_same_vault() {
        let (_dir, provider) = fresh_pool(StoreFormat::RemoteServer).await;
        seed_base(&provider).await;
        ok(&provider, &vault_insert(VAULT2, "second")).await;
        let key1 = "X'12121212121212121212121212121212'";
        let key2 = "X'23232323232323232323232323232323'";
        let fp64 = "a".repeat(64);
        for (vault, key, name) in [(VAULT, key1, "X'6b657931'"), (VAULT2, key2, "X'6b657932'")] {
            ok(
                &provider,
                &format!(
                    "INSERT INTO vault_key (vault_id, id, name, key_usage, visibility, algorithm, fingerprint, public_blob, created_at, updated_at) VALUES ({vault}, {key}, {name}, 'ssh', 'public', 'ed25519', '{fp64}', X'0c', 0, 0)"
                ),
            )
            .await;
        }
        let cert = |id: &str, vault: &str, key: &str, name: &str| {
            format!(
                "INSERT INTO vault_cert (vault_id, id, name, encoding, fingerprint, subject, issuer, serial, not_before, not_after, key_id, cert_cipher, seal_id, key_id_dek, created_at, updated_at) VALUES ({vault}, {id}, {name}, 'pem', '{fp64}', 'CN=leaf', 'CN=ca', '01', 0, 4102444800000000, {key}, X'03', {SEAL}, {EPOCH}, 0, 0)"
            )
        };
        let cert1 = "X'31313131313131313131313131313131'";
        let cert2 = "X'32323232323232323232323232323232'";
        let cert3 = "X'43434343434343434343434343434343'";
        ok(&provider, &cert(cert1, VAULT, key1, "X'6365727431'")).await;
        // key2 lives in VAULT2, so the composite (vault_id, key_id) FK rejects it in VAULT.
        rejected(&provider, &cert(cert2, VAULT, key2, "X'6365727432'")).await;
        rejected(
            &provider,
            &cert(
                cert3,
                VAULT,
                "X'99999999999999999999999999999998'",
                "X'6365727433'",
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn text_or_integer_uuids_and_null_primary_keys_are_rejected() {
        let (_dir, provider) = fresh_pool(StoreFormat::LocalSqlite).await;
        // Positive control: a genuine 16-byte blob UUID is accepted.
        ok(&provider, &scope_insert(SCOPE)).await;
        // (b) SQLite dynamic typing must not smuggle TEXT/INTEGER into a
        // FixedBinary UUID column (typeof(col) = 'blob' guard).
        rejected(
            &provider,
            "INSERT INTO vault_scope (id, flavor, status, created_at, updated_at, row_version) VALUES ('22222222222222222222222222222222', 'user', 'active', 0, 0, 0)",
        )
        .await;
        rejected(
            &provider,
            "INSERT INTO vault_scope (id, flavor, status, created_at, updated_at, row_version) VALUES (42, 'user', 'active', 0, 0, 0)",
        )
        .await;
        // Explicit NOT NULL on single-column PRIMARY KEY columns: SQLite
        // would otherwise accept NULL in a non-INTEGER primary key.
        rejected(
            &provider,
            "INSERT INTO vault_scope (id, flavor, status, created_at, updated_at, row_version) VALUES (NULL, 'user', 'active', 0, 0, 0)",
        )
        .await;
        rejected(
            &provider,
            "INSERT INTO vault_local_unlock_slot (id, slot_label, factor_manifest, wrapped_local_mk, status, created_at, updated_at, row_version) VALUES (NULL, 'x', X'0102', X'03', 'active', 0, 0, 0)",
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_audit (id, chain_scope, chain_seq, actor_kind, action, outcome, prev_hash, entry_hash, created_at) VALUES (NULL, {ROOT}, 1, 'system', 'seed', 'ok', X'{}', X'{}', 0)",
                "00".repeat(32),
                "11".repeat(32)
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn template_field_target_storage_rules_are_enforced() {
        let (_dir, provider) = fresh_pool(StoreFormat::LocalSqlite).await;
        seed_base(&provider).await;
        let field = |key: &str, target: &str, storage: &str| {
            format!(
                "INSERT INTO vault_secret_template_field (secret_type, revision, field_key, target, label, type_hint, storage) VALUES ('login', 1, '{key}', '{target}', '{key}', 'text', '{storage}')"
            )
        };
        // (c) Valid pairings.
        ok(&provider, &field("value_ok", "value", "sealed")).await;
        ok(&provider, &field("notes_ok", "notes", "sealed")).await;
        ok(&provider, &field("user_ok", "username", "plain")).await;
        ok(&provider, &field("url_ok", "url", "plain")).await;
        ok(&provider, &field("custom_ok", "custom", "plain")).await;
        // Plain value/notes and sealed username/url are rejected.
        rejected(&provider, &field("value_bad", "value", "plain")).await;
        rejected(&provider, &field("notes_bad", "notes", "plain")).await;
        rejected(&provider, &field("user_bad", "username", "sealed")).await;
        rejected(&provider, &field("url_bad", "url", "sealed")).await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn vault_key_visibility_rules_are_enforced() {
        let (_dir, provider) = fresh_pool(StoreFormat::RemoteServer).await;
        seed_base(&provider).await;
        let fp64 = "a".repeat(64);
        let key = |id: &str,
                   name: &str,
                   visibility: &str,
                   private_cipher: &str,
                   seal_id: &str,
                   key_id_dek: &str,
                   outer_key_id: &str| {
            format!(
                "INSERT INTO vault_key (vault_id, id, name, key_usage, visibility, algorithm, fingerprint, public_blob, private_cipher, seal_id, key_id_dek, outer_key_id, created_at, updated_at) VALUES ({VAULT}, {id}, {name}, 'ssh', '{visibility}', 'ed25519', '{fp64}', X'0c', {private_cipher}, {seal_id}, {key_id_dek}, {outer_key_id}, 0, 0)"
            )
        };
        let null = "NULL";
        // (d) Valid public (no private material) and private rows.
        ok(
            &provider,
            &key(
                "X'12121212121212121212121212121212'",
                "X'6b657931'",
                "public",
                null,
                null,
                null,
                null,
            ),
        )
        .await;
        ok(
            &provider,
            &key(
                "X'23232323232323232323232323232323'",
                "X'6b657932'",
                "private",
                "X'0d'",
                SEAL,
                EPOCH,
                null,
            ),
        )
        .await;
        // Public rows reject every private field, one at a time.
        for (id, name, cipher, seal, dek, outer) in [
            (
                "X'34343434343434343434343434343434'",
                "X'62616431'",
                "X'0d'",
                null,
                null,
                null,
            ),
            (
                "X'35353535353535353535353535353535'",
                "X'62616432'",
                null,
                SEAL,
                null,
                null,
            ),
            (
                "X'36363636363636363636363636363636'",
                "X'62616433'",
                null,
                null,
                EPOCH,
                null,
            ),
            (
                "X'37373737373737373737373737373737'",
                "X'62616434'",
                null,
                null,
                null,
                EPOCH,
            ),
        ] {
            rejected(
                &provider,
                &key(id, name, "public", cipher, seal, dek, outer),
            )
            .await;
        }
        // Private rows require cipher, seal, and DEK key id together.
        rejected(
            &provider,
            &key(
                "X'38383838383838383838383838383838'",
                "X'62616435'",
                "private",
                null,
                SEAL,
                EPOCH,
                null,
            ),
        )
        .await;
        rejected(
            &provider,
            &key(
                "X'39393939393939393939393939393939'",
                "X'62616436'",
                "private",
                "X'0d'",
                null,
                EPOCH,
                null,
            ),
        )
        .await;
        rejected(
            &provider,
            &key(
                "X'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
                "X'62616437'",
                "private",
                "X'0d'",
                SEAL,
                null,
                null,
            ),
        )
        .await;
    }

    const ISSUER: &str = "X'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'";
    const RECIPIENT: &str = "X'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'";

    async fn seed_members(provider: &SqlitePoolProvider) {
        for principal in [ISSUER, RECIPIENT] {
            ok(
                provider,
                &format!(
                    "INSERT INTO vault_member (scope_id, principal_id, role, state, created_at, updated_at, row_version) VALUES ({SCOPE}, {principal}, 'member', 'active', 0, 0, 0)"
                ),
            )
            .await;
        }
    }

    fn share_insert(id: &str, token_byte: &str, max_views: &str, view_count: i64) -> String {
        format!(
            "INSERT INTO vault_member_share (scope_id, id, token_digest, issuer_principal_id, recipient_principal_id, vault_id, domain, item_id, pinned_row_version, projection_json, created_at, expires_at, max_views, view_count) VALUES ({SCOPE}, {id}, X'{}', {ISSUER}, {RECIPIENT}, {VAULT}, 'secret', {SECRET}, 0, '{{}}', 0, 1000, {max_views}, {view_count})",
            token_byte.repeat(32)
        )
    }

    #[tokio::test]
    async fn member_share_view_limits_are_enforced() {
        let (_dir, provider) = fresh_pool(StoreFormat::RemoteServer).await;
        seed_base(&provider).await;
        seed_members(&provider).await;
        // (e) Valid: unlimited, and exactly at the cap.
        ok(
            &provider,
            &share_insert("X'10101010101010101010101010101010'", "01", "NULL", 999),
        )
        .await;
        ok(
            &provider,
            &share_insert("X'20202020202020202020202020202020'", "02", "10", 10),
        )
        .await;
        ok(
            &provider,
            &share_insert("X'30303030303030303030303030303030'", "03", "1000", 0),
        )
        .await;
        // Rejected: above the 1000 cap, zero, and over-viewed.
        rejected(
            &provider,
            &share_insert("X'40404040404040404040404040404040'", "04", "1001", 0),
        )
        .await;
        rejected(
            &provider,
            &share_insert("X'50505050505050505050505050505050'", "05", "0", 0),
        )
        .await;
        rejected(
            &provider,
            &share_insert("X'60606060606060606060606060606060'", "06", "5", 6),
        )
        .await;
    }

    #[tokio::test]
    async fn nonzero_uuid_rejects_root_on_entity_ids() {
        let (_dir, provider) = fresh_pool(StoreFormat::RemoteServer).await;
        seed_base(&provider).await;
        seed_members(&provider).await;
        ok(
            &provider,
            &secret_insert(SECRET, "NULL", ROOT, "X'6c6f67696e'"),
        )
        .await;
        let fp64 = "a".repeat(64);
        let wrapped62 = format!("X'{}'", "01".repeat(62));
        // (f) ROOT is rejected as every entity id; zero remains valid only
        // in designated *_slot sentinel columns (exercised positively by
        // the secret/group rows above and in the slot test).
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_key_epoch (vault_id, id, layer, epoch, created_at) VALUES ({VAULT}, {ROOT}, 'inner', 99, 0)"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_key_slot (vault_id, id, key_id, layer, epoch, principal_kind, principal_id, wrapped_key, status, created_at, updated_at) VALUES ({VAULT}, {ROOT}, {EPOCH}, 'inner', 1, 'system', {SEAL}, {wrapped62}, 'active', 0, 0)"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_local_unlock_slot (id, slot_label, factor_manifest, wrapped_local_mk, status, created_at, updated_at, row_version) VALUES ({ROOT}, 'x', X'0102', {wrapped62}, 'active', 0, 0, 0)"
            ),
        )
        .await;
        rejected(&provider, &secret_insert(ROOT, "NULL", ROOT, "X'726f6f74'")).await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_change_log (vault_id, sync_seq, scope_id, entity_kind, entity_id, op, created_at) VALUES ({VAULT}, 1, {SCOPE}, 'secret', {ROOT}, 'upsert', 0)"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_secret_field (vault_id, secret_id, field_id, field_key, type_hint, sort_order, storage, plain_value) VALUES ({VAULT}, {SECRET}, {ROOT}, X'6669', 'text', 0, 'plain', 'x')"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_attachment (vault_id, secret_id, attachment_id, name, byte_len, seal_id) VALUES ({VAULT}, {SECRET}, {ROOT}, X'61', 1, {SEAL})"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_cert (vault_id, id, name, encoding, fingerprint, subject, issuer, serial, not_before, not_after, key_id, cert_cipher, seal_id, key_id_dek, created_at, updated_at) VALUES ({VAULT}, {ROOT}, X'63657274', 'pem', '{fp64}', 'CN=leaf', 'CN=ca', '01', 0, 4102444800000000, NULL, X'03', {SEAL}, {EPOCH}, 0, 0)"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_key (vault_id, id, name, key_usage, visibility, algorithm, fingerprint, public_blob, created_at, updated_at) VALUES ({VAULT}, {ROOT}, X'6b6579', 'ssh', 'public', 'ed25519', '{fp64}', X'0c', 0, 0)"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_member_group (scope_id, id, name, created_at, updated_at, row_version) VALUES ({SCOPE}, {ROOT}, 'g', 0, 0, 0)"
            ),
        )
        .await;
        rejected(&provider, &share_insert(ROOT, "07", "NULL", 0)).await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_grant (scope_id, vault_id, id, grant_scope, principal_kind, principal_id, effect, permissions, created_at, updated_at) VALUES ({SCOPE}, {VAULT}, {ROOT}, 'vault', 'user', {ISSUER}, 'allow', '{{}}', 0, 0)"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_agent_policy (scope_id, vault_id, id, name, effect, allowed_fields, can_use, can_read_meta, can_reveal, can_write, allowed_commands, created_at, updated_at) VALUES ({SCOPE}, {VAULT}, {ROOT}, 'p', 'allow', '[]', 0, 0, 0, 0, '[]', 0, 0)"
            ),
        )
        .await;
        rejected(
            &provider,
            &format!(
                "INSERT INTO vault_agent_token (scope_id, vault_id, id, label, token_prefix, token_hash, policy_ids, created_at) VALUES ({SCOPE}, {VAULT}, {ROOT}, 't', 'abcdefghijklmnop', X'{}', '{}', 0)",
                "0a".repeat(32),
                "x".repeat(38)
            ),
        )
        .await;
    }
}
