# Upstream schema compatibility

Dependency baseline: DBAPI and migration **0.0.0-alpha.4**, auth **0.0.0-alpha.3**,
audit and Laravel-DBAPI **0.0.0-alpha.2**.

## Adoption and migration identity

Named access policies are additive vault migration **2**, implemented in
`crates/migrations/src/ext/access.rs`. They add `vault_access_policy` and
`vault_access_policy_binding`, advance schema support to **4**, and keep the
reader minimum at **3**. Their tenant-composite foreign key references only
the policy table, never identity tables. The portable extension module uses
`vault_schema_history`; the original v1 SQL, seed, tables, and checksums remain
frozen. Persistence is in `crates/store/src/ext/access.rs`, exposed to server
extensions through the vault pool in `ServerExt` (including split databases).

`crates/migrations` (`vaelguard-migrations`) owns all Rust migrations, schema
definitions, and dialect triggers. Stores and server modules only re-export or
delegate to it. This consolidation preserves SQL bytes and migration identity,
including versions, ledgers, fingerprints, and checksums.

`crates/migrations/src/bootstrap.rs` defines `vg_system_bootstrap` with upstream
`neotales_dbapi::schema::{CreateTable, SchemaBuilder, SchemaPlan}`. Its plan
compiles through `neotales_migration::Migration::from_schema_plan`, including
an automatically generated rollback. Tests compile all seven dialects and
exercise the generated schema's constraints against SQLite. Live PostgreSQL 17
and MySQL 8.4 tests exercise the module through the server migration registry.

**This unpublished pre-alpha project does not preserve historical bootstrap SQL.**
`vaelguard_bootstrap_module` compiles and executes a single v1 migration directly
with `Migration::from_schema_plan` for all seven `PORTABLE_DIALECTS`.
There is no legacy SQL renderer or MySQL v2 foreign-key repair: upstream emits
the enforced table-level FK in v1. The upstream compiler emits lowercase SQL,
quoted identifiers, explicit nullability, named table constraints, and different
rollback SQL. Both up and down SQL participate in the migration checksum.
This intentionally changes the old bootstrap checksums. Old pre-alpha databases
need an explicitly approved recreation or migration; startup does not reset or
rewrite their ledgers. No automatic table rebuild or ledger reset is performed.

All 27 vault definitions and 51 indexes still use
`crates/migrations/src/{schema,vault_schema}.rs`; their DDL is unchanged.
SQLite/PostgreSQL defense-in-depth triggers are unchanged too.
Bootstrap's SQLite-family user-ID check also requires blob storage explicitly:
SQLite `BLOB` affinity alone permits text, whose `length()` counts characters.

## Exact alpha.4 gaps and required application policy

These findings refer to the published `neotales-dbapi-0.0.0-alpha.4/src/schema/`
sources, not an unreleased checkout. Compatibility canaries live in
`crates/migrations/tests/upstream_schema.rs`.

1. **MySQL/MariaDB index column prefixes are missing.**
   `blueprint.rs::IndexColumn` has only `name` and `direction`;
   `IndexDefinition` has no prefix-length modifier. `compile.rs::emit_create_index`
   quotes each column as an identifier, so passing `path(255)` as its name
   renders a reference to the literal column named `path(255)`, not a prefix
   on `path`; `format_index_columns` cannot emit the needed prefix syntax.
   Vault needs the `path(255)` prefix on `vault_secrets_path_live` to fit the
   InnoDB utf8mb4 composite-key limit. A per-column, MySQL-family prefix API is
   the hard DDL expressiveness gap.
2. **Partial indexes have no unsupported-dialect fallback policy.**
   `IndexDefinition::where_expr` works on SQLite/libSQL/D1/PostgreSQL/MSSQL.
   `compile.rs::emit_create_index` returns `Unsupported` for a predicate on
   MySQL/MariaDB. Our vault policy deliberately emits a full **non-unique**
   lookup index there, including when the original index is unique, and retains
   transactional live-row validation. Merely dropping `WHERE` while retaining
   `UNIQUE` is not equivalent. Upstream needs an opt-in fallback policy, or the
   application must branch and rebuild each index per dialect. Rejection itself
   is safe upstream behavior, not a silent constraint-demotion bug.
3. **No structured portable byte-length or per-dialect CHECK helper.**
   Upstream accepts named `check(name, Expr)` at table or column level and
   supports trusted `Expr::raw(sql, vec![])`. It has no equivalent to our
   `CheckExpr::{ByteLen*, NullableByteLen*, ZeroUuidScope, DialectSpecific}`.
   The application must select `length`, `octet_length`, `DATALENGTH`, nullable
   checks, binary zero literals, and SQLite `GLOB` versus PostgreSQL `~` checks
   while constructing each dialect's plan. This is an ergonomic/policy gap,
   **not** an inability to express these constraints. Bootstrap uses this
   explicit selection without needing the local blueprint.
4. **Existing migration SQL cannot be reproduced byte-for-byte.**
   There is no legacy-format/constraint-placement compatibility mode. This is
   a ledger migration constraint rather than a missing SQL feature. Even after
   adding prefix/fallback support, replacing the vault renderer requires frozen
   historical scripts and a forward-only migration strategy.

The following are **supported**, not upstream gaps:

- Composite primary keys (`primary`) and composite foreign keys
  (`foreign(...).references(...)`).
- Named table-level CHECKs, including cross-column checks. Column checks and
  inline foreign-key definitions are lifted to table constraints by
  `Blueprint::finalize`; MySQL therefore gets enforced FKs and valid
  cross-column CHECK placement.
- Explicit PostgreSQL `public.table` qualification for CREATE/DROP and FK
  targets. Supply it to each table reference; it is not an implicit default.
- MSSQL `ON DELETE NO ACTION` via `no_action_on_delete` / `ReferentialAction::NoAction`.
  `Restrict` is **not** automatically translated for MSSQL.
- MSSQL `VARBINARY(n)` via `binary(...).length(n)` without `.fixed()`.
  MySQL fixed binary storage can use `.fixed()` on its own dialect plan.
  Bootstrap uses explicit SQL types to retain binary UUIDs and text timestamps,
  rather than upstream native `uuid()` and `timestamp()` representations.
- Dialect-specific/custom SQL types and descending index columns.

## Portable binding compatibility (DBAPI alpha.4)

Runtime store queries and bootstrap CRUD use upstream query ASTs/fluent builders.
`Query::render(dialect)` emits native placeholders; the store wrappers pass its
parameters through native `QueryOptions`, **never** through `.indexed(...)`.
Remaining raw store and auth SQL use static indexed `?1`, `?2`, … placeholders and
upstream `QueryOptions::indexed`, not an application SQL rewriter. The originally
intended `QueryOptions::positional` path is blocked on PostgreSQL:

- `neotales-dbapi-0.0.0-alpha.4/src/bind.rs::Compiler::handle_question`
  rejects **every bare `?`** on PostgreSQL in full statements, including
  `SELECT ?` and
  `SELECT 1::bigint AS ok FROM (SELECT pg_advisory_xact_lock(?)) AS _l`.
  `bind::compile(sql, &Params::Positional(&[i64_parameter]), Dialect::Postgres)`
  returns `DbError { kind: InvalidArgument }`. The `::` cast is not the cause.
  Indexed mode compiles the corresponding `?1` statements to `$1` correctly.
- `Compiler::handle_at` treats MSSQL local variables and procedure argument
  names as named binds. `SELECT @r` and
  `EXEC sp_getapplock @Resource = ?, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 5000`
  fail with `InvalidArgument` in positional mode.
  `Compiler::run` also intentionally rejects multi-statement input such as
  `SELECT 1; SELECT 2`. Thus the two fixed
  `DECLARE @r INT; EXEC @r = sp_getapplock ...; SELECT CAST(@r AS BIGINT) AS ok`
   batches in bootstrap and role removal must remain native. Alongside rendered
   ASTs, those batches and the fixed audit lock statement bypass portable compilation; parameterized
  MSSQL lock resources still use native `@P1` binding, never interpolation.

`crates/store/tests/upstream_binding.rs` records these upstream limitations
and compiles production query literals across all seven dialects, including
PostgreSQL casts and binary `X'...'` literals. This is lexical compatibility
coverage, not a substitute for live SQL execution. Multi-statement rejection is
documented upstream policy, not a newly introduced migration bug.

## Query builder adoption and alpha.4 gaps

The published `src/query/{ast,fluent,render,dialect}.rs` APIs are the baseline.
This adoption replaces 228 handwritten CRUD SQL templates across the store,
provider-opening/snapshot paths, and server bootstrap (counting removed dialect
and optional-filter variants separately, not database executions).
Store sessions/transactions render standalone `Select`, `Insert`, `Update`, and
`Delete` values with explicit dialects and retain the existing `RowLimit` row/byte
caps. Bootstrap uses the transaction-bound fluent API. Its trait-object arguments
name the transaction/session lifetime explicitly, as required by the upstream
`impl<'session> dyn Transaction<'session> + 'session` methods.

`crates/store/tests/upstream_binding.rs` checks a clause matrix against all seven
`PORTABLE_DIALECTS`, verifies native parameter resolution, and tests capability
rejections. It also scans remaining production SQL for indexed-binding
compatibility and counts builder construction sites. The matrix is renderer
coverage, not a claim that every production builder is individually executed
against seven live database engines.

Supported, **not gaps**: `IS NULL`, `IS NOT NULL`, `IN`, compound `AND`/`OR`,
qualified columns, inner joins, `COUNT(*)` aliases, ordering, arithmetic updates,
typed NULL parameters, and SQL limits. `Select::limit(n)` emits `TOP (n)` on
MSSQL and `LIMIT n` elsewhere. An explicit MSSQL `.offset(0)` plus ordering
emits `OFFSET 0 ROWS FETCH NEXT n ROWS ONLY`. SQL limits and DBAPI `RowLimit`
are distinct; neither replaces the other. No application limit-syntax branch
remains in the migrated store/bootstrap queries.
Upstream renders the unsigned SQL limit as numeric syntax rather than a bind;
client page sizes are clamped to `1..=4096` before entering that AST field.
Standalone `Select::from_table` does **not** implicitly project `*`: use
`.select_all()` or an explicit projection; otherwise rendering returns
`InvalidArgument` (`EmptyProjection`). A production-source canary checks
referenced/local select chains for explicit projections.

Concrete expressiveness/capability gaps:

1. **MSSQL UPDATE output is missing.** `Update::returning("sync_seq").render(Dialect::Mssql)`
   returns `DbError { kind: Unsupported }` in `render.rs::render_update`.
   Unlike `INSERT`, `UPDATE` has no `OUTPUT INSERTED` translation. Sync sequence
   bump and DEK rotation retain indexed raw MSSQL `UPDATE ... OUTPUT INSERTED`.
   `Insert::returning` does support simple MSSQL columns via `OUTPUT INSERTED`;
   do not report that as missing.
2. **Conflict-update predicates are missing.** `ConflictBuilder::do_update`,
   `Insert::on_conflict_do_update`, `OnConflict`, and
   `ConflictAction::DoUpdate` carry assignments but no action `WHERE` predicate;
   `render_insert_conflict` cannot emit one. This is an absent API, not a
   render-time error. Guarded upserts for key slots, sync remotes, icons, passkey
   indexes, key metadata, certificate metadata, and agent policies remain raw.
   Removing their tenant/vault, immutable-field, or revocation predicates is
   not an acceptable workaround.
3. **No structured null-safe equality operator.** `Expr`/`BinOp` have no
   `IS NOT DISTINCT FROM` operation. The guarded icon/agent-policy upserts
   therefore also need raw null-safe equality. `Expr::raw` could represent the
   fragment, but does not supply the missing conflict-action predicate API.
4. **Targeted upserts are not portable automatically.**
   `Insert::on_conflict(["id"]).do_update_excluded(["id"]).render(dialect)`
   returns `Unsupported` for MySQL, MariaDB, and MSSQL. Explicit
   `on_duplicate_key_update[_excluded]` exists for MySQL/MariaDB, but is
   untargeted and does not preserve a chosen conflict key or guarded update
   semantics. Existing checked select/update/insert fallbacks remain, now as
   AST queries. This fail-closed behavior is intentional, not a renderer bug.
5. **No index-hint AST.** `TableRef`/`Select` cannot express SQLite `INDEXED BY`.
   Tag lookup now uses a shared portable join/filter AST and leaves index choice
   to the optimizer; it no longer sends SQLite-only hints to network databases.
6. **No structured cast/advisory-lock statement API.** `Expr` has function calls
   and trusted raw fragments but no cast node or dedicated lock statement.
   PostgreSQL catalog probing (`to_regclass(...)::text`), PostgreSQL/MySQL audit
   locks, and server bootstrap lock statements remain fixed dialect-native SQL.
   SQLite PRAGMAs, transaction-control/maintenance statements, and raw test
   fixtures are not portable CRUD and remain native.

`Update::returning` also returns `Unsupported` on MySQL/MariaDB (the engines do
not support that UPDATE clause); those backends use AST update-then-select in the
same transaction. No new silent-rendering bug was observed in the tested matrix.

## Other API changes

Comparing the previously locked sources with these published releases found no
source changes in `vaelx-auth*`, `vaelx-laravel-auth`, `vaelx-audit*`, or
`vaelx-laravel-dbapi`. `MigrationModule`, `MigrationRegistry`, and
`DbapiConnectionConfig` already existed; alpha.2 does not add new helpers.
No application API repair was required.

DBAPI alpha.4 adds schema APIs and structured error metadata (driver, numeric
code, SQLSTATE), plus `Authentication`, `Unavailable`, and `Server` error
classification. Driver updates preserve this metadata and improve classification;
MSSQL no longer classifies every unknown server error as a connection failure.
Migration alpha.4 adds schema compilation APIs and schema error variants; the
existing ledger hash and provider backends are unchanged.

## Transitive dependency advisories

- `rustls-pemfile 2.2.0` remains through `neotales-dbapi-tls alpha.4`:
  **RUSTSEC-2025-0134 is not resolved** (unmaintained, no patched version).
- `chrono 0.4.45` is absent from the native Linux graph but remains active for
  the D1 Workers target: `chrono <- worker 0.9.0 <- neotales-dbapi-d1 alpha.4`.
  `cargo tree --all-features --target all -i chrono` exposes that path.
  **RUSTSEC-2026-0543 is not resolved**; it marks all chrono versions
  unmaintained. Do not attribute its continued activation to libSQL or MSSQL.
- `aws-lc-rs 1.19.0` / `aws-lc-sys 0.47.0` remain active through rustls feature
  unification, including `neotales-libsql` / hyper-rustls and the MSSQL driver.
  These releases do **not** remove aws-lc from the graph.
- A successful cargo-deny check is not proof these unmaintained crates vanished:
  our policy uses `unmaintained = "workspace"`, not `"all"`. No ignore entries or
  security-policy relaxations were added.

Cargo-audit 0.22.2 reports these two unmaintained warnings, with no known
vulnerability errors for this lockfile. In particular, aws-lc's continued
presence is not itself a vulnerability finding.

The separate desktop lockfile additionally reports existing unmaintained
`zbus_names 4.3.5`, `zvariant 5.15.1`, and `zvariant_derive 5.15.1`
(`RUSTSEC-2026-0371`, `RUSTSEC-2026-0370`, `RUSTSEC-2026-0372`). Those desktop
dependencies were not changed by this update; its audit exits successfully
with five allowed warnings, versus two for root/fuzz.

## Cleanup verification (2026-12-09, Rust 1.100.0)

- `cargo fmt --all`, formatting check, and `git diff --check`: passed.
- Workspace clippy, all targets/all features, locked, `-D warnings`: passed.
- Workspace tests: 246 all-feature / 245 default-feature tests passed, including
  doctests. Environment-gated database tests were additionally run live below.
- Binding canaries: three passed; 254 production SQL literals compile across
  all seven dialects with exact ordered parameters.
- Bootstrap: all seven plans compile; SQLite runs the actual module through
  the registry twice and verifies constraints, including blob storage.
- Docker PostgreSQL **17.12** (`postgres:17-alpine`): store unit/conformance
  tests, concurrent audit appends, and shared/split-DB server tests passed.
- Docker MySQL **8.4.13** (`mysql:8.4`): full vault lifecycle, repeated startup,
  and enforced FK metadata checks passed. Both disposable containers and their
  volumes were removed.
- Astra reviewed parameter order, lock/transaction semantics, and bootstrap
  constraints; all named invariants hold after the SQLite blob-check fix.
- Cargo-deny **0.22.3** and cargo-audit **0.22.2** passed using installed pinned
  binaries because the Cargo shims were unconfigured. Audit retains the two
  existing unmaintained warnings described above.

No `Migration::from_schema_plan` issue was observed. MariaDB, MSSQL, libSQL,
and D1 received compilation coverage, not live-server validation.
The DBAPI binding limitations and exact upstream functions are recorded above.

## Dependency-update verification (2026-12-08, Rust 1.100.0)

| Gate | Result |
| --- | --- |
| `cargo update` / root `cargo fetch --locked` | Passed; all three lockfiles use the requested releases |
| `cargo fmt --all` and `-- --check`, root/fuzz/desktop | Passed |
| Workspace clippy, all targets/all features, locked, `-D warnings` | Passed (`web/build` exists) |
| Workspace tests, all features, locked | Passed: 247 tests, including doctests |
| Workspace tests, default features, locked | Passed: 246 tests, including doctests |
| Bootstrap schema tests | Passed: 4 |
| Upstream schema compatibility canaries | Passed: 3 |
| Live MySQL lifecycle test | Passed on MySQL 8.4.13; disposable Docker container removed |
| Fuzz `cargo check --locked` | Passed |
| Desktop `cargo check --tests --locked` | Passed; existing unused Rune patch warning |
| cargo-deny 0.22.3, all features, root/fuzz/desktop | Passed advisories, bans, licenses, and sources |
| cargo-audit 0.22.2, root/fuzz/desktop | Passed with the unmaintained warnings listed above |
| Required Astra invariant review | No ledger identity or existing schema guarantee regression found |

The requested `mise x ubi:EmbarkStudios/cargo-deny@0.22.3` invocation failed in
all three workspaces because mise 2026.12.5 removed its `ubi` backend. The
equivalent pinned `mise x github:EmbarkStudios/cargo-deny@0.22.3 -- cargo-deny
--all-features check` passed in each. `cargo audit` was not installed directly;
the audit used `mise x github:rustsec/rustsec@cargo-audit/v0.22.2 -- cargo-audit audit`.
No advisory ignores, source exceptions, or license-policy changes were added.
