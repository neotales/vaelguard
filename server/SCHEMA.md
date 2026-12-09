# Upstream schema compatibility

Dependency baseline: DBAPI and migration **0.0.0-alpha.4**, auth **0.0.0-alpha.3**,
audit and Laravel-DBAPI **0.0.0-alpha.2**.

## Adoption and migration identity

`server/src/schema.rs` defines `vg_system_bootstrap` with upstream
`neotales_dbapi::schema::{CreateTable, SchemaBuilder, SchemaPlan}`. Its plan
compiles through `neotales_migration::Migration::from_schema_plan`, including
an automatically generated rollback. Tests compile all seven dialects and
exercise both the upstream and historical schemas against SQLite.

**This is a definition migration, not a rewrite of deployed ledger entries.**
`vaelguard_bootstrap_module` continues to execute frozen historical v1 SQL and
the MySQL v2 foreign-key repair. The upstream compiler emits lowercase SQL,
quoted identifiers, explicit nullability, named table constraints, and different
rollback SQL. Both up and down SQL participate in the migration checksum.
Substituting equivalent generated SQL would prevent existing databases from
reopening. Future schema changes must append migration versions, never rewrite
these entries. No table rebuild, ledger reset, or new migration is needed for
this dependency update.

All 27 vault definitions and 51 indexes still use
`crates/store-dbapi/src/{schema,vault_schema}.rs`; their DDL is unchanged.
SQLite/PostgreSQL defense-in-depth triggers are unchanged too.

## Exact alpha.4 gaps and required application policy

These findings refer to the published `neotales-dbapi-0.0.0-alpha.4/src/schema/`
sources, not an unreleased checkout. Compatibility canaries live in
`crates/store-dbapi/tests/upstream_schema.rs`.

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

## Local verification (2026-12-08, Rust 1.100.0)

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
