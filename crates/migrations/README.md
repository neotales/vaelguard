# vaelguard-migrations

The single owner of vaelguard's Rust schema definitions and migrations.
Default features are empty: portable vault and bootstrap schema rendering
does not require a database driver or a store.

- `sqlite`: SQLite migration execution for the Mark 2 vault schema.
- `postgres`: PostgreSQL migration execution for the Mark 2 vault schema.
- `server`: portable vault, bootstrap, and secondary audit `MigrationModule`s.
  The upstream server/audit dependencies have default features disabled.

Upstream `vaelx-laravel-dbapi` 0.1.0 compiles without implicitly enabling
drivers. Server applications must explicitly enable their chosen upstream
drivers, as the vaelguard server already does.

[`vaelguard-store`](../store/README.md) and the server re-export these definitions
for compatibility. The store's `sqlite` and `postgres` features enable the matching
migration drivers.
The Mark 2 vault ledger is the `"vault"` module in `vault_schema_history`,
kept separate from the auth (`auth_schema_history`) and server migration
ledgers so single-DB and split-DB deployments behave identically.

## Mark 2 vault schema (`vaelguard-vault/mark2`)

Mark 2 is a clean slate (no upgrade path from pre-Mark-2 `vaelguard-vault/v1`):

- Module identity `vaelguard_vault_mark2` / `vaelguard-vault/mark2`;
  `vault_meta.schema_family = 'vgmk2'`, `schema_version = 1`, and
  `min_reader_version = 1`.
- Each dialect driver exposes a single version-`1` migration named
  `vault_schema_mark2` for the chosen format; there is no upgrade path from
  pre-Mark-2 (`vaelguard-vault/v1`) schemas.
- Two store formats, persisted verbatim in `vault_meta.store_format`:
  - `StoreFormat::LocalSqlite` (`local_sqlite`): one vault/scope per database
    file, enforced by `singleton` columns; server-only tables are omitted.
    Includes the shared `vault_agent_policy` / `vault_agent_token` tables
    (27 tables in total).
  - `StoreFormat::RemoteServer` (`remote_server`): the single-instance
    multi-vault server layout, additionally carrying the member/sharing,
    access-policy, PKI/SSH-CA, JIT, and wrapping tables.
- `vault_*` tables never carry hard SQL foreign keys into `auth_*` tables, so
  single-DB and split-DB deployments behave identically on every provider.
- Legacy per-dialect trigger files (`sqlite_triggers.rs`,
  `postgres_triggers.rs`) were removed in Mark 2; defense-in-depth invariants
  now live in portable `CHECK` constraints, blob guards
  (`typeof(col) = 'blob'` on SQLite-family `FixedBinary`/`VarBinary` columns),
  explicit `NOT NULL` on single-column primary keys, `NonZeroUuid` entity-id
  checks (zero `ROOT` is reserved for designated `*_slot` sentinel columns),
  and composite foreign keys.
- Fail-closed renderers: `render_vault_schema`, `render_vault_drop`, and
  `render_vault_meta_seed` return `Option<String>` — `None` (with no SQL
  emitted and no panic) for any dialect outside `PORTABLE_DIALECTS`. The
  SQLite/PostgreSQL driver renderers likewise return `Option<String>`.
- Columns bounded above 450 bytes (e.g. certificate `subject`/`issuer`,
  audit `user_agent`, agent-policy `description`/`path_pattern`) render as
  unbounded text with `CHECK` byte-length bounds rather than
  `String(n)`, so MSSQL `NVARCHAR(450)` clamping cannot conflict with the
  `CHECK` bound.

The local vault renderer is intentionally retained for checksum compatibility and
upstream schema limitations; see `server/SCHEMA.md` and `tests/upstream_schema.rs`.
`tests/identity.rs` pins the Mark 2 SQL and metadata digests, including checksums.
