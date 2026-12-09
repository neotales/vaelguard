# vaelguard-migrations

The single owner of vaelguard's Rust schema definitions, migrations, and database
triggers. Default features are empty: portable vault and bootstrap schema rendering
does not require a database driver or a store.

- `sqlite`: SQLite migration execution and defense-in-depth triggers.
- `postgres`: PostgreSQL migration execution and defense-in-depth triggers.
- `server`: portable vault, bootstrap, and secondary audit `MigrationModule`s.
  The upstream server/audit dependencies have default features disabled.

Upstream `vaelx-laravel-dbapi` alpha.2 currently fails to compile with no driver
features (type inference in `MigrationRegistry::inspect_module`). Server
applications must explicitly enable their chosen upstream drivers, as the
vaelguard server already does. No driver is enabled implicitly here.

[`vaelguard-store`](../store/README.md) and the server re-export these definitions
for compatibility. The store's `sqlite` and `postgres` features enable the matching
migration drivers. Migration
versions, SQL bytes, ledger names, fingerprints, and checksums are unchanged.
`vault_schema_history` remains separate from the auth and server migration ledgers.

The local vault renderer is intentionally retained for checksum compatibility and
upstream schema limitations; see `server/SCHEMA.md` and `tests/upstream_schema.rs`.
`tests/identity.rs` pins pre-consolidation SQL and metadata, including checksums.
