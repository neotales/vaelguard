# vaelguard-store-dbapi

Dialect-neutral [`VaultStore`](../core/README.md) engine over `neotales-dbapi`, shared by `vaelguard-store-sqlite` and `vaelguard-store-postgres`.

## Responsibilities & Key Modules

Enforces `#![forbid(unsafe_code)]` via workspace lints.

- **`dialect`** — `SqlDialect` and capability helpers for all seven providers.
- **`provider`** — Session/transaction adapters delegate static `?1`, `?2`, …
  placeholders to upstream `QueryOptions::indexed`. No local SQL rewriter.
  DBAPI alpha.4 rejects anonymous PostgreSQL `?` markers; the three fixed
  MSSQL application-lock statements need native binding because its scanner
  rejects T-SQL variables/procedure argument names and batches. See
  [binding compatibility details](../../server/SCHEMA.md#portable-binding-compatibility-dbapi-alpha4)
  and `tests/upstream_binding.rs`.
- **`engine`** — Shared `DbApiVaultStore` implementation covering vaults, folders, secrets/versions, typed resources, links, grants, agent policies/tokens, hash-chained `vault_audit` entries, and atomic server KEK slot re-wrapping (`rewrap_server_kek_slots`).
- **`schema` / `vault_schema`** — Compatibility re-exports from
  [`vaelguard-migrations`](../migrations/README.md), the single migration owner.
  Checksum-stable rendering is retained because upstream lacks MySQL index
  prefixes and our partial-index fallback policy; see the
  [compatibility assessment](../../server/SCHEMA.md) and
  `../migrations/tests/upstream_schema.rs` canaries.

## Verification

```sh
cargo test -p vaelguard-store-dbapi --locked
cargo clippy -p vaelguard-store-dbapi --all-targets --all-features --locked -- -D warnings
cargo doc --no-deps -p vaelguard-store-dbapi --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Pure domain model & `VaultStore` trait: [`vaelguard-core`](../core/README.md)
- SQLite `VaultStore` adapter: [`vaelguard-store-sqlite`](../store-sqlite/README.md)
- PostgreSQL `VaultStore` adapter: [`vaelguard-store-postgres`](../store-postgres/README.md)
