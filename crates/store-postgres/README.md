# vaelguard-store-postgres

PostgreSQL [`VaultStore`](../core/README.md) adapter over `neotales-dbapi-postgres` and `neotales-migration-postgres`, supporting single-DB and split auth/vault server deployments.

## Responsibilities & Key Modules

Enforces `#![forbid(unsafe_code)]` via workspace lints.

- **`open`** — Dialect-native PostgreSQL `vault_*` schema and triggers (zero hard SQL foreign keys into `auth_*`), connection URL validation, and `PostgresVaultStore::open` / migration orchestration via `neotales-migration-postgres`.
- **`store_impl`** — Delegates `VaultStore` operations to [`vaelguard-store-dbapi`](../store-dbapi/README.md) with `VaultSqlDialect::Postgres`.

## Verification

```sh
# Unit tests (no live Postgres required)
cargo test -p vaelguard-store-postgres --locked

# Live PostgreSQL 17 conformance suite
VAELGUARD_TEST_POSTGRES_URL='postgres://vaelguard:vaelguard@127.0.0.1:5432/vaelguard' \
  cargo test -p vaelguard-store-postgres --test conformance --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Dialect-neutral `neotales-dbapi` engine: [`vaelguard-store-dbapi`](../store-dbapi/README.md)
- SQLite `VaultStore` adapter: [`vaelguard-store-sqlite`](../store-sqlite/README.md)
- Auth PostgreSQL adapter (`auth_*` schema): `vaelx-auth-store-postgres`
