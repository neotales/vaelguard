# vaelguard-store

Shared [`VaultStore`](../core/README.md) engine over `neotales-dbapi`, with
opt-in SQLite and PostgreSQL drivers. No dialect driver is enabled by default.

## Features and API

```toml
vaelguard-store = { path = "../store", features = ["sqlite"] }
```

- **No features**: `DbapiVaultStore`, `SqlDialect`, session/transaction providers,
  parameter builders, row mappers, and schema compatibility exports.
- **`sqlite`**: `vaelguard_store::sqlite::{SqliteVaultStore, OpenOptions, OpenError,
  open, open_with_options, open_with_pool}`, schema rendering and migration
  entry points, integrity/audit verification, FIPS reseal helpers, and RAM-only
  `RamSqlitePool` / `VaultSqlitePool` support.
- **`postgres`**: `vaelguard_store::postgres::{PostgresVaultStore, OpenOptions,
  OpenError, connect_postgres_url, open_url, open_with_pool}`, schema rendering
  and migration entry points.

Both features can be enabled together. Driver-specific migration compatibility
exports live under `sqlite::migrations` and `postgres::migrations`; schemas,
migrations, and triggers remain owned by
[`vaelguard-migrations`](../migrations/README.md).

## Layout and invariants

`store_impl`, `provider`, `dialect`, `params`, `rows`, `tx_helpers`, and the
delegation macro implement the shared domain logic. `sqlite/` and `postgres/`
contain only dialect-specific opening, pool management, and wrapper code.

- ACL evaluation, optimistic row-version concurrency, transactional writes,
  audit chaining, and server KEK slot rewrapping share one engine.
- `vault_*` tables never carry hard SQL foreign keys into `auth_*`, so shared
  and split identity/vault databases retain identical semantics.
- SQLite opening validates paths, rejects symlinks and `file:` URIs, enforces
  Unix file permissions and PRAGMAs, and retains crash-safe `VACUUM INTO` backups.
- `VGDB1` plaintext databases remain in the hardened, size-limited RAM pool.
  Persistence failures or abnormal batch-guard drops taint the pool fail-closed;
  snapshots and database memory retain their zeroization behavior.
- Public errors remain sanitized; `unsafe` code is forbidden.
- Indexed parameter binding remains upstream-owned. The portable SQL canary
  scans shared engine and server sources, excluding dialect-native drivers.
  See [binding compatibility](../../server/SCHEMA.md#portable-binding-compatibility-dbapi-alpha4).

## Verification

```sh
cargo test -p vaelguard-store --no-default-features --locked
cargo test -p vaelguard-store --features sqlite --locked
cargo test -p vaelguard-store --all-features --locked
cargo clippy -p vaelguard-store --all-targets --all-features --locked -- -D warnings

# Live PostgreSQL conformance (otherwise these tests skip database work):
VAELGUARD_TEST_POSTGRES_URL='postgres://postgres:postgres@127.0.0.1:5432/vaelguard_test?sslmode=disable' \
  cargo test -p vaelguard-store --features postgres --test postgres_conformance --locked -- --test-threads=1
```

Integration suites are `upstream_binding` (always), `sqlite_conformance` and
`sqlite_ram_pool` (`sqlite`), and `postgres_conformance` (`postgres`).
The shared conformance cases remain in [`../conformance.rs`](../conformance.rs).
