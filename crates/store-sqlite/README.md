# vaelsguard-store-sqlite

SQLite [`VaultStore`](../core/README.md) adapter over `neotales-dbapi` and `neotales-migration-sqlite`, supporting server single-DB, server split-DB, `offline_replica`, and `VGDB1` RAM-only `local_single_user` vaults.

## Responsibilities & Key Modules

Enforces `#![forbid(unsafe_code)]` explicitly at crate root and through workspace lints.

- **`open`** — Embedded vault schema (`SCHEMA`, `SUPPORTED_SCHEMA_VERSION`), path validation (`validate_sqlite_open_path` rejecting empty paths, symlinks, and `file:` URIs), Unix `0700`/`0600` file preparation, `open` / `open_with_options` / `open_with_pool`, `migrate` / `migrate_with_pool`, `verify_store_integrity_and_audit`, and FIPS reseal helpers (`list_raw_secret_versions_for_reseal`, `apply_fips_reseal_batch`, `FipsResealBatch`).
- **`ram_pool`** — `RamSqlitePool`, `VaultSqlitePool`, `RamSnapshot`, `Vgdb1Persister`, and `BatchPersistGuard`:
  - Owns a dedicated OS worker thread holding `rusqlite::Connection::open_in_memory()`.
  - Enforces hardened RAM-only PRAGMAs (`temp_store=MEMORY`, `journal_mode=MEMORY`, `mmap_size=0`, `page_size=4096`, `max_page_count=65536`, `foreign_keys=ON`, `recursive_triggers=ON`, `secure_delete=ON`).
  - Tracks dirty state via `total_changes()` plus DDL/PRAGMA detection, flushes encrypted `VGDB1` snapshots through `Vgdb1Persister`, and zeroizes the in-memory DB on `Drop`.
- **`store_impl`** — `SqliteVaultStore` implementing `vaelsguard_core::VaultStore` with transactional secret/version creation, optimistic `row_version` concurrency checks, hierarchical `vault_grant` evaluation, hash-chained `vault_audit` rows, and crash-safe `VACUUM INTO` backups.

## Example

```rust
use std::path::Path;
use vaelsguard_core::StoreKind;
use vaelsguard_store_sqlite::{OpenOptions, validate_sqlite_open_path};

assert_eq!(validate_sqlite_open_path(Path::new(":memory:")).unwrap(), false);
assert!(validate_sqlite_open_path(Path::new("file:bad.sqlite")).is_err());
let opts = OpenOptions {
    store_kind: StoreKind::LocalSingleUser,
    ..OpenOptions::default()
};
assert_eq!(opts.store_kind, StoreKind::LocalSingleUser);
```

## Security & Architecture Invariants

- **Zero cross-DB SQL foreign keys**: In single-DB server mode, `vault_*` tables coexist alongside `auth_*` tables in one SQLite file with no hard SQL `FOREIGN KEY` constraints into `auth_*`, keeping single-DB and split-DB (`VAELSGUARD_VAULT_DB`) behavior identical.
- **RAM-only `VGDB1` SQLite**: Encrypted `.vgdb` containers are decrypted only into `RamSqlitePool` memory (`<= 256 MiB`) and never written unencrypted to disk temp or journal files.
- **Fail-closed tainting**: Abnormal `BatchPersistGuard` drop or persistence failure taints `RamSqlitePool` against subsequent writes.
- **Sanitized errors**: `OpenError` and `StoreError` never leak raw SQL driver errors, file paths, or secret material.

## Feature Flags & Configuration

- **`sqlx-compat`** (enabled by default) — Enables `neotales-dbapi-sqlite` (`open`, `open_with_options`, `migrate`). Disable default features (`--no-default-features`) to supply a custom `neotales_dbapi::SqlitePool` via `open_with_pool` and `migrate_with_pool`.

Store mode (`StoreKind`), Litestream WAL mode, and lock budgets are configured through `OpenOptions`; no environment variables are read directly.

## Verification

```sh
cargo test -p vaelsguard-store-sqlite --locked
cargo clippy -p vaelsguard-store-sqlite --all-targets --all-features --locked -- -D warnings
cargo doc --no-deps -p vaelsguard-store-sqlite --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Pure domain model & `VaultStore` trait: [`vaelsguard-core`](../core/README.md)
- `VG01` / `VGDB1` cryptography: [`vaelsguard-seal`](../seal/README.md)
- Unified client SDK: [`vaelsguard-client`](../client/README.md)
- Auth SQLite adapter (`auth_*` schema): [`neotales-x-auth-store-sqlite`](../../auth/store-sqlite/README.md)
- Fuzz target (`grant_permissions_and_manifest`): [`fuzz/README.md`](../../fuzz/README.md)
