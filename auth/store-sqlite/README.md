# neotales-x-auth-store-sqlite

Vendored SQLite [`AuthStore`](../core/README.md) adapter over `neotales-dbapi` and `neotales-migration-sqlite` owning the `auth_*` schema (`publish = false`).

## Role in Workspace

Vendored identity persistence crate (`publish = false` inherited from workspace) backing `vaelsguard-server`. Enforces `#![forbid(unsafe_code)]` via workspace lints.

## Responsibilities & Key Types

- **Schema & Migrations** — `SCHEMA` (`0001_auth.sql`) and `SCHEMA_V2` (`0002_auth_rbac.sql`) applied through `neotales-migration-sqlite` (`auth_schema_history` ledger, `neotales-auth/sqlite/v1` fingerprint, `5_000 ms` migration busy timeout). Refuses pre-existing unowned tables (`MANAGED_OBJECTS`).
- **`SqliteStore`** — Transactional implementation of `neotales_x_auth_core::AuthStore`:
  - Enforces `PRAGMA foreign_keys = ON` and `PRAGMA secure_delete = ON` on acquired connections.
  - Co-commits `auth_audit` rows inside identity transactions (enforced append-only via `auth_audit_no_update` and `auth_audit_no_delete` SQLite triggers).
  - Supports atomic MFA attempt reservation (`auth_mfa_challenge`), WebAuthn ceremony tracking (`auth_webauthn_challenge`), service accounts, RBAC tables, and `vg_system_bootstrap`.
- **Open & Migration Helpers** — `open`, `migrate`, `migrate_with_pool`, and sanitized `OpenError`. On Unix, `open` creates parent directories with `0700`, database files with `0600`, and refuses symlinks and `file:` URIs.

## Architecture Invariants

- **Split `auth_*` / `vault_*` Compatibility**: Owns `auth_*` tables (plus `vg_system_bootstrap`) independently of `vault_*` tables in [`vaelsguard-store-sqlite`](../../crates/store-sqlite/README.md). Neither schema defines hard SQL foreign keys across the `auth_*` / `vault_*` boundary, enabling single-DB and split-DB (`VAELSGUARD_VAULT_DB`) server modes with identical semantics.
- **Sanitized failures**: `OpenError` never retains SQL driver text or submitted credential values.

## Feature Flags & Configuration

- **`sqlx-compat`** (enabled by default) — Enables `neotales-dbapi-sqlite` (`open`, `migrate`). Disable default features (`--no-default-features`) to pass a custom `neotales_dbapi::SqlitePool` into `migrate_with_pool` and `SqliteStore::new`.
- **Optional alignment features**: `password`, `session`, `passkey`, `mfa`, `social`, `oidc`.

### Pool & Locking Notes

- `open(path)` uses provider defaults (5-second busy timeout and 5 pooled connections).
- When a custom `SqliteConfig` policy is required, call `migrate(&provider)` first and then pass the provider to `SqliteStore::new(provider)`.
- Competing writers can exhaust the finite lock wait and return `AuthError::Store`.
- Without `sqlx-compat`, call `migrate_with_pool(&pool)` and `SqliteStore::new(pool)` directly.
- No environment variables are read directly.

## Verification

```sh
cargo test -p neotales-x-auth-store-sqlite --locked
cargo clippy -p neotales-x-auth-store-sqlite --all-targets --all-features --locked -- -D warnings
cargo doc --no-deps -p neotales-x-auth-store-sqlite --all-features --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Core contracts & `AuthStore`: [`neotales-x-auth-core`](../core/README.md)
- Auth workflows: [`neotales-x-auth`](../auth/README.md)
- Vault SQLite adapter (`vault_*` schema): [`vaelsguard-store-sqlite`](../../crates/store-sqlite/README.md)
- Server binary: [`vaelsguard-server`](../../server/README.md)
