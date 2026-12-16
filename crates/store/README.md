# vaelguard-store

Shared Mark 2 [`VaultStore`](../core/README.md) engine (`DbapiVaultStore`)
over `neotales-dbapi`, with opt-in SQLite and PostgreSQL drivers. No dialect
driver is enabled by default. This crate executes the `vaelguard-vault/mark2`
schema (`schema_family = 'vgmk2'`, `schema_version = 1`); pre-Mark-2
databases fail closed.

## Store formats

`vault_meta.store_format` selects one of two topologies, both exported as
[`StoreFormat`](../core/README.md) (`local_sqlite` / `remote_server`):

- **`LocalSqlite`** — strictly one `vault_scope` and one `vault` per database
  (schema-level `singleton` constraints), opened directly by the CLI, desktop
  app, and local `ssh-agent`. Agent policies/tokens are enabled on
  `LocalSqlite` for the local daemon `AgentExec`. Multi-vault create/delete,
  multi-user members/groups/grants, and `vault_member_share` operations all
  fail with `StoreError::Unsupported`.
- **`RemoteServer`** — single-instance multi-vault server (one `vault_scope`
  of flavor `user`, `family`, or `business`) served over `/api/v1`, sharing
  the same table layout so one `DbapiVaultStore` engine executes both
  topologies.

Runtime support ships on **SQLite + PostgreSQL first** (Mark 2 Locked
Decision 1); DDL renders for all seven portable dialects, but only SQLite and
PostgreSQL drivers are exercised live. PostgreSQL serves `remote_server`
only; SQLite serves both formats, distinguished by `store_format`.

## Features and API

```toml
vaelguard-store = { path = "../store", features = ["sqlite"] }
# or
vaelguard-store = { path = "../store", features = ["postgres"] }
```

- **No features**: `DbapiVaultStore`, `SqlDialect`, session/transaction
  providers (including `PoolVaultStore` for any `neotales-dbapi` pool),
  parameter builders, row mappers, schema compatibility exports, and the
  `DekEpochReseal` batch type.
- **`sqlite`**: `vaelguard_store::sqlite::{SqliteVaultStore, OpenOptions,
  OpenError, open, open_with_options, open_with_pool}`, local-singleton
  bootstrap (`bootstrap_local_sqlite` / `bootstrap_local_singleton`), schema
  rendering/migration entry points, integrity/audit verification, `VACUUM INTO`
  backups, and RAM-only `RamSqlitePool` / `VaultSqlitePool` support.
- **`postgres`**: `vaelguard_store::postgres::{PostgresVaultStore, OpenOptions,
  OpenError, connect_postgres_url, open_url, open_with_pool}`, schema
  rendering and migration entry points.

Both features can be enabled together. Driver-specific migration
compatibility exports live under `sqlite::migrations` and
`postgres::migrations`; schemas and migrations remain owned by
[`vaelguard-migrations`](../migrations/README.md) (Mark 2 has no per-dialect
trigger files).

## Layout and invariants

The shared engine is modular under `store_impl/`:

- `vaults` — scope/vault lifecycle, key epochs/slots, icons, sync cursors,
  local unlock slots.
- `groups` — `vault_group` directory: depth/slot/prefix invariants,
  `O(subgroups)` rename/move (prefix rewrite on group rows only — zero
  secret rows rewritten, zero payloads resealed), sibling reorder with
  sparse `1024` spacing, restrict-delete.
- `secrets` — KV secrets with 1-seek root / 2-seek grouped `vg://` lookup,
  `ByGroup` / `ByKey` (+ atomic missing-group auto-creation) addressing, CAS
  updates, metadata patches, trash/restore/purge, sibling reorder.
- `fields_tags` — unified custom fields (plain fields carry
  `SHA-256(plain_value)` digests; sealed fields copy byte-for-byte when
  untouched) and strict `key=value` tags; atomic CAS advance of stateful
  `hotp` / `recovery_codes` fields.
- `attachments` — manifests plus `seal_id`-deduplicated blobs; blobs are
  purged only when no live or historical manifest references them.
- `versions` — full post-write history snapshots in the same CAS transaction
  as every mutation; restores never rewind live `hotp` / `recovery_codes`.
- `certs_keys` — standalone `vault_cert` / `vault_key`; revoked private-key
  reads fail closed with `StoreError::Revoked`.
- `templates` — validated `SecretTemplateManifest` publish/list/retire;
  retired revisions block new writes while pinned secrets stay usable.
- `members_shares` — `vault_member` / groups / `vault_grant` ACL evaluation,
  expiring `vault_member_share` links (serialized consume: write barrier,
  membership + pinned-version + view-budget re-verification, atomic
  `view_count` increment and audit before release; `client_e2ee_double` and
  private keys rejected), and agent policies/tokens with atomic consume.
- `audit_sync` — tamper-evident `vault_audit` hash chain, `vault_change_log`,
  sync cursors, `apply_dek_epoch_reseal_batch` (bounded, CAS-guarded,
  per distinct `seal_id`, live + historical rows, retiring the old epoch
  only once nothing references it), and the local-only FIPS-upgrade CAS
  reseal helpers `reseal_local_unlock_slot` / `reseal_key_slot_wrapped`
  (`ensure_local`-gated; missing slot → `NotFound`, row-version mismatch →
  `PreconditionFailed`).

`provider`, `dialect`, `params`, `rows`, and `tx_helpers` provide the
dialect-neutral session, binding, decoding, and transaction plumbing;
`delegate.rs` generates the `VaultStore` forwarding impls for the SQLite,
PostgreSQL, and pool wrappers. `sqlite/` and `postgres/` contain only
dialect-specific opening, pool management, and wrapper code; every domain
query above runs through the one shared engine on both backends.

- ACL evaluation, optimistic row-version concurrency, transactional writes,
  audit chaining, and server KEK slot rewrapping share one engine.
- `vault_*` tables never carry hard SQL foreign keys into `auth_*`, so shared
  and split identity/vault databases retain identical semantics.
- SQLite opening validates paths, rejects symlinks and `file:` URIs, enforces
  Unix file permissions and PRAGMAs, and retains crash-safe `VACUUM INTO`
  backups.
- `VGDB1` plaintext databases remain in the hardened, size-limited RAM pool.
  Persistence failures or abnormal batch-guard drops taint the pool
  fail-closed; snapshots and database memory retain their zeroization behavior.
- Public errors remain sanitized; `unsafe` code is forbidden.

## Verification

```sh
cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo clippy -p vaelguard-store --lib --all-features --locked --offline -- -D warnings
CARGO_BUILD_JOBS=2 RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p vaelguard-store --all-features --locked --offline
CARGO_BUILD_JOBS=2 cargo test -p vaelguard-store --lib --all-features --locked --offline
CARGO_BUILD_JOBS=2 cargo test -p vaelguard-store --doc --all-features --locked --offline

# Live conformance (SQLite in-process; PostgreSQL needs a server):
cargo test -p vaelguard-store --features sqlite --test sqlite_conformance --locked
VAELGUARD_TEST_POSTGRES_URL='postgres://postgres:postgres@127.0.0.1:5432/vaelguard_test?sslmode=disable' \
  cargo test -p vaelguard-store --features postgres --test postgres_conformance --locked -- --test-threads=1
```

Integration suites are `upstream_binding` (always), `sqlite_conformance` and
`sqlite_ram_pool` (`sqlite`), and `postgres_conformance` (`postgres`).
The shared conformance cases remain in [`../conformance.rs`](../conformance.rs).
