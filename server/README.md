# vaelguard-server

Loopback Laravel Rust (`laravel-rust 0.2.0` + Axum) HTTP API server (`vaelguard-server`) for multi-user envelope-encrypted vaults, tenant RBAC, API keys, audit logging, and optional embedded web UI. Powered by `vaelx-laravel-config` (`neotales-config`), `vaelx-laravel-dbapi` (`neotales-dbapi` + `MigrationRegistry`, zero `sqlx`), `vaelx-laravel-auth` (`vaelx-auth`), `vaelx-laravel-resilience`, `vaelx-audit`, and `neotales-notification-sinks`.

## Responsibilities & Endpoints

Enforces `#![forbid(unsafe_code)]` via workspace lints and binds loopback `127.0.0.1:8787` (`LISTEN_ADDR`; `VAELGUARD_LISTEN` is not read).

- **Health & Embedded UI** — `GET /health` (full `app()` reports `vault: true` and `locked` state; bare `router()` reports `vault: false`). With `--features embed-ui`, serves the static SvelteKit bundle from `../web/build` as a fallback (`/` and `/index.html`; unknown paths return `404`).
- **Identity & Auth Routes** — Hardened admin-gated root auth and Laravel `DbModel` list routes mounted on Laravel's router via `VaultServiceProvider` (`/sign-up`, `/sign-in`, `/sign-out`, `/session`, `/roles`, `/permissions`, `/groups`, `/memberships`, `/invitations/accept`, `/email/verify`, `/password/reset`, `/users`) backed by `vaelx-laravel-auth` and `vaelx-auth-store-sqlite`.
- **`/api/v1/**` Vault API (`vault_api_router`)** — Dual-channel auth (`parse_auth_channel`: session cookie + CSRF or `Authorization: Bearer vgk_*` API key; mixed auth rejected), `256 KiB` JSON body limit (`MAX_API_BODY_BYTES`), and `Cache-Control: no-store`:
  - **System & Identity**: `GET /api/v1/me`, `GET /api/v1/system/status`, `POST /api/v1/system/unlock`, `POST /api/v1/system/lock`, `GET /api/v1/audit`, `GET|POST /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}`, `GET /api/v1/roles`, `GET /api/v1/members`, `POST|DELETE /api/v1/members/{user_id}/roles`.
  - **Vaults, ACLs & Sync**: `GET|POST /api/v1/vaults`, `DELETE /api/v1/vaults/{vault_id}`, `/api/v1/vaults/{vault_id}/folders`, `/api/v1/vaults/{vault_id}/links`, `/api/v1/vaults/{vault_id}/grants`, `GET /api/v1/vaults/{vault_id}/changes`, and cross-kind listing `GET /api/v1/vaults/{vault_id}/items`.
  - **Typed Resource Routes**: `/api/v1/vaults/{vault_id}/{secrets,certs,certificates,keys,logins,notes}` (`GET`, `POST`, `PUT`, `DELETE`, `POST .../reveal`, `GET .../versions`, `POST .../restore`, `GET .../{version}`, `POST .../{version}/reveal`, plus `POST .../revoke` on `keys`).

## Storage & Security Invariants

- **Single-DB or Split-DB SQLite**: Opens `vaelguard.sqlite` by default, or stores `vault_*` tables in a separate SQLite file via `VAELGUARD_VAULT_DB` using [`vaelguard-store-sqlite`](../crates/store-sqlite/README.md) with zero cross-DB SQL foreign keys into `auth_*`.
- **Envelope Encryption**: Wraps vault payloads in `VG01` envelopes via [`vaelguard-seal`](../crates/seal/README.md) and server KEK unlock (`VAELGUARD_VAULT_KEK` or `/api/v1/system/unlock`).
- **Host & Header Hardening**: `host_allowlist` and `security_headers` middleware wrap the full `app()` router.

## Feature Flags & Environment Variables

- **`embed-ui`** — Embeds `../web/build` via `include_dir` (build `web/` with `VAELGUARD_UI=static` first).
- **`VAELGUARD_ADMIN_EMAIL` / `VAELGUARD_ADMIN_PASSWORD`** — Required on first boot before any user exists in `vaelguard.sqlite` to bootstrap the initial administrator.
- **`VAELGUARD_AUTH_KEY`** — Optional 64-hex 32-byte digest key (otherwise `auth.key` is created beside `vaelguard.sqlite`).
- **`VAELGUARD_VAULT_DB`** — Optional path to a separate SQLite database for `vault_*` tables.
- **`VAELGUARD_VAULT_KEK`** — Optional 64-hex 32-byte server KEK at startup (otherwise boots locked).
- **`VAELGUARD_LITESTREAM`** — Set to `1` or `true` for Litestream-managed WAL mode.
- **`VAELGUARD_CONFIG`** — Optional path to a non-secret TOML configuration file loaded via `neotales-config` (`vaelx-laravel-config`). Secrets (`VAELGUARD_AUTH_KEY`, `VAELGUARD_VAULT_KEK`, `VAELGUARD_ADMIN_PASSWORD`) are never stored in `neotales-config`.

## Running & Verification

Start the loopback listener (`127.0.0.1:8787`) and run verification suites:

```sh
VAELGUARD_ADMIN_EMAIL=admin@example.com VAELGUARD_ADMIN_PASSWORD='change-me-1234' cargo run -p vaelguard-server
cargo test -p vaelguard-server --locked
cargo test -p vaelguard-server --features embed-ui --locked   # requires web/build
cargo clippy -p vaelguard-server --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelguard-server --locked
```

Note: `vaelguard-server` exposes `router()` for health-only checks (`vault: false`) and `app()` / `app_with()` for the full authenticated vault API (`vault: true`).

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain model & API DTOs: [`vaelguard-core`](../crates/core/README.md)
- SQLite `VaultStore` adapter: [`vaelguard-store-sqlite`](../crates/store-sqlite/README.md)
- Auth & Laravel integration: `vaelx-laravel-auth`, `vaelx-laravel-dbapi`, `vaelx-laravel-config`, `vaelx-laravel-resilience`, `vaelx-auth-store-sqlite`
- Web client: [`web/README.md`](../web/README.md)
- Fuzz targets (`cookie_origin`, `auth_token_and_hex`, `api_filter_and_bounds`): [`fuzz/README.md`](../fuzz/README.md)
