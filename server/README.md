# vaelsguard-server

Loopback Axum HTTP API server (`vaelsguard-server`) for multi-user envelope-encrypted vaults, tenant RBAC, API keys, audit logging, and optional embedded web UI.

## Responsibilities & Endpoints

Enforces `#![forbid(unsafe_code)]` via workspace lints and binds loopback `127.0.0.1:8787` (`LISTEN_ADDR`; `VAELSGUARD_LISTEN` is not read).

- **Health & Embedded UI** — `GET /health` (full `app()` reports `vault: true` and `locked` state; bare `router()` reports `vault: false`). With `--features embed-ui`, serves the static SvelteKit bundle from `../web/build` as a fallback (`/` and `/index.html`; unknown paths return `404`).
- **Identity & Auth Routes** — Mounted via [`neotales-x-auth-axum`](../auth/axum/README.md) (`/sign-up`, `/sign-in`, `/sign-out`, `/session`, `/sessions`, `/roles`, `/permissions`, `/groups`, `/memberships`, `/invitations`, `/email/verify`, `/password/reset`, `/users`) backed by [`neotales-x-auth-store-sqlite`](../auth/store-sqlite/README.md).
- **`/api/v1/**` Vault API (`vault_api_router`)** — Dual-channel auth (`parse_auth_channel`: session cookie + CSRF or `Authorization: Bearer vgk_*` API key; mixed auth rejected), `256 KiB` JSON body limit (`MAX_API_BODY_BYTES`), and `Cache-Control: no-store`:
  - **System & Identity**: `GET /api/v1/me`, `GET /api/v1/system/status`, `POST /api/v1/system/unlock`, `POST /api/v1/system/lock`, `GET /api/v1/audit`, `GET|POST /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}`, `GET /api/v1/roles`, `GET /api/v1/members`, `POST|DELETE /api/v1/members/{user_id}/roles`.
  - **Vaults, ACLs & Sync**: `GET|POST /api/v1/vaults`, `DELETE /api/v1/vaults/{vault_id}`, `/api/v1/vaults/{vault_id}/folders`, `/api/v1/vaults/{vault_id}/links`, `/api/v1/vaults/{vault_id}/grants`, `GET /api/v1/vaults/{vault_id}/changes`, and cross-kind listing `GET /api/v1/vaults/{vault_id}/items`.
  - **Typed Resource Routes**: `/api/v1/vaults/{vault_id}/{secrets,certs,certificates,keys,logins,notes}` (`GET`, `POST`, `PUT`, `DELETE`, `POST .../reveal`, `GET .../versions`, `POST .../restore`, `GET .../{version}`, `POST .../{version}/reveal`, plus `POST .../revoke` on `keys`).

## Storage & Security Invariants

- **Single-DB or Split-DB SQLite**: Opens `vaelsguard.sqlite` by default, or stores `vault_*` tables in a separate SQLite file via `VAELSGUARD_VAULT_DB` using [`vaelsguard-store-sqlite`](../crates/store-sqlite/README.md) with zero cross-DB SQL foreign keys into `auth_*`.
- **Envelope Encryption**: Wraps vault payloads in `VG01` envelopes via [`vaelsguard-seal`](../crates/seal/README.md) and server KEK unlock (`VAELSGUARD_VAULT_KEK` or `/api/v1/system/unlock`).
- **Host & Header Hardening**: `host_allowlist` and `security_headers` middleware wrap the full `app()` router.

## Feature Flags & Environment Variables

- **`embed-ui`** — Embeds `../web/build` via `include_dir` (build `web/` with `VAELSGUARD_UI=static` first).
- **`VAELSGUARD_ADMIN_EMAIL` / `VAELSGUARD_ADMIN_PASSWORD`** — Required on first boot before any user exists in `vaelsguard.sqlite` to bootstrap the initial administrator.
- **`VAELSGUARD_AUTH_KEY`** — Optional 64-hex 32-byte digest key (otherwise `auth.key` is created beside `vaelsguard.sqlite`).
- **`VAELSGUARD_VAULT_DB`** — Optional path to a separate SQLite database for `vault_*` tables.
- **`VAELSGUARD_VAULT_KEK`** — Optional 64-hex 32-byte server KEK at startup (otherwise boots locked).
- **`VAELSGUARD_LITESTREAM`** — Set to `1` or `true` for Litestream-managed WAL mode.
- **`VAELSGUARD_VITE_DEV_ORIGIN`** — Set to `1` or `true` to allow Vite loopback dev origins (`5173`).

## Running & Verification

Start the loopback listener (`127.0.0.1:8787`) and run verification suites:

```sh
VAELSGUARD_ADMIN_EMAIL=admin@example.com VAELSGUARD_ADMIN_PASSWORD='change-me-1234' cargo run -p vaelsguard-server
cargo test -p vaelsguard-server --locked
cargo test -p vaelsguard-server --features embed-ui --locked   # requires web/build
cargo clippy -p vaelsguard-server --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelsguard-server --locked
```

Note: `vaelsguard-server` exposes `router()` for health-only checks (`vault: false`) and `app()` / `app_with()` for the full authenticated vault API (`vault: true`).

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain model & API DTOs: [`vaelsguard-core`](../crates/core/README.md)
- SQLite `VaultStore` adapter: [`vaelsguard-store-sqlite`](../crates/store-sqlite/README.md)
- Auth router & SQLite store: [`neotales-x-auth-axum`](../auth/axum/README.md), [`neotales-x-auth-store-sqlite`](../auth/store-sqlite/README.md)
- Web client: [`web/README.md`](../web/README.md)
- Fuzz targets (`cookie_origin`, `auth_token_and_hex`, `api_filter_and_bounds`): [`fuzz/README.md`](../fuzz/README.md)
