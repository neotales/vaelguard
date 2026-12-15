# vaelguard-server

Production Laravel Rust (`laravel-rust 0.2.0` + Axum) HTTP API server (`vaelguard-server`) for multi-user envelope-encrypted vaults, tenant RBAC, API keys, TOTP MFA, pure-Rust Ed25519 passkeys, audit hash-chain logging, scoped agent credential-injection proxy, `vg://` external secret backends, and optional embedded web UI. Powered by `vaelx-laravel-config` (`neotales-config`), `vaelx-laravel-dbapi` (`neotales-dbapi` + `MigrationRegistry`, zero `sqlx`), `vaelx-laravel-auth` (`vaelx-auth`), `vaelx-laravel-resilience`, `vaelx-audit`, `neotales-notification-sinks`, and `neotales-vaults`.

## Responsibilities & Endpoints

Enforces `#![forbid(unsafe_code)]` via workspace lints. Defaults to loopback `127.0.0.1:8787` (`LISTEN_ADDR`) and supports configurable bind addresses (`VAELGUARD_LISTEN` / `VAELGUARD_CONFIG`), native pure-Rust `rustls` TLS (`ring` provider, zero OpenSSL), trusted reverse-proxy CIDRs, W3C `traceparent`/`tracestate` audit correlation, GCRA rate limiting, and `SIGTERM`/`SIGINT` graceful shutdown with immediate KEK zeroization.

- **Health & Embedded UI** — `GET /health` (full `app()` reports `vault: true` and `locked` state; bare `router()` reports `vault: false`). With `--features embed-ui`, serves the static SvelteKit bundle from `../web/build` as a fallback (`/` and `/index.html`; unknown paths return `404`).
- **Identity, Auth, MFA & Passkeys** — Hardened admin-gated root auth and Laravel `DbModel` list routes mounted via `VaultServiceProvider` (`/sign-up`, `/sign-in`, `/sign-out`, `/session`, `/roles`, `/permissions`, `/groups`, `/memberships`, `/invitations/accept`, `/email/verify`, `/password/reset`, `/users`, `/mfa/verify`, `/passkeys/login/{begin,finish}`) backed by `vaelx-laravel-auth` and `vaelx-auth-store-{sqlite,postgres,mysql,mssql}`.
- **`/api/v1/**` Vault API (`vault_api_router`)** — Dual-channel auth (`parse_auth_channel`: session cookie + CSRF or `Authorization: Bearer vgk_*` API key; mixed auth rejected), `256 KiB` JSON body limit (`MAX_API_BODY_BYTES`), and `Cache-Control: no-store`:
  - **System, KEK Lifecycle & Identity**: `GET /api/v1/me`, `GET /api/v1/system/status`, `POST /api/v1/system/{unlock,lock,rotate-kek}`, `POST /api/v1/system/quorum/{init,share,reset}`, `GET /api/v1/audit`, `GET /api/v1/audit/verify`, `GET|POST /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}`, `POST /api/v1/mfa/{enroll,confirm,recovery}`, `GET|DELETE /api/v1/passkeys`, `POST /api/v1/passkeys/register/{begin,finish}`, `GET /api/v1/roles`, `GET /api/v1/members`, `POST|DELETE /api/v1/members/{user_id}/roles`.
  - **Vaults, ACLs & Sync**: `GET|POST /api/v1/vaults`, `DELETE /api/v1/vaults/{vault_id}`, `/api/v1/vaults/{vault_id}/folders`, `/api/v1/vaults/{vault_id}/links`, `/api/v1/vaults/{vault_id}/grants`, `GET /api/v1/vaults/{vault_id}/changes`, and cross-kind listing `GET /api/v1/vaults/{vault_id}/items`.
  - **Agent Policies, Tokens & Credential-Injection Proxy**: `/api/v1/vaults/{vault_id}/agent-policies`, `/api/v1/vaults/{vault_id}/agent-tokens` (issuing `vgc_*` tokens), and SSRF-hardened `POST /api/v1/agent/proxy` (DNS pinning, `.no_proxy()`, zero redirects, response secret scrubbing, `UseSecret` without `ReadSecret`).
  - **External `vg://` Backends**: `GET /api/v1/backends` and `POST /api/v1/vg/resolve`, supporting `MemoryBackend`, SSRF-hardened `HttpJsonBackend`, and the standalone `NeotalesVaultsBackend` adapter (`neotales-vaults` `Client`/`Driver`/`Registry`).
  - **Typed Resource Routes**: `/api/v1/vaults/{vault_id}/{secrets,certs,certificates,keys,logins,notes}` (`GET`, `POST`, `PUT`, `DELETE`, `POST .../reveal`, `GET .../versions`, `POST .../restore`, `GET .../{version}`, `POST .../{version}/reveal`, plus `POST .../revoke` on `keys`).

## Storage & Security Invariants

### Metadata search

`GET /api/v1/search` requires authentication, `vault:read`, and an unlocked server.
It accepts `q`, `kind`, `vault` (slug/UUID), `backend`, `folder` (path prefix/folder
UUID), `tag` (`key` or `key=value`), `status`, `expiring_within_days`, `sort`, and
`limit`. Unknown/duplicate parameters are rejected. Limits: 2,048 raw query bytes,
256 decoded search bytes, 1–365 expiry days, and 1–200 hits (default 50).
Sorts are `path` (default), `updated` (newest first), `expiry` (null last), and `kind`.
Without a status filter, all item statuses are eligible.

The response contains `hits` and `incomplete`. Native candidates are scanned in
200-row batches; permissions precede result sorting/limiting. Search never opens
encrypted metadata or values. KDBX mounts are excluded until they have a
metadata-only index. Network mounts support secret-name search; memory mounts
also support certificate/key names. Remote tags/expiry are unavailable, so those
filters exclude remote results. A searched remote listing sets `incomplete=true`
because the current provider interface caps candidates at 500 and has no cursor;
the flag does not depend on denied candidate counts.

Each parsed search writes one `search.query` audit entry: `detail_code` is the
64-character SHA-256 hex of `q`; `subject_kind` carries `q_len` and hexadecimal
filter-category bits (low to high: q, kind, vault, backend, folder, tag, status,
expiry, nondefault sort, nondefault limit). Query/filter values are not audited.

- **Shared or Split Databases**: SQLite by default (`vaelguard.sqlite`), or PostgreSQL, MySQL, and MSSQL auth via `VAELGUARD_DATABASE_URL`. Any auth provider can pair with a separate network vault via `VAELGUARD_VAULT_DATABASE_URL`; SQLite auth also supports a separate SQLite path via `VAELGUARD_VAULT_DB`. Vault tables have no SQL foreign keys into `auth_*`.
- **100% Pure-Rust, DB-Agnostic Migrations**: Rust blueprints render schema modules across all seven dialects, with dialect-native migration backends and no SQL migration files. Auth/bootstrap/audit use `auth_schema_history`; portable vault modules use `vault_schema_history`. SQLite/PostgreSQL vault adapters retain their own migration history and defense-in-depth triggers. MySQL/MSSQL reuse their existing auth pool rather than opening a duplicate connection pool.

- **Envelope Encryption & KEK Lifecycle**: Wraps vault payloads in `VG01` envelopes via [`vaelguard-seal`](../crates/seal/README.md), supporting server KEK unlock (`VAELGUARD_VAULT_KEK` or `/api/v1/system/unlock`), atomic `rotate-kek`, idle `auto_lock_secs`, and M-of-N GF(256) Shamir quorum unlock.
- **Host, Proxy & Header Hardening**: `host_allowlist`, GCRA `gcra_rate_limit_middleware`, `trusted_proxies`, and `security_headers` middleware wrap the full `app()` router.

DBAPI/migration 0.1.1 provides upstream schema plans. Bootstrap compiles and
executes a single pre-alpha v1 migration directly from its upstream schema plan
across all seven dialects. Vault retains its renderer to preserve frozen v1 vault
migration SQL and ledger checksums across existing databases. See
[schema compatibility and exact upstream gaps](SCHEMA.md)
for the dependency baseline, supported constraints, and transitive advisories.
All migration definitions and dialect triggers are owned by
[`vaelguard-migrations`](../crates/migrations/README.md), enabled here with its
`server` feature. `migrations` and `src/schema.rs` retain compatibility re-exports;
the SQLite/PostgreSQL stores delegate execution to that same crate.

## Feature Flags & Environment Variables

- **`embed-ui`** — Embeds `../web/build` via `include_dir` (build `web/` with `VAELGUARD_UI=static` first).
- **`VAELGUARD_CONFIG`** — Optional path to a non-secret TOML configuration file loaded via `neotales-config` (`vaelx-laravel-config`). Secrets (`VAELGUARD_AUTH_KEY`, `VAELGUARD_VAULT_KEK`, `VAELGUARD_ADMIN_PASSWORD`) are never stored in `neotales-config`.
- **`VAELGUARD_LISTEN`** — Optional bind address override (defaults to `127.0.0.1:8787`).
- **`VAELGUARD_DATABASE_URL`** — Optional auth/shared URL: `postgres://` / `postgresql://`, `mysql://`, or `mssql://` / `sqlserver://`; omit for SQLite.
- **`VAELGUARD_VAULT_DATABASE_URL`** — Optional split vault URL, independent of auth provider; takes precedence over `VAELGUARD_VAULT_DB` for SQLite auth. See provider matrix below.
- **`VAELGUARD_ADMIN_EMAIL` / `VAELGUARD_ADMIN_PASSWORD`** — Required on first boot before any user exists to bootstrap the initial administrator.
- **`VAELGUARD_AUTH_KEY`** — Optional 64-hex 32-byte digest key (otherwise `auth.key` is created beside `vaelguard.sqlite`).
- **`VAELGUARD_VAULT_DB`** — Optional path to a separate SQLite database for `vault_*` tables.
- **`VAELGUARD_VAULT_KEK`** — Optional 64-hex 32-byte server KEK at startup (otherwise boots locked).
- **`VAELGUARD_AUTO_LOCK_SECS`** — Optional idle auto-lock timeout in seconds.
- **`VAELGUARD_LITESTREAM`** — Set to `1` or `true` for Litestream-managed WAL mode.
- **`VAELGUARD_VITE_DEV_ORIGIN`** — Set to `1` or `true` to allow Vite loopback dev origins (`5173`).

## Running & Verification

### Standalone or Vaelspire authentication

`standalone` remains the default, with no external network calls. Set
`VAELGUARD_AUTH_MODE=vaelspire` to disable builtin identity routes and credentials,
or `hybrid` to accept both builtin sessions/API keys and external bearer tokens.
Both the existing `vg_` and documented `vgk_` key namespaces stay on builtin auth.
`Cookie` plus `Authorization` is always rejected. External identities cannot use
builtin key, membership, role, MFA or passkey management.

Example non-secret `VAELGUARD_CONFIG`:

```toml
[auth]
mode = "vaelspire"
vaelspire_url = "https://identity.example.com"
vaelspire_issuer = "https://identity.example.com"
vaelspire_audience = "vaelguard"
vaelspire_client_id = "vaelguard"
vaelspire_app_slug = "vaelguard"
vaelspire_jwks_cache_secs = 300
vaelspire_allow_loopback_http = false
# Optional: no external administrator privileges unless org and role/group match.
vaelspire_admin_org = "trusted-tenant-uuid"
vaelspire_admin_roles = ["vaelguard:admin"]
vaelspire_admin_groups = ["vault-operators"]
```

Every `vaelspire_*` key has a matching `VAELGUARD_VAELSPIRE_*` environment
override. Lists use JSON arrays, booleans use `true`/`false`, and the TTL is an
integer. Optional `vaelspire_jwks_url`, `vaelspire_userinfo_url`, and
`vaelspire_forward_auth_url` support relocated routes. Browser OAuth2 PKCE login
starts at `/api/v1/auth/vaelspire`; the callback is handled at
`/api/v1/auth/vaelspire/callback`. Optional `vaelspire_redirect_uri`,
`vaelspire_token_url`, `vaelspire_revoke_url`, and `vaelspire_scopes` override
the callback URI, token/revocation endpoints, and requested scopes. Set
`VAELGUARD_VAELSPIRE_CLIENT_SECRET` to use confidential-client authentication;
it is held only in zeroizing memory and is never part of non-secret config.
Empty client secrets normalize to `None` (public-client mode). Issuer and
audience are required when external authentication is enabled.

For a private Vaelspire endpoint, explicitly set for example
`vaelspire_trusted_cidrs = ["100.64.0.0/10"]` in `[auth]`, or set
`VAELGUARD_VAELSPIRE_TRUSTED_CIDRS=100.64.0.0/10,10.0.0.0/8` (a JSON array
is also accepted). Choose only networks controlled by the operator. Every DNS
answer must be public or in a trusted CIDR; IPv4 and IPv6 link-local addresses
remain blocked, and `/0` networks are rejected. HTTPS certificate verification
still applies.

JWTs support ES384, ES256, EdDSA/Ed25519 and RS256. Every JWT also requires a live
userinfo check; revoked credentials, provider outages and identity mismatches
fail closed. Opaque API keys and native session tokens require an explicitly
configured forward-auth endpoint. Native sessions presented as incoming bearers
are translated to the Vaelspire session cookie channel for that endpoint only.
DPoP-bound tokens are not supported and are rejected.

Endpoints require HTTPS and, by default, public IPs (including DNS results), with no redirects
or ambient HTTP proxies. For disposable local testing only, opt into numeric
loopback HTTP with `vaelspire_allow_loopback_http = true`. Each response is capped
at 256 KiB; connections time out after two seconds and requests after five.
JWKS refresh is serialized and limited to once per five seconds, including misses.

`GET /api/v1/auth/mode` is unauthenticated and advertises the provider and OAuth
authorization/device endpoints. `/api/v1/me` adds `groups`, `auth_source`, `email`,
`org`, and `actor`. External IDs are deterministic UUIDv8 values scoped by
issuer, organization and subject/group name; email never joins builtin accounts.
Group grants use these IDs, returned as `group_ids` by `/me`. External `owner`
role labels never grant builtin ownership privileges; bot/delegated identities
never gain server administrator status.

Run the opt-in real API test after building Vaelspire:

```sh
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=/home/dev/work/vaelspire/target cargo build --manifest-path /home/dev/work/vaelspire/Cargo.toml -p vaelspire-cli --locked
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=/home/dev/work/trees/vaelspire-auth/target VAELSPIRE_TEST_BINARY=/home/dev/work/vaelspire/target/debug/vaelspire cargo test -p vaelguard-server --test vaelspire_auth --locked -- --ignored
```

The test starts a disposable loopback process/database and kills and reaps its
child on success or panic. External-only startup needs no builtin admin password;
switching back to standalone still requires explicit administrator provisioning.

| Provider | Auth / shared database | Separate vault |
| --- | --- | --- |
| SQLite | Default file path | `VAELGUARD_VAULT_DB` with SQLite auth |
| PostgreSQL | `postgres://` / `postgresql://` | Same schemes |
| MySQL | `mysql://` | `mysql://` |
| MariaDB | Use `mysql://` until `vaelx-auth-store-mariadb` is published | `mariadb://` |
| MSSQL | `mssql://` / `sqlserver://` | Same schemes |
| libSQL / Turso | Not yet published (`vaelx-auth-store-libsql`) | `libsql://` / `https://` / numeric-loopback `http://` |
| Cloudflare D1 | Native server fails closed | `d1://<BINDING>` validates, then fails closed |

D1 requires a Workers `wasm32` runtime; `neotales-dbapi-d1` cannot provide
interactive server pool transactions. Schema portability does not imply native
runtime support. Network providers default to verified TLS; local disposable
MySQL/MariaDB/MSSQL tests can explicitly select `?tls=plaintext_loopback`.
MariaDB does not allow non-loopback plaintext. Keep credential-bearing URLs out
of non-secret configuration snapshots and logs.

For MySQL 8.4 trigger privileges, migration behavior, and local conformance
testing, see [MySQL startup compatibility](MYSQL.md).

Start the loopback listener (`127.0.0.1:8787`) and run verification suites:

```sh
VAELGUARD_ADMIN_EMAIL=admin@example.com VAELGUARD_ADMIN_PASSWORD='change-me-1234' cargo run -p vaelguard-server
cargo test -p vaelguard-server --locked
cargo test -p vaelguard-server --features embed-ui --locked   # requires web/build
cargo clippy -p vaelguard-server --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelguard-server --locked
# Opt-in: dedicated MySQL test database, with the test admin and KEK stable across reruns
VAELGUARD_TEST_MYSQL_URL='mysql://user:password@127.0.0.1/test?tls=plaintext_loopback' cargo test -p vaelguard-server --test providers mysql_live_full_vault_lifecycle -- --nocapture
```

Note: `vaelguard-server` exposes `router()` for health-only checks (`vault: false`) and `app()` / `app_with()` for the full authenticated vault API (`vault: true`).

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain model & API DTOs: [`vaelguard-core`](../crates/core/README.md)
- Shared `VaultStore` engine & feature-gated database drivers: [`vaelguard-store`](../crates/store/README.md)
- Auth, Laravel & vault integrations: `vaelx-laravel-auth`, `vaelx-laravel-dbapi`, `vaelx-laravel-config`, `vaelx-laravel-resilience`, `vaelx-auth-store-{sqlite,postgres,mysql,mssql}`, `neotales-vaults`
- Web client: [`web/README.md`](../web/README.md)
- Fuzz targets (`cookie_origin`, `auth_token_and_hex`, `api_filter_and_bounds`, `proxy_and_trace_headers`, `quorum_share_parser`, `agent_proxy_and_inject_parser`): [`fuzz/README.md`](../fuzz/README.md)

## JIT ephemeral access

See [JIT HTTP API and recovery](../docs/jit-server.md) for approval policies,
one-time issuance, provider limits, and background revocation.

## PKI and SSH CAs

See [PKI/SSH CA API and operations](../docs/pki-server.md) for policy gates,
request shapes, issuance limits, JIT integration, and the explicit KEK-rotation
restriction while CA envelopes exist.
