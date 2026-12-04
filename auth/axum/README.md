# neotales-x-auth-axum

Vendored Axum HTTP routes, `HttpOnly` cookie session handling, `Origin` allowlisting, and double-submit CSRF middleware over `neotales-x-auth` (`publish = false`).

## Role in Workspace

Vendored HTTP adapter mounted by `vaelsguard-server` (`publish = false` inherited from workspace). Enforces `#![forbid(unsafe_code)]` via workspace lints and never opens a database (receives `Arc<S: AuthStore>`).

## Responsibilities & Endpoints

- **Router Builder (`AuthRouter`)** — `AuthRouter::new(store, tenant, digest_key, cookie_secure)` + `into_router()`, configurable with `Paths`, `Policy`, `auditing`, `rate_limit`, `allowed_origins`, `trust_proxy`, `on_proof` (`TokenKind`), `roles`, and `social` (`SocialConfig` / `OidcConfig`).
- **Default Feature-Gated Routes** —
  - Auth & sessions: `POST /sign-up`, `POST /sign-in`, `POST /sign-out`, `GET /session`, `GET /sessions`, `DELETE /sessions/{session_id}`, `DELETE /sessions`, `DELETE /sessions/all`.
  - Account & proofs: `POST /password/change`, `POST /email/change`, `DELETE /user`, `POST /email/verify/request`, `POST /email/verify`, `POST /email/sign-in/request`, `POST /email/sign-in`, `POST /password/reset/request`, `POST /password/reset`.
  - Memberships, API keys, passkeys & RBAC: `POST /memberships`, `POST /invitations`, `POST /invitations/accept`, `POST /api-keys`, `GET /api-keys/verify`, `DELETE /api-keys/{id}`, `POST /passkey/{register,login}/{begin,finish}`, and `/roles`, `/permissions`, `/groups`, `/groups/{id}/members` when `AuthRouter::roles(true)` is enabled.
- **Fail-Closed Security** —
  - Session tokens travel strictly in `HttpOnly` cookies (`DEFAULT_SESSION_COOKIE = "neotales.session"` or `DEFAULT_SECURE_SESSION_COOKIE = "__Host-neotales.session"` when `cookie_secure = true`), paired with `DEFAULT_CSRF_COOKIE` / `DEFAULT_SECURE_CSRF_COOKIE` and `x-csrf-token`.
  - State-changing handlers check the `Origin` allowlist (defaulting to `http://localhost`, `http://127.0.0.1`, and `http://[::1]` on any port) before double-submit CSRF validation; an empty `allowed_origins` list refuses every state-changing request.
  - Proof-minting routes return `404` unless `AuthRouter::on_proof` is supplied.
  - Argon2 password hashing/verification runs on `tokio::task::spawn_blocking` off the async worker.

## Feature Flags & Configuration

- **Default features**: `password`, `session`.
- **Optional features**: `passkey`, `mfa`, `apikeys`, `email-signin`, `social`, `oidc` (matching and forwarding to `neotales-x-auth`).

### Builder Configuration

No environment variables are read directly. Callers configure `AuthRouter` programmatically:
- `AuthRouter::new(store, tenant, digest_key, cookie_secure)` (no silent default for `cookie_secure`).
- `allowed_origins(...)`, `rate_limit(...)`, `trust_proxy(bool)`, `auditing(bool)`, `roles(bool)`, and `on_proof(...)`.
- `paths(Paths)` to relocate default routes without leaving old routes registered.
- Custom handler overrides (e.g. `sign_up`, `sign_out`, `role`, `permission`, `group`) using `default::*` or application handlers over `AuthState`.

## Verification

```sh
cargo test -p neotales-x-auth-axum --locked
cargo test -p neotales-x-auth-axum --all-features --locked
cargo clippy -p neotales-x-auth-axum --all-targets --all-features --locked -- -D warnings
cargo doc --no-deps -p neotales-x-auth-axum --all-features --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Auth workflows: [`neotales-x-auth`](../auth/README.md)
- Core contracts: [`neotales-x-auth-core`](../core/README.md)
- SQLite `AuthStore` adapter: [`neotales-x-auth-store-sqlite`](../store-sqlite/README.md)
- Server binary mounting this router: [`vaelsguard-server`](../../server/README.md)
- Fuzz target (`cookie_origin`): [`fuzz/README.md`](../../fuzz/README.md)
