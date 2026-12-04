# neotales-x-auth

Vendored authentication, session, MFA, passkey, RBAC, and API-key workflows over `AuthStore` for `vaelsguard` (`publish = false`).

## Role in Workspace

Vendored workflow engine used by `vaelsguard-server` (`publish = false` inherited from workspace). Enforces `#![forbid(unsafe_code)]` via workspace lints and clears bearer tokens and `[u8; 32]` digest keys with `Zeroizing` and redacted `Debug` output.

## Responsibilities & Key Types

- **Workflow Coordinator (`Auth<'a, S>`)** — Shared, stateless workflow facade over `&S: AuthStore`, a 256-bit BLAKE3 digest key, `Policy` (`session_ttl`, `failure_limit`, `lockout`, `proof_ttl`), and opt-in `auditing(true)`. Per-request metadata (`ip`, `user_agent`, `actor`) flows through `Call<'a, S>` (`auth.call()`).
- **Timing-Equalized Password Workflows** — `hash_password` / `hash_password_with` (Argon2id, `MIN_PASSWORD_LEN = 12`..`MAX_PASSWORD_LEN = 1024`), `verify_password` (Argon2id + legacy bcrypt verification only, rejecting >72-byte bcrypt inputs), `dummy_verify_password`, `SignInAttempt`, and `SignInOutcome`. Async workflows never run Argon2 directly so callers execute hashing on a blocking pool.
- **Keyed Token Digests & Bearers** — `Secret` (`expose()`), `IssuedSession` (`token()`, `digest_hex()`), `token_digest` (domain-separated keyed BLAKE3), `Auth::session_digest`, and `Auth::proof_digest`.
- **MFA & Passkeys** — `mfa` module (AES-GCM encrypted TOTP factors, single-use recovery codes, `PendingSignIn`, `SignInResult`, `SignInCompletion`) and WebAuthn passkey registration/login ceremonies (`webauthn-rs`).
- **API Keys & Tenants** — `ApiKeys<'a, S>` for user and service-account API keys, plus membership, invitation, role, permission, and group management workflows.

## Security & Audit Contracts

- **Transactional audit co-commit**: When `Auth::auditing(true)` is enabled, identity mutations pass their `AuditEvent` into the `AuthStore` transaction so a failed audit insert rolls back the mutation.
- **No secret logging**: Passwords, bearer tokens, OTPs, digests, and API key values are never emitted in audit events or `Debug` formatting.

## Feature Flags & Configuration

- **Default features**: `password`, `session`.
- **Optional features**:
  - `mfa` — AES-GCM TOTP enrollment, verification, and recovery codes.
  - `passkey` — WebAuthn ceremonies (implies `session`).
  - `apikeys` — User and service-account API key issuance/verification (`ApiKeys`).
  - `email-signin` — Email-delivered one-time proof login (implies `session`).
  - `social` — GitHub, Google, and Microsoft OAuth/OIDC sign-in (implies `session`, `neotales-x-auth-core/social`).
  - `oidc` — Authentik, Zitadel, and Keycloak OIDC (implies `social`, `neotales-x-auth-core/oidc`).

No environment variables are read directly; callers pass the store, digest key, `Policy`, and UTC `Timestamp`.

## Verification

```sh
cargo test -p neotales-x-auth --locked
cargo test -p neotales-x-auth --all-features --locked
cargo clippy -p neotales-x-auth --all-targets --all-features --locked -- -D warnings
cargo doc --no-deps -p neotales-x-auth --all-features --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Core contracts & `AuthStore`: [`neotales-x-auth-core`](../core/README.md)
- Axum auth router: [`neotales-x-auth-axum`](../axum/README.md)
- Email proof hook: [`neotales-x-auth-email`](../email/README.md)
- SQLite `AuthStore` adapter: [`neotales-x-auth-store-sqlite`](../store-sqlite/README.md)
