# neotales-x-auth-core

Vendored, I/O-independent authentication contracts and `AuthStore` persistence port for `vaelsguard` (`publish = false`).

## Role in Workspace

All `auth/*` crates are vendored inside this repository with `publish = false` (inherited from workspace) to supply tenant/user/service-account identity, RBAC, and session primitives to `vaelsguard-server` without external crates.io coupling. Enforces `#![forbid(unsafe_code)]` via workspace lints.

## Responsibilities & Key Types

- **Persistence Port (`AuthStore`)** — Async trait requiring atomic multi-row security transitions (co-committing optional `AuditEvent` rows in the same database transaction) and sanitized `AuthError` categories (`Unauthorized`, `NotFound`, `Invalid`, `Conflict`, `Store`, `Unsupported`).
- **Identity & Credential Models** —
  - `User` (normalized lowercase trimmed email, `UUIDv7` `Id`, `tenant_id`).
  - `PasswordCredential` (Argon2id PHC string or legacy bcrypt for verification only; omits hash from `Debug`).
  - `Session` (versioned keyed `token_digest`, `[redacted]` `Debug`).
  - `MfaFactor` (AES-GCM `secret_crypt`, `key_id`, `enabled_at`), `PasskeyRecord` (`credential_id`, serialized JSON `public_key`, `sign_count`), `OneTime`, and `Purpose` (`VerifyEmail`, `ResetPassword`, `EmailOtp`).
- **Service Accounts & API Keys** — `ServiceAccount`, `ServiceAccountStatus` (`Active`, `Disabled`), `ApiKeyOwner` (`User` / `ServiceAccount`), and `ApiKey` (keyed `secret_digest` + application-supplied `scopes`, redacted `Debug`).
- **Tenants, Memberships & Audit** — `SEEDED_ROLES` (`["owner", "admin", "member"]`), `Membership`, `MembershipStatus` (`Invited`, `Active`, `Suspended` — only `Active` carries authority), `Invitation`, `SignInTransition`, and `AuditEvent` (`validate()` restricts metadata fields to `ip <= 64` bytes and `user_agent <= 512` bytes, each at most once).
- **Provider Enums** — Feature-gated closed sets `SocialProvider` (`GitHub`, `Google`, `Microsoft`) and `OidcProvider` (`Authentik`, `Zitadel`, `Keycloak`).

## Error & Persistence Contracts

- **Uncertain mutation outcomes**: A mutation returning `AuthError::Store` may have committed without acknowledgement reaching the caller; reconcile persisted state before retrying one-time operations (proofs, invitations, recovery codes, sign-ins).
- **Optional port subsets**: Membership, role, group, and invitation methods default to `AuthError::Unsupported` so partial store adapters remain backward-compatible.

## Feature Flags & Configuration

- **`password`** — Password credential contract flag.
- **`session`** — Session contract flag.
- **`social`** — Enables `SocialProvider`.
- **`oidc`** — Implies `social`; enables `OidcProvider`.

No runtime environment variables or I/O dependencies.

## Verification

```sh
cargo test -p neotales-x-auth-core --locked
cargo test -p neotales-x-auth-core --all-features --locked
cargo clippy -p neotales-x-auth-core --all-targets --all-features --locked -- -D warnings
cargo doc --no-deps -p neotales-x-auth-core --all-features --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Auth workflows: [`neotales-x-auth`](../auth/README.md)
- Axum auth router: [`neotales-x-auth-axum`](../axum/README.md)
- Email proof hook: [`neotales-x-auth-email`](../email/README.md)
- SQLite `AuthStore` adapter: [`neotales-x-auth-store-sqlite`](../store-sqlite/README.md)
