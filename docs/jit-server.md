# JIT ephemeral access

All `/api/v1/jit/**` endpoints require authentication, an unlocked server, and
an explicit named-policy allow (`EmptyPolicy::Deny`, kind `jit`). Policy targets
include `backend:jit` and `backend:<target-name>`; the target UUID is the entry
ID. Administrator identity alone grants no JIT access.

| Endpoint | Capability |
| --- | --- |
| `POST /jit/targets`, `DELETE /jit/targets/{id}` | `admin` |
| `GET /jit/targets`, `/jit/requests`, `/jit/leases` | `read` |
| `POST /jit/targets/{id}/requests`, `/jit/targets/{id}/issue` | `jit_request` |
| `POST /jit/requests/{id}/approve`, `/deny` | `jit_approve` |
| `DELETE /jit/leases/{id}` | `jit_revoke` |

Paths above are relative to `/api/v1`. Coarse scopes are `vault:read`,
`vault:admin`, `vault:write` (request/approve), and `vault:delete` (revoke).
List endpoints accept `after` (UUID) and `limit` (1–500, default 100).

Create a target with `{name, config, credential_env?, approval_required?}`.
`config` is the exact validated `vaelguard-jit::TargetConfig` JSON shape:
`{max_ttl_secs, provider: {kind, config: {...}}}`. The target is immutable apart
from soft revocation. Approval defaults to required. Configuration and request
reasons are **non-secret** metadata, readable by authorized readers: do not put
credentials in them. Runtime credential references are environment-variable
names, never values or client-supplied URLs.

Create an approval request with `{reason, requested_ttl_secs}`. Issue with
`{ttl_secs, request_id?, scopes?, public_key?, principals?}`. Approval is bound
to tenant, target, authenticated principal and TTL ceiling; self-approval is
forbidden. Its atomic consumption and pending-lease insertion commit before
dispatch. A failed issue still consumes approval.

Passwords/tokens are returned once in zeroizing secret DTOs with
`Cache-Control: no-store`. AWS has separate `access_key_id`, `secret_access_key`,
and `session_token` fields. VM `certificate` is base64 OpenSSH wire data; only
the client's public key is submitted. Lease lists contain metadata, never issued
secrets. Hash-chained `jit.*` audit records correlate credentials by SHA-256.

## Recovery and provider constraints

The server runs recovery before serving and every 30 seconds beside auto-lock.
Expired active leases, stale pending reservations (30 seconds), and recorded
cleanup intents are retried in bounded keyset pages. Failed cleanup remains
nonterminal; `revoked_at` on a pending/active row records cleanup intent, not
confirmed upstream revocation. SSH cleanup waits while locked.

SSH cleanup holds the vault write fence while revoking the linked serial.
Database provider calls hold no vault connection. PostgreSQL provisioning and deletion share a
target-side transaction-scoped advisory lock on the generated username.
Creation rechecks the authoritative lease after taking that lock; cleanup
commits cancellation intent before taking it. Neither issuance nor database cleanup retains a vault
connection during the provider call, including on single-connection vaults.
Injected executors are serialized locally for deterministic offline tests.
SSH certificate
publication and its lease serial linkage commit atomically; revocation reloads
that linkage and updates the certificate and lease in one transaction. HTTP
disconnects do not cancel an already-started service operation.

Database targets use a **dedicated** pool resolved from `credential_env`, never
the vault pool. The configured database must match the connection URL.
A non-secret endpoint fingerprint prevents cleanup from silently following a
repointed runtime reference. Rotate credentials without changing the endpoint;
keep the original endpoint/reference available until all leases are terminal.
Fragments and routing query options (including `host`, `hostaddr`, `dbname`,
`options`, and `target_session_attrs`) are rejected. PostgreSQL alone permits
one optional `sslmode`: `require`, `verify-ca`, or `verify-full` on any host,
or `disable` only on an explicit numeric loopback IP (`127.0.0.1` or `::1`,
not `localhost`). Duplicate parameters and noncanonical TLS mode values are
rejected. The normalized TLS mode is included in the endpoint fingerprint:
changing it between issuance and cleanup fails closed. Other database targets
reject all query parameters.

The pinned DBAPI connector uses WebPKI certificate-chain and hostname verification
for every explicit TLS mode, including `require`. At the connector boundary,
`verify-ca` and `verify-full` are translated to that verified `require`
configuration (the parser does not recognize libpq's `verify-*` spellings).
Thus `verify-ca` is intentionally stricter than libpq's chain-only mode; the
requested canonical mode remains distinct in the endpoint fingerprint.
DNS and provider endpoint identity remain operator-managed.

The landed DBAPI adapter cannot safely bind provisioning passwords for
MySQL/MariaDB or dispatch MSSQL account DDL. Those production issue paths remain
fail-closed (`UnsupportedProvider`); injected executors exercise their fixed
templates in offline tests. PostgreSQL uses transactional, parameter-bound DDL.
No adapter guard is bypassed and no password is interpolated into SQL.

Cloud exchanges use the landed no-proxy/no-redirect rustls transport and fixed
provider hosts. **Cloud revocation is logical only:** provider tokens remain
valid until their original bounded expiry. Azure responses that exceed the
requested lifetime are rejected, not silently widened. VM CA and role
identifiers resolve their server-owned names; target restrictions can only
narrow the SSH user role. Revoked serials appear in the existing SSH CA KRL.

Schema migration 5 advances the supported vault schema to 7 without modifying
migrations 1–4. All JIT references stay within tenant-composite `vault_*` keys.
