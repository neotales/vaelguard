# Single-use wrapped responses

Vault-style response wrapping delivers one JSON value once through a `vgw_` bearer token.
The server stores only a SHA-256 digest of the token and an opaque `VG01` ciphertext sealed
under the active server KEK. A token is consumed by one conditional database write, so a
second use, an expiry, or a token from another tenant is indistinguishable from unknown.

## Endpoints

All three endpoints require an authenticated caller, an unlocked server, and
`Cache-Control: no-store` on every response. The same tenant is selected from the authenticated
caller; a tenant is never accepted from the request body.

| Method | Path | Scope | Result |
| --- | --- | --- | --- |
| `POST` | `/api/v1/wrap` | `vault:write` | `201` with a new `vgw_` token |
| `POST` | `/api/v1/unwrap` | `vault:read` | `200` with the payload exactly once |
| `POST` | `/api/v1/wrap/lookup` | `vault:read` | `200` with non-secret metadata |

### Create

```http
POST /api/v1/wrap
Content-Type: application/json

{
  "payload": { "database_password": "example" },
  "ttl_secs": 300
}
```

- The request body is bounded to 64 KiB and the canonical payload to 64 KiB.
- `ttl_secs` defaults to `300` and must be within `10..=86400`.
- The token is 32 CSPRNG bytes encoded as `vgw_` plus unpadded base64url (47 characters).
- The response is `201 Created`:

```json
{
  "token": "vgw_...",
  "wrap_id": "0190...",
  "expires_at": "2026-01-01T00:03:00.000000000Z",
  "ttl_secs": 300
}
```

The token is a zeroizing wire value and is redacted from `Debug`. Losing it means losing the
payload; the server cannot recover it.

### Unwrap

```http
POST /api/v1/unwrap
Content-Type: application/json

{ "token": "vgw_..." }
```

The server hashes the raw token with SHA-256 and consumes the matching row with one conditional
update:

```sql
UPDATE vault_wrapped_response
   SET consumed_at = :now, row_version = row_version + 1
 WHERE tenant_id = :tenant
   AND token_digest = :digest
   AND consumed_at IS NULL
   AND expires_at > :now
   AND row_version = :observed
```

A successful call returns `200 OK` once:

```json
{
  "payload": { "database_password": "example" },
  "created_at": "2026-01-01T00:00:00.000000000Z",
  "expires_at": "2026-01-01T00:03:00.000000000Z"
}
```

Unknown, expired, already-consumed, and cross-tenant tokens all return
`404` with `{"error":"wrap_not_found_or_expired"}` and append a `wrap.unwrap.denied` audit
record. The response intentionally does not distinguish the cases.

### Lookup

```http
POST /api/v1/wrap/lookup
Content-Type: application/json

{ "token": "vgw_..." }
```

Lookup returns metadata without consuming or decrypting:

```json
{
  "wrap_id": "0190...",
  "created_at": "2026-01-01T00:00:00.000000000Z",
  "expires_at": "2026-01-01T00:03:00.000000000Z",
  "consumed": false
}
```

`payload_cipher` and the raw token are never returned.

## Schema

Vault migration `6` adds `vault_wrapped_response` and advances `vault_meta.schema_version`
to `8`. `min_reader_version` stays `3`. The table is additive, carries no SQL foreign key into
`auth_*`, and is registered for every portable dialect:

- `id` — 16-byte UUID primary key
- `tenant_id` — 16-byte UUID
- `token_digest` — 32-byte SHA-256 of the raw `vgw_` token, `UNIQUE`
- `kek_id` — envelope KEK label, 1..=128 bytes
- `payload_cipher` — `VG01` ciphertext, bounded to 128 KiB
- `created_by_kind` — `user`, `service_account`, or `system`
- `created_by_id` — optional 16-byte UUID
- `created_at`, `expires_at`, `consumed_at` — RFC 3339 microsecond UTC text
- `row_version` — optimistic revision bound by the envelope AAD

## Cryptography and rotation

`payload_cipher` is sealed with `XChaCha20-Poly1305` under the server KEK and the
domain-separated AAD `ContextAad::wrapped_response(tenant_id, wrap_id, row_version)` with fixed
domain `"vaelguard-wrap-v1"`. The AAD binds the tenant, row, and revision, so a ciphertext
cannot be moved between rows or replayed across tenants.

- Creation seals at revision `0`.
- Consumption runs inside one write transaction serialized by the `vault_meta` barrier, reads
  the current revision, opens with exactly that pre-consume revision, and increments the row
  only once.
- KEK rotation holds the server KEK write lease, opens every active unconsumed non-expired
  row, re-seals it for revision `expected + 1`, and updates `kek_id`, `payload_cipher`, and
  `row_version` in the same transaction as slots, CAs, and KDBX rows.
- Unlock verification authenticates every active unconsumed non-expired wrapped response, so a
  stale KEK cannot be installed while a recoverable wrapped payload exists.
- `POST /api/v1/wrap` holds the KEK read lease across sealing and persistence; `POST /unwrap`
  holds it across consume and open. Rotation therefore cannot interleave with either path.

The `payload_cipher` of a consumed or expired row is inert: consumption always requires
`consumed_at IS NULL AND expires_at > now`.

## Audit

| Action | Outcome | When |
| --- | --- | --- |
| `wrap.create` | `ok` | A new token row is stored |
| `wrap.unwrap` | `ok` | The payload is returned exactly once |
| `wrap.unwrap.denied` | `denied` | Unknown, expired, consumed, or cross-tenant token |

Subject kind is `wrapped_response`; the subject identifier is the wrap row when it is known.
The token and its digest are never written to audit.

## CLI

Tokens are accepted only from a named environment variable. Payloads come from a regular,
non-symlink file or stdin, never from `argv`.

```sh
printf '{"environment":"production"}' | vaelguard wrap --ttl 300
# FIELD      VALUE
# wrap_id    0190...
# expires_at 2026-01-01T00:03:00.000000000Z
# ttl_secs   300
# token      vgw_...

export WRAP_TOKEN='vgw_...'
vaelguard wrap lookup --token-env WRAP_TOKEN
vaelguard unwrap --token-env WRAP_TOKEN --json
```

`--json` emits the full response object. Text `unwrap` writes the pretty-printed payload so it
can be captured or piped.

## Fuzzing

`fuzz/fuzz_targets/wrap_http_json.rs` calls the shared body validator
(`vaelguard_store::ext::wrap::validate_wrap_http_json`) for the three closed request schemas,
the 64 KiB body bound, `ttl_secs` range, and strict `vgw_` token format. It is target `36` in
`fuzz/README.md`.
