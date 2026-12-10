# PKI and SSH CA API

All endpoints are under `/api/v1`, authenticated, unlocked, and `Cache-Control:
no-store`. Named policies are mandatory, including for administrators:
`backend:pki` or `backend:ssh-ca`, kind `pki`, optionally constrained by the CA
UUID in `entry_ids`. Credential scopes also apply: read → `vault:read`, issue
and SSH sign → `vault:write`, revoke → `vault:delete`, administration →
`vault:admin`. Administrative permission does not imply issue/sign permission.

## X.509

- `POST /pki/cas`: `{name, common_name, algorithm?, parent_ca_id?, path_len?}`.
  Algorithms are `ed25519` (default) and `ec-p256`. Omitting the parent creates
  a root. The response contains public metadata and `certificate_pem`.
- `GET /pki/cas` and `GET /pki/cas/{id}`: public certificates; detail includes
  `chain_pem` (ancestors, immediate parent first). Reading each ancestor requires
  its own policy permission.
- `POST /pki/cas/{id}/roles`: `{name, ttl_secs, max_ttl_secs, algorithms,
  allowed_domains?, allow_any_name?, server_flag?, client_flag?}`.
  `GET` on the same URL lists roles.
- `POST /pki/cas/{id}/issue`: `{role_id, common_name, sans?, ttl_secs?}`.
  Returns `serial`, `certificate_pem`, and `private_key_pem` **once**, using a
  zeroizing wire-secret wrapper. The subject key is not retained in the database.
- `POST /pki/cas/{id}/sign-csr`: the issue request plus `csr_pem`. The CSR's
  names must exactly match the request; no private key is returned.
- `GET /pki/cas/{id}/certs`: certificate metadata only.
- `POST /pki/certs/{serial}/revoke?ca_id={id}`: `{reason?}` (numeric RFC 5280
  reason, excluding the delta-only `removeFromCRL`). Revocation and a new signed,
  complete CRL commit together.
- `GET /pki/certs/{serial}/status?ca_id={id}`: `good`, `revoked`, or `unknown`.
- `GET /pki/cas/{id}/crl`: signed DER; `?format=pem` returns PEM.
  CRLs refresh on read within one hour of expiry. Publication timestamps are
  sampled under the database lock; clock rollback refuses publication.

## SSH

- `POST /ssh-ca/cas`: `{name, algorithm?}`; `GET` lists public CA keys.
- `POST /ssh-ca/cas/{id}/roles`: `{name, cert_type, ttl_secs, max_ttl_secs,
  allowed_principals, allowed_extensions?, force_command?, source_address?}`.
  `cert_type` is `user` or `host`; default extensions are only `permit-pty`.
  `GET` lists roles.
- `POST /ssh-ca/cas/{id}/sign`: `{role_id, public_key, principals, ttl_secs?}`.
  `public_key` is an OpenSSH public-key line. Returns `serial`, base64
  `cert_blob`, `certificate_line`, `valid_after`, and `valid_before`. The engine
  verifies every principal against the CA before persistence.
- `GET /ssh-ca/cas/{id}/certs`: public metadata only.
- `POST /ssh-ca/certs/{serial}/revoke?ca_id={id}`: revoke.
- `GET /ssh-ca/certs/{serial}/status?ca_id={id}`: status; a miss is `unknown`.
- `GET /ssh-ca/cas/{id}/krl`: complete, CA-scoped OpenSSH KRL.

Serial routes require `ca_id` because serials are issuer-local (SSH serials
start at 1 for each CA). They authorize that CA before looking up the serial.
Listings accept `limit` (default 100, maximum 500) and `after` (last row UUID)
for keyset pagination.

## Persistence and operations

Migration 4 owns seven new tables on `vault_schema_history`; schema version is
6 and minimum reader remains 3. Migrations 1–3 are unchanged. All relationships
are tenant-composite and none references identity tables.

Private CA keys are VG01 envelopes bound to tenant, CA UUID, and purpose
(`pki` or `ssh-ca`). Unlock/startup authenticate existing CA envelopes, even
without any legacy vault key slots. `FIPS_MODE` restricts creation and signing
to P-256; only explicit `0` or `false` disables a present switch.

`POST /api/v1/system/rotate-kek` atomically rewraps non-revoked server key
slots, all X.509 and SSH CA keys (including revoked issuers), and live
`kdbx_db` blobs. All updates and the hash-chained rotation audit commit in one
vault-database transaction; any revision conflict rolls everything back and
keeps the old in-memory KEK active. The new KEK is installed only after commit.
Rotation runs in a server-owned task, so request cancellation cannot interrupt
the commit-to-memory handoff. If the COMMIT acknowledgement is lost, the server
locks instead of risking new writes under an uncertain KEK; unlock must verify
the actual persisted state using the old or new key.
Verification first takes the vault-database serialization barrier, so recovery
cannot accept an old view while a previous COMMIT is still settling. Native
slot and CA inserts take this same transaction-owned barrier before persistence.
The response's `rotated_slots` remains the native slot count, not a CA/blob count.
Unlock verifies every participating envelope, including revoked CA keys.
Slot/CA creation and KDBX writes hold a KEK read lease through sealing and commit.
Do not run independent writable
server processes against the same database: the KEK lifecycle lock is
process-local. CA keys are never returned, even for administrators.

Issuance is transactionally limited to 10,000 X.509 or 100,000 SSH certificates
per CA so every issued certificate remains representable in a complete CRL/KRL.
Provision a new issuer before exhaustion. Histories are append-only; role/CA
store deletion means optimistic soft-revocation. No HTTP hard-delete or
private-key reveal route exists.

`ServerExt::ssh_ca` exposes the shared `ServerSshCaService` for Track E.
Its `issue` and `revoke` methods persist into the same HTTP status/KRL index.
Internally, a short-lived `LoadedSshCaSigner` implements the engine's exact
`SshCaSigner` trait. No KEK or unsealed key is cached. This is a trusted internal
service: the caller must enforce its own Track B/JIT authorization, require a
user role for VM access, and only narrow principals, TTL, and critical options.

Integration coverage: `server/tests/pki_and_ssh_ca.rs`. Fuzz coverage:
`pki_http_json` plus the landed engine's `pki_untrusted_parser`.
