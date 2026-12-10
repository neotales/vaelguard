# Remote mounts and KDBX transfer

Remote mounts are configured in `ServerConfig.backends`. URLs, file paths,
provider selection, and environment **names** are operator configuration; requests
cannot supply upstream URLs or provider credentials. Credentials are resolved at
dispatch time.

Kinds: `memory`, `http_json` (legacy read-only resolver), `vault` (also OpenBao),
`aws`, `azure`, `gcp`, `infisical`, `kdbx_disk`, `kdbx_db`, `kdbx_object`.
`allow_writes` defaults to false. The object provider is `http_bearer`, `s3`, or
`memory`; `mount` is its object key (default `vault.kdbx`). An object endpoint
includes any bucket/path prefix. S3 credentials use `access_key_env`,
`secret_key_env`, and optional `session_token_env`. KDBX credentials use
`credential_env` and optional `keyfile_env` (the environment value contains key-file
bytes, not a filename).

Provider dependencies enable only `vault`, `aws`, `azure`, `gcp`, and `infisical`.
No native keyring, CLI provider, AWS SDK, or OpenSSL is used.

## Authorization

Remote item operations require the matching API scope and a bound named policy
for `backend:<name>`, kind, and path. There is no empty-policy or administrator
data-access fallback. External item IDs are the canonical relative path, including
for KDBX mounts. All KDBX entries are addressed as kind `secret`, independent of
the inferred KeePass login/note content; changing a password cannot silently
change its authorization kind.

Listing establishes an allowed policy witness before calling a driver and
filters every result by that item's policy decision. Metadata does not contain
values. `vg/resolve` additionally retains its existing administrator requirement.
Legacy resolver adapters are secret-only; `http_json` does not implement remote
listing or mutation.

Disk writes retain an adjacent OS lock through atomic 0600 replacement and sync.
Database snapshots use tenant-isolated optimistic revisions and separate VG01
envelopes for the KDBX bytes, password, and optional key file. Every envelope binds
tenant, backend, revision, and purpose. Database mounts require an unlocked server.
Unlock verifies all three envelopes and the KEK label of every live database
snapshot, even on KDBX-only installations. Soft-deleted blobs are excluded from
both unlock verification and rotation.

`POST /api/v1/system/rotate-kek` rewraps live `kdbx_db` blobs together with
native server key slots and all X.509/SSH CA keys (including revoked issuers).
All ciphertexts, revision increments, and the hash-chained rotation audit commit
in one vault-database transaction. KDBX ciphertexts bind the incremented revision;
their ciphertext hash is refreshed too. A conflict rolls back every table and
leaves the old KEK active. Uploads and saves hold a KEK read lease through sealing
and commit, so rotation cannot race a write in this process. Independent writable
server processes against the same database are not supported.
Request cancellation does not cancel the server-owned rotation worker. An
indeterminate COMMIT locks the server until an unlock verifies persisted state.
Uploads and saves also run in server-owned workers and acquire the shared
database serialization barrier inside their write transactions. Unlock and
rotation wait for this barrier before verification, including after cancellation
or an uncertain commit acknowledgement.
KDBX KEK labels remain in the row rather than expanding envelope headers, so
rotating to a longer label does not grow a legacy ciphertext past its size limit.

Object mounts serialize updates in this server process; operators must not run
multiple independent writers against the same object.

## HTTP

All paths below are under `/api/v1`, authenticated, and `no-store`.

* `GET /backends`: non-secret discovery, including provider and upload support.
* `GET /backends/{name}/items?kind=secret&prefix=&limit=100`: metadata only,
  maximum limit 500.
* `GET /backends/{name}/items/{path}`: one metadata record.
* `POST /backends/{name}/items/{path}/reveal`: `{ "value": "…" }`.
* `PUT /backends/{name}/items/{path}`: `{ "value": "…" }`.
* `DELETE /backends/{name}/items/{path}`: non-purging deletion.
* `POST /backends/{name}/kdbx`: initialize a DB mount with
  `{ "bytes": "<base64 KDBX>", "password": "…", "keyfile": "<optional base64>" }`.
  Requires named Admin, write-enabled mount, and unlocked KEK. An existing live
  blob conflicts rather than being overwritten.
* `POST /kdbx/import`: the same upload fields plus `vault_id`.
* `POST /kdbx/export`: `{ "vault_id": "<UUID>", "password": "…" }`; returns KDBX
  4.1 bytes. Denied items are silently omitted before opening their ciphertext.

Transfer/upload requests have an 8 MiB body limit (including base64/JSON).
Individual remote values have a 256 KiB bound. Object responses are streamed with
an 8 MiB bound. Provider calls run on a bounded blocking pool with a ten-second
deadline; KDBX KDF work has a thirty-second deadline. A timed-out provider write
may have an indeterminate result and is never automatically retried.

Native transfer is server-sealed only. It supports login, note, opaque/KV secret,
leaf certificate, and verified PKCS#8 signing-key exports. A single imported attachment is stored
as a key only when existing key parsers recognize it; otherwise it is an opaque
secret. Multiple or mixed key attachments, OTP transfer, recovery codes, certificate
chains, and non-PKCS#8/non-signing key export currently return `422` instead of
silently dropping those values.
Mounted KDBX editing preserves existing fields, OTP, and attachments.
