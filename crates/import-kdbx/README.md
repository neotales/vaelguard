# vaelguard-import-kdbx

Bounded KeePass KDBX import, in-memory edit, and export. CLI, desktop, and the
mounted `kdbx_disk` / `kdbx_db` / `kdbx_object` backends share this crate. It
does not open a vault database or choose a cipher.

## API

- `server_limits()` — hostile-input ceilings: 8 MiB input and decompressed
  payload, 65_536 KiB Argon2 memory, 8 Argon2 passes, XML depth 32.
- `import_bytes(bytes, credentials, limits)` — groups, entries, tags, expiry,
  OTP, custom fields, and bounded attachments. Nested group paths are kept.
- `export_bytes(bundle, credentials)` — KDBX 4.1 with Argon2id
  (`KdbxWriteOptions::recommended`). Password, notes, OTP, custom fields, and
  attachments are inner-stream protected.
- `KdbxBundle::{list, list_prefix, get, get_by_id, upsert, remove, remove_by_id, ensure_group}`
  — list returns names and metadata only. `get` is what reveals payloads.

`KdbxItemKind` is a hint: `login` when a username, password, or URL is present;
`note` when notes are the only content; `key` only when a payload starts with a
recognized PEM or OpenSSH private-key header; `certificate` for a PEM
certificate that is not a login; otherwise `secret`. A failed recognition is
not guessed into `key`.

## Mark 2 mapping

- `KdbxEntry::secret_type()` maps an entry to a Mark 2 template type
  (`login`, `api_key`, `ssh`, `wifi`, `database`, `credit_card`,
  `bank_account`, `ssn`; default `login`). Precedence: explicit
  `type=`/`secret_type=`/`kind=` tag hint, private-key payload or SSH fields,
  credit-card fields (`cvv`/`exp`), bank fields (`routing`/`iban`/...), SSN
  fields or SSN-shaped password, Wi-Fi fields, database URL/host+port, then
  API-key fields with no login material. Certificates (`kind() ==
  Certificate`) belong to the Mark 2 Certs domain, not a secret template.
- Tags stay raw on `KdbxEntry::tags` for lossless KDBX round-trip.
  `mark2_tags()` / `convert_tags_to_mark2()` produce strict Mark 2
  `key=value` tags: valid pairs convert cleanly, legacy bare tags map
  explicitly to `kdbx=<tag>` and are listed in `legacy_bare_tags`, and
  invalid or over-cap (64) tags are reported in `invalid_tags` /
  `overflow_tags` — a bare tag never silently becomes a `vault_secret_tag`.
- `KdbxCustomField::protected` preserves the KeePass inner-stream flag
  (`encrypted()` is the Mark 2 alias: `true` = sealed storage). Export
  honors the flag; unprotected non-UTF-8 byte fields are rejected.

## Secrets

Passwords and attachments are `SecretBytes`. Notes and OTP URIs are
`SecretText`. Credentials hold `Option<Zeroizing<Vec<u8>>>` and are not public
fields. Every secret-holding `Debug` impl prints `[redacted]`. `KdbxImportError`
`Display` is a closed category (`Malformed`, `Unsupported`, `Limits`, `Crypto`,
`Cancelled`, `NotFound`, `Invalid`) and never forwards KeePass diagnostic text.

History snapshots, custom icons, and deleted-object records are not retained.
Entry UUIDs are. Group UUIDs are synthetic on export.

## Bounds

`import_bytes` rejects an input larger than `limits.max_input_bytes` before the
KDF. Untrusted callers must pass `server_limits()`. Export always writes inside
those ceilings, so a file this crate emits can be read back with
`server_limits()`.
