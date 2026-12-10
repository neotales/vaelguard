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
