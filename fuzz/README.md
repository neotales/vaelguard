# Fuzz targets

`cargo-fuzz` targets live in `fuzz/fuzz_targets/`:

1. `cookie_origin` — cookie and origin handling (`vaelsguard-server` / `neotales-x-auth`).
2. `auth_token_and_hex` — auth token and hex decoding.
3. `envelope_decoder` — `VG01` header parsing, pre-KDF DoS bounds, X25519/double-layer (`outer -> inner`) open, `OpenLimits::for_key_backup()`, and bit-flip tamper rejection.
4. `secret_body_codec` — `PayloadCodec` binary decoding, canonical round-trip stability, SSH/cert validation, and `Debug` `[redacted]` sentinel checks.
5. `vg_uri_and_path` — `VaultSlug`, `VaultPath` (including `.`/`..` traversal rejection), and `VgUri` parsing and key/certificate fragment refusal.
6. `local_unlock_slot_codec` — `FactorManifest::decode` and pre-KDF `unlock_local_mk` rejection.
7. `grant_permissions_and_manifest` — `parse_canonical_permissions`, `parse_field_manifest`, RFC3339 microsecond timestamp parsing, and `validate_sqlite_open_path` (including arbitrary non-UTF-8 `OsStr` bytes on Unix).

A change that adds a decoder, a header parser, or any function that accepts
a byte slice from outside the process must add a fuzz target in the same
change. The target calls that function and checks the invariant. It does
not embed a sample secret, a key, or a passphrase.

Build and run, on nightly, from the repository root:

```sh
cargo install cargo-fuzz --locked
cargo fuzz build
cargo fuzz run <target> -- -max_total_time=60
```

A one-minute run is the local check. It is not a proof. A crash is a
failure. Do not silence it with a corpus exception.
