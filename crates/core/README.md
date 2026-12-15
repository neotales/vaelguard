# vaelguard-core

Pure domain model, redacted zeroizing secret wrappers, Mark 2 `vg://` KV addressing, `VGPM2` binary payload codecs, data-driven secret templates, and the async `VaultStore` persistence trait for `vaelguard`.

## Responsibilities & Key Modules

This crate intentionally contains **no SQL**, **no HTTP**, and **no AEAD/KDF ciphers**, and enforces `#![forbid(unsafe_code)]` via workspace lints.

- **`secret`** — `SecretText`, `SecretBytes`, and `KeyBytes` (`ZeroizeOnDrop` with redacted `[redacted]` `Debug` output, plus explicit in-place `Zeroize` / `wipe` so callers can zeroize decrypted values immediately). Secret values never use bare `String`s.
- **`uri`** — Mark 2 `VgUri` (`vg://<vault>|<~mount>/<key>[#<selector>]` flat KV addressing), `VaultSlug` / `MountSlug`, `GroupPrefix`, `SecretKey`, `PathSegment`, `FieldKey` / `AttachmentKey` selectors, and `validate_plaintext_url` / `UrlOrigin` canonical `scheme://host[:port]` origin derivation (canonical `//` required for `http`/`https`; userinfo and backslash authorities rejected).
- **`codec`** — `Vgpm2Codec` (`VGPM2` magic, version `1`, body tags `1..=5` for value/notes/field/certificate/key, bounded by `MAX_PAYLOAD_BYTES`, `MAX_ATTACHMENT_BYTES`) plus `CertificateBody`, `KeyBody`, `TotpConfig`, `HotpConfig`, `WrappedDekBody`, `WrappedLocalMkBody` (including borrowed `WrappedLocalMkBody::encode_key(&KeyBytes)` with no stack key copy), and `PrincipalKeyBackupBody`.
- **`templates`** — Data-driven `SecretTemplateManifest` schema and the 9 seeded built-ins (`login`, `api_key`, `ssh`, `device`, `wifi`, `database`, `credit_card`, `bank_account`, `ssn`), validated by `validate_template_manifest` (target-to-storage parity, reserved-name rules, mandatory-sealed hints), canonicalized by `resolve_selector` (which validates the manifest at entry), and value-checked by `TemplateFieldDef::validate_value` with optional `FieldValueRule` metadata (`DateMonthOnly` for `credit_card.exp`, `IntegerRange` for `database.port`).
- **`api`** — JSON wire DTOs (`VaultDto`, `SecretSummaryDto`, `SecretDetailDto`, `TemplateDto` / `TemplateFieldDto` with `value_rule`, `RevealSecretRequestDto`, `RevealSecretResponseDto`) wrapping sensitive payloads in `WireSecretText`, `WireSecretBytes`, and `WireKeyBytes` (`MAX_WIRE_BYTES = 256 KiB`). Partial updates use the explicit tri-state `PatchField<T>` (`Unchanged` / `Clear` / `Set`) for nullable fields and `SecretFieldUpdateDto::Keep` for unrevealed sealed fields; `UpdateCertDto.chain` is `Option<Vec<Base64Bytes>>` so omitting it never wipes a stored chain.
- **`types`** — Domain models (`Vault`, `VaultSecret`, `VaultSecretVersion`, `VaultCert`, `VaultKey`, `VaultGrant`, `VaultAgentPolicy`, `VaultAgentToken`, `VaultLocalUnlockSlot`, `StoreFormat::{LocalSqlite, RemoteServer}`, `EncryptionMode::{ServerSealed, ClientE2eeDouble}`) whose `validate` methods mirror the SQL invariants, plus strict canonical ACL, field-manifest, and RFC3339 microsecond parsers.
- **`policy`** — `AgentPolicyMatcher`, `AgentCapability`, and `evaluate_agent_policies` for `vgc_*` scoped agent command/path/field matching.
- **`icon`** — `validate_and_normalize_icon` (bounded PNG/JPEG RGBA8 canonical re-encoding, `MAX_ICON_BYTES`, `MAX_ICON_DIMENSION`) and `BUILTIN_ICONS`.
- **`store`** — Async `VaultStore` trait, sanitized `StoreError` (static category messages only; never exposes SQL driver errors, paths, or secret material), `PatchField<T>` tri-state patches, and `UpdateSecretMetadataRequest`.

## Security & Architecture Invariants

- **Zero bare `String` secrets**: Secret buffers use `SecretText`, `SecretBytes`, `KeyBytes`, `WireSecretText`, `WireSecretBytes`, or `WireKeyBytes`, each zeroized on drop and wipeable in place.
- **`Secret*` vs `items` terminology**: Typed secret entities and DTOs use `Secret*` (`VaultSecret`, `SecretSummaryDto`, `SecretDetailDto`); `items` is used solely for generic cross-kind listing (`ListItemsResponseDto`).
- **Fail-closed parsing**: Corrupt ACLs (`StoreError::CorruptAcl`), malformed or unvalidated template manifests, traversal paths, and browser-normalized URL userinfo forms reject before storage or authorization.

## Example

```rust
use vaelguard_core::{SecretBytes, VgUri, Vgpm2Codec, Vgpm2Payload};

let uri = VgUri::parse("vg://prod-infra/db/postgres#password").unwrap();
assert_eq!(uri.key().as_str(), "db/postgres");

let encoded =
    Vgpm2Codec::encode(&Vgpm2Payload::Value(SecretBytes::from_slice(b"example-secret")))
        .unwrap();
match Vgpm2Codec::decode(encoded.expose()).unwrap() {
    Vgpm2Payload::Value(bytes) => assert_eq!(bytes.expose(), b"example-secret"),
    _ => panic!("expected a primary value payload"),
}
```

## Feature Flags & Configuration

No feature flags or runtime environment variables; pure library crate.

## Verification

```sh
cargo test -p vaelguard-core --locked
cargo clippy -p vaelguard-core --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelguard-core --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Envelope & `VGDB1` cryptography: [`vaelguard-seal`](../seal/README.md)
- SQLite `VaultStore` driver: [`vaelguard-store`](../store/README.md) (`sqlite` feature)
- Unified client SDK: [`vaelguard-client`](../client/README.md)
- Split-socket local daemon: [`vaelguard-daemon`](../daemon/README.md)
- Fuzz targets (`vg_uri_parser`, `vgpm2_codec`, `grant_permissions_and_manifest`, `icon_image_validator`, `agent_policy_matcher`): [`fuzz/README.md`](../../fuzz/README.md)
