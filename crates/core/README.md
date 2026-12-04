# vaelsguard-core

Pure domain model, redacted zeroizing secret wrappers, `vg://` URI/path validation, binary payload codecs, and the async `VaultStore` persistence trait for `vaelsguard`.

## Responsibilities & Key Modules

This crate intentionally contains **no SQL**, **no HTTP**, and **no AEAD/KDF ciphers**, and enforces `#![forbid(unsafe_code)]` via workspace lints.

- **`secret`** — `SecretText`, `SecretBytes`, and `KeyBytes` (`ZeroizeOnDrop` with redacted `[redacted]` `Debug` output). Secret values never use bare `String`s.
- **`uri`** — `VaultSlug`, `VaultPath` (rejects `.` / `..` traversal, up to `MAX_VAULT_PATH_BYTES`), and `VgUri` (`vg://<vault>/<kind>/<path>[#<field>]`, refusing fragments on `key` and `cert` URIs).
- **`codec`** — `PayloadCodec` (`CODEC_VERSION` / `CODEC_VERSION_V2`, bounded by `MAX_PAYLOAD_BYTES`, `MAX_ATTACHMENT_BYTES`, `MAX_COLLECTION_ITEMS`) for `Payload` across `VaultSecretKind` variants (`Secret`, `Login`, `Certificate`, `Key`, `Note`, `Passkey`) plus `CustomField`, `TotpConfig`, `HotpConfig`, `WrappedDekBody`, and `WrappedLocalMkBody`.
- **`api`** — JSON wire DTOs (`VaultDto`, `SecretSummaryDto`, `SecretDetailDto`, `ListItemsResponseDto`, `RevealSecretRequestDto`, `RevealSecretResponseDto`) wrapping sensitive payloads in `WireSecretText`, `WireSecretBytes`, and `WireKeyBytes` (`MAX_WIRE_BYTES = 256 KiB`).
- **`types`** — Domain models (`Vault`, `VaultSecret`, `VaultSecretVersion`, `VaultGrant`, `VaultAgentPolicy`, `VaultAgentToken`, `VaultLocalUnlockSlot`, `StoreKind::{Server, OfflineReplica, LocalSingleUser}`, `EncryptionMode::{ServerSealed, ClientE2eeDouble}`) and strict canonical ACL, field-manifest, and RFC3339 microsecond parsers.
- **`policy`** — `AgentPolicyMatcher`, `AgentCapability`, and `evaluate_agent_policies` for `vgc_*` scoped agent command/path/field matching.
- **`icon`** — `validate_and_normalize_icon` (bounded PNG/JPEG RGBA8 canonical re-encoding, `MAX_ICON_BYTES`, `MAX_ICON_DIMENSION`) and `BUILTIN_ICONS`.
- **`store`** — Async `VaultStore` trait and sanitized `StoreError` (static category messages only; never exposes SQL driver errors, paths, or secret material).

## Security & Architecture Invariants

- **Zero bare `String` secrets**: Secret buffers use `SecretText`, `SecretBytes`, `KeyBytes`, `WireSecretText`, `WireSecretBytes`, or `WireKeyBytes`.
- **`Secret*` vs `items` terminology**: Typed secret entities and DTOs use `Secret*` (`VaultSecret`, `SecretSummaryDto`, `SecretDetailDto`); `items` is used solely for generic cross-kind listing (`ListItemsResponseDto`).
- **Fail-closed parsing**: Corrupt ACLs (`StoreError::CorruptAcl`), malformed manifests, or traversal paths reject before storage or authorization.

## Example

```rust
use vaelsguard_core::{Payload, PayloadCodec, SecretBody, SecretBytes, VaultPath, VaultSecretKind, VgUri};

let uri = VgUri::parse("vg://prod-infra/secrets/db/password#token").unwrap();
assert_eq!(uri.path, VaultPath::parse("db/password").unwrap());

let encoded = PayloadCodec::encode(&Payload::Secret(SecretBody::Opaque(
    SecretBytes::from_slice(b"example-secret"),
))).unwrap();
assert!(PayloadCodec::decode_for_secret_kind(encoded.expose(), VaultSecretKind::Secret).is_ok());
```

## Feature Flags & Configuration

No feature flags or runtime environment variables; pure library crate.

## Verification

```sh
cargo test -p vaelsguard-core --locked
cargo clippy -p vaelsguard-core --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelsguard-core --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Envelope & `VGDB1` cryptography: [`vaelsguard-seal`](../seal/README.md)
- SQLite `VaultStore` adapter: [`vaelsguard-store-sqlite`](../store-sqlite/README.md)
- Unified client SDK: [`vaelsguard-client`](../client/README.md)
- Split-socket local daemon: [`vaelsguard-daemon`](../daemon/README.md)
- Fuzz targets (`secret_body_codec`, `vg_uri_and_path`, `grant_permissions_and_manifest`, `icon_image_validator`, `agent_policy_matcher`): [`fuzz/README.md`](../../fuzz/README.md)
