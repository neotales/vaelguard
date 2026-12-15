# vaelguard-seal

Self-describing `VG01` authenticated binary envelope, `VGDB1` whole-file encrypted SQLite container codec, composite local unlock combiner, and secret generation/OTP/breach primitives for `vaelguard`.

## Responsibilities & Key Modules

Enforces `#![forbid(unsafe_code)]` via workspace lints and keeps all cryptographic keys and plaintexts inside `Zeroizing` / `KeyBytes` / `SecretBytes` wrappers.

- **`envelope` & `header`** — `VgEnvelope::seal` / `VgEnvelope::open` for `VG01` (`VG01_MAGIC`, `VG01_FORMAT_VER`), `SealConfig`, `KeyMaterial`, `HeaderExt` TLV tags (`TLV_DEK_ID`, `TLV_KEK_ID`, `TLV_SLOT_ID`, `TLV_RECIPIENT_KEY_ID`, `TLV_KEY_HINT`), and pre-KDF `OpenLimits` DoS bounds (`MAX_ENVELOPE_BYTES`, `MAX_DECODED_INNER_BYTES`, `MAX_DECODED_OUTER_BYTES`).
- **`aad`** — `ContextAad` (`ContextAad::secret_value`, `secret_notes`, `secret_field`, `secret_attachment`, `vault_cert`, `vault_key`, plus `outer_*` `client_e2ee_double` counterparts) and `build_full_aad` for domain-separated single-layer and double-layer E2EE AEAD associated data.
- **`custody`** — `CustodyPolicy` / `CoreCustodyPolicy` (refuses `OrgEscrowQuorum` in Core), `SlotIntent`, and the `KeySlotProvider` Enterprise composition seam.
- **`unlock`** — Composite `1..=8` AND-combined local unlock factor combiner (`FactorManifest`, `LocalFactorDescriptor`, `LocalFactorInput`, `combine_factors_and_seal_local_mk`, `unlock_local_mk`, plus `*_fips` variants using PBKDF2-HMAC-SHA256 with `DEFAULT_FIPS_PBKDF2_ITERATIONS`) and `yubikey_domain_challenge`.
- **`vgdb1`** — `VGDB1\0` streaming chunk container (`seal_vgdb1_container`, `open_vgdb1_container`, `verify_vgdb1_header_only`, `Vgdb1Header`) with fixed 90-byte header prefix, `1..=64` unlock slots, `HMAC-SHA256` header MAC, `VGDB1_FLAG_FIPS_MODE`, and `Vgdb1CipherSuite`:
  - `XChaCha20Poly1305` (Suite `1`, standard default)
  - `Aes256CtrHmacSha256` (Suite `2`, FIPS default)
  - `Aes256Gcm` (Suite `3`, FIPS opt-in)
- **`otp`** — `OtpAuthUri::parse`, `compute_totp`, `compute_hotp`, and FIPS policy helpers (`compute_totp_fips`, `compute_hotp_fips`, `validate_otp_fips`).
- **`pwgen`** — CSPRNG password and Diceware passphrase generators (`generate_password`, `generate_passphrase`, `GeneratedSecret`, `WORDLIST`).
- **`breach`** — Offline SHA-1 prefix/suffix splitting and bounded HIBP k-anonymity range parser (`check_password_offline`, `parse_hibp_range_response`, `ensure_breach_check_allowed`).
- **`error`** — `SealError` sanitized cryptographic error enum.

## Example

```rust
use vaelguard_core::{Id, KeyBytes};
use vaelguard_seal::{ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope};

let dek = KeyBytes::new([0x42; 32]);
let aad = ContextAad::secret_value(
    Id::now_v7(), Id::now_v7(), Id::now_v7(), Id::now_v7(), Id::now_v7(), 1,
).unwrap();
let sealed = VgEnvelope::seal(&SealConfig::symmetric_default(), KeyMaterial::Symmetric(&dek), &HeaderExt::default(), &aad, b"plaintext").unwrap();
let (_hdr, pt) = VgEnvelope::open(KeyMaterial::Symmetric(&dek), KeyKind::SymmetricKey, &OpenLimits::standard(), &aad, &sealed).unwrap();
assert_eq!(pt.expose(), b"plaintext");
```

## Security & Architecture Invariants

- **Pre-KDF bounds**: `parse_header` and `Vgdb1Header::decode_unverified` validate magic, sizes, KDF parameters, and slot limits before running Argon2id or PBKDF2.
- **Strict `FIPS_MODE` gating**: `VGDB1_FLAG_FIPS_MODE` restricts containers to Suite `2`/`3`, PBKDF2-HMAC-SHA256 (`password_count <= 1`), FIPS OTP parameters, and blocks offline SHA-1 HIBP checks (`ensure_breach_check_allowed`).
- **Not a FIPS-validated module**: Implements FIPS-algorithm policy gating, not CMVP certification.

## Feature Flags & Configuration

- **`fuzzing`** — Exposes internal HIBP parser helper (`parse_hex40_count_line`) for `cargo-fuzz` targets.

No runtime environment variables are read directly by this crate.

## Verification

```sh
cargo test -p vaelguard-seal --locked
cargo clippy -p vaelguard-seal --all-targets --all-features --locked -- -D warnings
cargo doc --no-deps -p vaelguard-seal --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Pure domain types & codecs: [`vaelguard-core`](../core/README.md)
- SQLite `VaultStore` driver: [`vaelguard-store`](../store/README.md) (`sqlite` feature)
- Unified client SDK: [`vaelguard-client`](../client/README.md)
- Fuzz targets (`envelope_decoder`, `local_unlock_slot_codec`, `vgdb1_container_parser`, `otpauth_uri_parser`, `hibp_range_parser`): [`fuzz/README.md`](../../fuzz/README.md)
