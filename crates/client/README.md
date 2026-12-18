# vaelkeep-client

Unified Rust client SDK for remote `vaelkeep-server` HTTP APIs, local Mark 2 singleton `VKDB1`/SQLite `.vkdb` databases (`local_sqlite`: exactly one scope and one vault per file), hardware/keyring unlock providers, `age` archives, merging, shell trust, and bidirectional sync.

## Responsibilities & Key Modules

Enforces `#![forbid(unsafe_code)]` via workspace lints and keeps all secret material in `SecretText` / `SecretBytes` / `KeyBytes` / `Zeroizing`.

- **`remote`** — `RemoteClient`: async HTTP client (`reqwest` + `rustls` `ring` provider) speaking `/api/v1/**` with session+CSRF cookies or Bearer `vkk_*` API keys.
- **`local`** — `LocalVaultClient`: standalone Mark 2 singleton `.vkdb` client (`StoreFormat::LocalSqlite`) supporting composite `1..=8` factor unlock, `VkdbContainerMode` (`Vkdb1Default` / `Vkdb1Fips` / `PlainSqlite`), `InitVkdbOptions`, full CRUD (folders/groups, KV tags, custom fields, icons, attachments, passkeys, TOTP/HOTP, agent policies), `VACUUM INTO` backups, and `generate_litestream_config`. In FIPS mode every inner envelope and DEK slot is opened under FIPS `OpenLimits` and fails closed on non-FIPS (XChaCha20-Poly1305) material.
- **`providers`** — Hardware (`YubiKeyProvider`, `YkmanCliProvider`, `Fido2PrfProvider`, `Fido2TokenCliProvider`) and OS keyring (`OsKeyringProvider`, `SystemKeyringProvider`) factor providers plus two-phase slot discovery/unlock (`list_unlock_slot_hints_with_options`, `unlock_with_required_providers_with_options`).
- **`config`** — Non-secret XDG `config.json` (`VaelkeepConfig`, `DbProfile`, `DEFAULT_IDLE_LOCK_SECS = 900`, `MIN_IDLE_LOCK_SECS = 30`, `MAX_IDLE_LOCK_SECS = 86_400`, `DEFAULT_CLIPBOARD_TTL_SECS = 30`, `MIN_CLIPBOARD_TTL_SECS = 5`, `MAX_CLIPBOARD_TTL_SECS = 300`), `0700` dir enforcement (`ensure_secure_dir_0700`), and path helpers (`default_config_path`, `default_vkdb_path`).
- **`archive` & `merge`** — `neotales-age`-encrypted `VKA2` portable vault archives (`export_vault_age`, `import_vault_age`, `AgeExportTarget`, `AgeImportIdentity`, supporting post-quantum ML-KEM-768 + X25519 hybrid keys, classic X25519, SSH keys, and scrypt passphrases; `MAX_ARCHIVE_BYTES`, `MAX_ARCHIVE_ITEMS`) and non-destructive merge (`merge_vkdb_with_options`, `merge_vka2_archive`, `MergeStrategy`, `MergeReport`).
- **`clipboard` & `hibp`** — `TimedClipboard` with HMAC-SHA256 digest verification (all constructors/mode setters normalize to `HmacSha256`; `SystemClipboard`, `InMemoryClipboard`) and offline / strictly opt-in online HIBP k-anonymity password breach checks (`check_password_offline_for_mode`, `check_password_online_hibp_for_mode`).
- **`dotenv` & `shell_trust`** — Bounded byte-cursor `.env` parser (`parse_dotenv_bytes`, `MAX_DOTENV_BYTES`, `MAX_DOTENV_ENTRIES`), `.vaelkeep.toml` discovery (`discover_shell_config`), SHA-256 `shell_trust.json` trust store, `__VAELKEEP_EXPORTED` parser (`<= 16 KiB`, `<= 256` keys), and `validate_shell_env_var` blocklist.
- **`sync` & `vkdb1_io`** — Bidirectional local ↔ remote `sync_vault` with non-destructive conflict copies (`SyncReport`, `SyncConflict`), and `VKDB1` header sniffing (`sniff_container_format`, `read_vkdb1_header_unverified`, `sidecar_lock_path`).
- **`error`** — `ClientError` sanitized client/transport/store error type.

## Security & Architecture Invariants

- **Non-secret config**: `config.json` (`VaelkeepConfig`) stores only database profile aliases, server URLs, and timeout preferences — never passphrases, keys, or unlock secrets.
- **Fail-closed shell trust**: `.vaelkeep.toml` directory configs require explicit SHA-256 pinning in `shell_trust.json` and refuse loader/interpreter/vault variables via `validate_shell_env_var`.
- **Two-phase local unlock**: Slot metadata and hints (`list_unlock_slot_hints_with_options`) are inspected before prompting or deriving keys for the selected slot.

## Feature Flags & Configuration

No Cargo feature flags; all client modules compile unconditionally.

### Environment Variables

- **`VAELKEEP_CONFIG_DIR`** — Overrides XDG config directory for `config.json` and `shell_trust.json` (must be an absolute path).
- **`VAELKEEP_DATA_DIR`** — Overrides XDG data directory for `default.vkdb`.

### XDG & Storage Defaults

- Config path: `default_config_path()` (`config.json`, `0700` parent dir).
- Local vault path: `default_vkdb_path()` (`default.vkdb`).
- Shell trust store: `default_shell_trust_path()` (`shell_trust.json`).

## Verification

```sh
cargo test -p vaelkeep-client --locked
cargo clippy -p vaelkeep-client --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelkeep-client --locked
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Domain types & `VaultStore`: [`vaelkeep-core`](../core/README.md)
- `VK01` / `VKDB1` cryptography: [`vaelkeep-seal`](../seal/README.md)
- SQLite `VaultStore` driver: [`vaelkeep-store`](../store/README.md) (`sqlite` feature)
- Split-socket local daemon: [`vaelkeep-daemon`](../daemon/README.md)
- CLI binary: [`vaelkeep`](../../cli/README.md)
- Native desktop client: [`vaelkeep-desktop`](../../desktop/README.md)
- Fuzz targets (`age_archive_import`, `config_and_hints_parser`, `dotenv_parser`, `shell_config_parser`): [`fuzz/README.md`](../../fuzz/README.md)
