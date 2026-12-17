# vaelguard-desktop

Standalone native Rust themeable desktop client (`vaelguard-desktop`) powered by Rune (`anomalyco/rune`).

## Responsibilities & Key Modules

`desktop/` defines its own `[workspace]` in `desktop/Cargo.toml` (isolated from the root Cargo workspace so Rune git dependencies and `[patch.crates-io]` stay self-contained) and enforces `#![forbid(unsafe_code)]`.

- **Binary (`src/main.rs`)** — Starts `rune::App::new(vaelguard_desktop::app_spec()).exclude_from_capture(true).run()` so OS window capture protection is enabled by default.
- **`backend`** — `DesktopBackend`: unified async controller bridging Rune UI state to [`vaelguard-client`](../crates/client/README.md) (`LocalVaultClient`, `RemoteClient`, `sync_vault`) and [`vaelguard-daemon`](../crates/daemon/README.md) (`DaemonClient`), supporting `BackendMode::{Local, Remote}`, `VaultSummary`, `ContainerProbe`, `RevealedSecret`, `RevealedSecretField`, `RevealedCustomField`, `classify_expiry`, `generate_ssh_key_body`, and `generate_passkey_body`.
- **`theme`** — Token-driven OKLCH theme engine (`ThemePreset::{Dark, Light, HighContrast}` for **Vaelguard Dark**, **Vaelguard Light**, and **High Contrast**), `DesktopTheme`, `ThemeState`, `OklchSpec`, `preset_theme_json`, and bounded custom JSON theme loading (`load_theme_json`, `MAX_THEME_JSON_BYTES`).
- **`state`** — `DesktopApp` and `RightPaneView`: shared Rune application state (entry editor drafts, modal/dropdown state, domain caches).
- **`ui`** — `app_spec` and `view` implementing the 3-pane native Rune desktop UI. The sidebar is a file explorer whose root is the active vault name (root entries only). Remote vaults switch from the header selector; create, rename, and delete live in the Vaults pane. Group actions, Certs and Keys, and Tree / Flat K/V sit in compact menus. Masked secret reveal/copy uses a timed clipboard auto-clear.
- **`ui/controls.rs`** — Reusable 28-point tactile Kit buttons, inset fields, gold focus rings, and flat navigation rows with selection rails.

## Search and KeePass transfer

Tree view lists the selected directory: the vault root, or one group. Flat K/V and search match the whole vault, including subgroups. The list header shows `{vault}` or `{vault} / {group}` , and `Search results across {vault}` while a query is active.

`Ctrl/Cmd+K` or `Ctrl/Cmd+F` focuses search. Text, kind, health (30-day expiry,
expired, revoked), group, and tag facets compose in memory. Sort by name, update
time, expiry, or kind; the count always shows matches versus the vault total.
Search includes title, path, summary, tags, and available public key/certificate
metadata. Encrypted login usernames and URLs are deliberately not decrypted to
build a search index.

**Tools → Import / Export** includes KeePass `.kdbx` transfer with a secure
passphrase and optional keyfile. Direct local unlock is required; FIPS sessions
and connected shared daemons are refused before any KDF or transfer I/O.
Imports add current entries and attachments without replacing existing entries.
History is not imported; exports include current entries only, not prior versions.
Secrets, logins, and notes are supported. Unrepresentable fields (including
unsupported OTP data), disabled entries, and duplicate export titles in a group
are rejected rather than silently omitted. Use native backup for full fidelity,
keys, certificates, and passkeys.

Exports require a **new filename** in a private, user-owned directory and use
atomic no-replace publication. An existing source file, keyfile, or export cannot
be overwritten. Passphrase edits are wiped on every attempted transfer.

## Security & Architecture Invariants

- **Zero bare `String` secrets**: Decrypted payloads, passphrases, OTP codes, generated secrets, passkey private keys, `vgc_*` tokens, and API keys stay inside `SecretText`, `SecretBytes`, and `KeyBytes` with redacted `Debug`.
- **Rune UI hygiene**: Secret inputs use `TextInput::secure`, clipboard writes use `Tx::copy_secret` with `SecretCopy`, `view()` avoids per-frame `String` allocations on secret values, and `lock()` / pane switches / `Drop` wipe transient secret state.
- **Capture exclusion**: Window capture exclusion (`exclude_from_capture(true)`) is enabled at startup.
- **No `unsafe`**: Enforced via `#![forbid(unsafe_code)]` and `[lints.rust]`.

## Configuration & Cross-Compilation

- Reads XDG and daemon settings through `vaelguard-client` (`VAELGUARD_CONFIG_DIR`, `VAELGUARD_DATA_DIR`, `VAELGUARD_RUNTIME_DIR`).
- Cross-compilation across Linux, Windows, and macOS (`SDKROOT` / `OSX_SDK` on Linux) is driven by `eng/cross.vts`; use `vjs cross` or `vjs cross:check`.

## Running & Verification

Because `desktop/` is a standalone Cargo workspace, pass `--manifest-path desktop/Cargo.toml`:

```sh
cargo run --manifest-path desktop/Cargo.toml
cargo test --manifest-path desktop/Cargo.toml --locked
cargo clippy --manifest-path desktop/Cargo.toml --all-targets --locked -- -D warnings
cargo doc --no-deps --manifest-path desktop/Cargo.toml --locked
cargo fmt --manifest-path desktop/Cargo.toml -- --check
```

On memory-constrained hosts, set `CARGO_BUILD_JOBS=1`, a desktop-local
`CARGO_TARGET_DIR`, and `RUST_TEST_THREADS=1`. The headless UI test saves synthetic,
masked fixtures to `/home/dev/work/tmp/vaelguard/desktop-screenshots/` at
1360×860 (dark/light) and 980×700 (dark).

### Theme Presets

Built-in presets are defined in `ThemePreset`:
- `Vaelguard Dark` — forged obsidian surfaces and molten gold controls.
- `Vaelguard Light` — alabaster/stone surfaces and bronze-gold controls.
- `High Contrast` — black/white foundations, gold focus, and heavier control edges.

Custom themes load via `load_theme_json` (`MAX_THEME_JSON_BYTES`).

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain types & secret wrappers: [`vaelguard-core`](../crates/core/README.md)
- Unified client SDK: [`vaelguard-client`](../crates/client/README.md)
- Split-socket local daemon: [`vaelguard-daemon`](../crates/daemon/README.md)
- Remote server & web client: [`vaelguard-server`](../server/README.md), [`web/README.md`](../web/README.md)
