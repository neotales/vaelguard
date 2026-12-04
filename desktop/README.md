# vaelsguard-desktop

Standalone native Rust themeable desktop client (`vaelsguard-desktop`) powered by Rune (`anomalyco/rune`).

## Responsibilities & Key Modules

`desktop/` defines its own `[workspace]` in `desktop/Cargo.toml` (isolated from the root Cargo workspace so Rune git dependencies and `[patch.crates-io]` stay self-contained) and enforces `#![forbid(unsafe_code)]`.

- **Binary (`src/main.rs`)** — Starts `rune::App::new(vaelsguard_desktop::app_spec()).exclude_from_capture(true).run()` so OS window capture protection is enabled by default.
- **`backend`** — `DesktopBackend`: unified async controller bridging Rune UI state to [`vaelsguard-client`](../crates/client/README.md) (`LocalVaultClient`, `RemoteClient`, `sync_vault`) and [`vaelsguard-daemon`](../crates/daemon/README.md) (`DaemonClient`), supporting `BackendMode::{Local, Remote}`, `VaultSummary`, `ContainerProbe`, `RevealedSecret`, `RevealedPayload`, `classify_expiry`, `generate_ssh_key_body`, and `generate_passkey_body`.
- **`theme`** — Token-driven OKLCH theme engine (`ThemePreset::{Dark, Light, HighContrast}` for **Vaelsguard Dark**, **Vaelsguard Light**, and **High Contrast**), `DesktopTheme`, `ThemeState`, `OklchSpec`, `preset_theme_json`, and bounded custom JSON theme loading (`load_theme_json`, `MAX_THEME_JSON_BYTES`).
- **`ui`** — `DesktopApp`, `RightPaneView`, `app_spec`, and `view` implementing the 3-pane native Rune desktop UI, masked secret reveal/copy with timed clipboard auto-clear, and composite multi-factor unlock forms.

## Security & Architecture Invariants

- **Zero bare `String` secrets**: Decrypted payloads, passphrases, OTP codes, generated secrets, passkey private keys, `vgc_*` tokens, and API keys stay inside `SecretText`, `SecretBytes`, and `KeyBytes` with redacted `Debug`.
- **Rune UI hygiene**: Secret inputs use `TextInput::secure`, clipboard writes use `Tx::copy_secret` with `SecretCopy`, `view()` avoids per-frame `String` allocations on secret values, and `lock()` / pane switches / `Drop` wipe transient secret state.
- **Capture exclusion**: Window capture exclusion (`exclude_from_capture(true)`) is enabled at startup.
- **No `unsafe`**: Enforced via `#![forbid(unsafe_code)]` and `[lints.rust]`.

## Configuration & Cross-Compilation

- Reads XDG and daemon settings through `vaelsguard-client` (`VAELSGUARD_CONFIG_DIR`, `VAELSGUARD_DATA_DIR`, `VAELSGUARD_RUNTIME_DIR`).
- Cross-compilation across Linux, Windows, and macOS (`SDKROOT` / `OSX_SDK` on Linux) is driven by `eng/cross.ts`.

## Running & Verification

Because `desktop/` is a standalone Cargo workspace, pass `--manifest-path desktop/Cargo.toml`:

```sh
cargo run --manifest-path desktop/Cargo.toml
cargo test --manifest-path desktop/Cargo.toml --locked
cargo clippy --manifest-path desktop/Cargo.toml --all-targets --locked -- -D warnings
cargo doc --no-deps --manifest-path desktop/Cargo.toml --locked
cargo fmt --manifest-path desktop/Cargo.toml -- --check
```

### Theme Presets

Built-in presets are defined in `ThemePreset`:
- `Vaelsguard Dark` (`ThemePreset::Dark`)
- `Vaelsguard Light` (`ThemePreset::Light`)
- `High Contrast` (`ThemePreset::HighContrast`)

Custom themes load via `load_theme_json` (`MAX_THEME_JSON_BYTES`).

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain types & secret wrappers: [`vaelsguard-core`](../crates/core/README.md)
- Unified client SDK: [`vaelsguard-client`](../crates/client/README.md)
- Split-socket local daemon: [`vaelsguard-daemon`](../crates/daemon/README.md)
- Remote server & web client: [`vaelsguard-server`](../server/README.md), [`web/README.md`](../web/README.md)
