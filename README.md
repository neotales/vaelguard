# vaelsguard

`vaelsguard` is a credential and secrets manager for people, service accounts,
and automation agents. It uses Rust 1.100 (edition 2024) and is licensed under
MIT.

## Components

- [**`vaelsguard-server`**](server/README.md) (`server/`): Loopback Axum HTTP API (`127.0.0.1:8787`)
  with envelope-encrypted vault storage, tenant RBAC, API keys, audit logging,
  and an optional embedded SvelteKit web client (`--features embed-ui`).
- [**`vaelsguard`**](cli/README.md) (`cli/`): Standalone CLI binary (users may symlink or rename
  it to `vguard`, `vg`, or `vgd`). Supports local-first `.vgdb` databases
  (`vg init`, `vg use`, `vg db`, `vg v`, `vg s`/`g`/`ls`/`show`/`rm`,
  nested groups, KV tags, custom fields, encrypted attachments, icons, passkeys,
  Diceware/CSPRNG `vg gen`, TOTP/HOTP `vg otp`, offline HIBP `vg leak`,
  `age` archive `vg exp`/`imp`, and `.vgdb` `vg merge`), a shared split-socket
  daemon (`daemon.sock` + `agent.sock` via `vg daemon start`, `vg u`/`l`),
  scoped `vgc_*` agent policies (`vg pol`, `vg x` `AgentExec`), remote
  `vaelsguard-server` access (`--server`), `vg://` URI resolution,
  `vaelsguard sync`, `VACUUM INTO` backups, and Litestream config generation.
- [**`vaelsguard-daemon`**](crates/daemon/README.md) (`crates/daemon/`): Split-socket local session daemon
  (`daemon.sock` for unlocked human sessions + timed clipboard, `agent.sock`
  for `vgc_*` scoped `AgentExec` without revealing raw secrets to agents).
- [**`web/`**](web/README.md): SvelteKit + Tailwind CSS + shadcn-svelte web client (built
  statically via `VAELSGUARD_UI=static` for embedding in `vaelsguard-server` or
  run via Vite dev/preview).
- [**`vaelsguard-desktop`**](desktop/README.md) (`desktop/`): Standalone native Rust desktop client
  built with Rune.

### Crates & Fuzzing

- **Workspace libraries (`crates/`)**:
  [`vaelsguard-core`](crates/core/README.md) (domain types, secret wrappers, codecs, `VaultStore`),
  [`vaelsguard-seal`](crates/seal/README.md) (`VG01` envelopes, `VGDB1` containers, composite unlock, OTP/pwgen/breach),
  [`vaelsguard-store-sqlite`](crates/store-sqlite/README.md) (SQLite `VaultStore` & RAM-only `VGDB1` pool),
  [`vaelsguard-client`](crates/client/README.md) (remote/local client SDK, providers, `age` archives, merge, sync, shell trust),
  [`vaelsguard-daemon`](crates/daemon/README.md) (split-socket daemon & `VGDA1` IPC).
- **Vendored auth (`auth/`, `publish = false`)**:
  [`neotales-x-auth-core`](auth/core/README.md),
  [`neotales-x-auth`](auth/auth/README.md),
  [`neotales-x-auth-axum`](auth/axum/README.md),
  [`neotales-x-auth-email`](auth/email/README.md),
  [`neotales-x-auth-store-sqlite`](auth/store-sqlite/README.md).
- **Fuzz targets**: [`fuzz/README.md`](fuzz/README.md) (`cargo-fuzz` targets for all untrusted byte parsers).

Typed vault items cover five resource kinds: **Secret** (opaque or KV fields
with version history), **Certificate** (PEM/DER/OpenSSH with `cert_key` links),
**Key** (SSH/TLS/generic), **Login**, and **Note**. Server storage supports
single-DB SQLite (`vaelsguard.sqlite`) or split auth/vault SQLite via
`VAELSGUARD_VAULT_DB`. Local single-user vaults support 1..=8 composite unlock
factors (passphrase, keyfile, keyring, FIDO2 PRF, recovery key) and
Litestream-managed WAL mode (`--litestream`).

## Quick Start (Build, Test, Live Demo)

Zero-dependency TypeScript automation scripts live in `eng/` and run directly
with `pnpm`, `node` (`--experimental-strip-types`), or `bun`. Pass `--offline`
(or set `VAELSGUARD_OFFLINE=1`) for air-gapped Cargo builds and tests.

```sh
# Build web static bundle, Rust workspace, embed-ui server, CLI, and Rune desktop
pnpm run build
pnpm run build:offline

# Run full verification (cargo fmt, web check/lint/build, clippy, rustdoc, tests, desktop)
pnpm run test
pnpm run test:offline

# Start an interactive local demo server + seeded vaults/items + local .vgdb / daemon / AgentExec showcase
pnpm run demo
pnpm run demo:offline
pnpm run demo:reset

# Run automated end-to-end smoke check (verifies server/UI/CLI, local .vgdb, daemon, age, AgentExec, cleans .demo/)
pnpm run demo:smoke

# Build and test everything
pnpm run all
```

You can also invoke the scripts directly without `pnpm`:

```sh
node --experimental-strip-types eng/build.ts --offline
bun eng/test.ts --offline
bun eng/demo.ts --offline --split-db
```

## Cross-Compilation & Release Matrix

Local cross-compilation runs via [`eng/cross.ts`](eng/cross.ts) into local
`target/<triple>/<profile>/` and `desktop/target/<triple>/<profile>/`
directories (never `/mnt/stash`):

```sh
# Inspect installed rustup targets and cross-linkers for all 6 platforms
pnpm run cross:check

# Cross-compile CLI and Rune desktop for Linux arm64 and Windows amd64, collecting binaries + SHA256SUMS.txt
pnpm run cross -- --target linux-arm64,windows-amd64 --only cli,gui --out-dir dist
```

Supported targets: `linux-amd64` (`x86_64-unknown-linux-gnu`), `linux-arm64`
(`aarch64-unknown-linux-gnu`), `windows-amd64` (`x86_64-pc-windows-msvc`, or
`x86_64-pc-windows-gnu` with `--windows-gnu`), `windows-arm64`
(`aarch64-pc-windows-msvc`), `macos-amd64` (`x86_64-apple-darwin`), and
`macos-arm64` (`aarch64-apple-darwin`). Cross-compiling Windows MSVC from
Linux/macOS uses `cargo-xwin`; Linux `arm64` uses `cargo-zigbuild` or
`aarch64-linux-gnu-gcc`; macOS from Linux requires an Apple SDK (`SDKROOT` or
`OSX_SDK`, needed for Metal/AppKit/Apple frameworks) with `osxcross` or
`cargo-zigbuild`.

CI builds native release archives (`.tar.gz` on Linux/macOS, `.zip` on Windows)
plus `SHA256SUMS.txt` across all 6 targets in
[`.github/workflows/release-artifacts.yml`](.github/workflows/release-artifacts.yml),
including `vaelsguard-server --features embed-ui` on Linux and the static web UI
bundle.

## Server Bootstrap & Configuration

- **`VAELSGUARD_ADMIN_EMAIL` / `VAELSGUARD_ADMIN_PASSWORD`**: Required on first
  run before any user exists in `vaelsguard.sqlite` to bootstrap the initial
  administrator.
- **`VAELSGUARD_AUTH_KEY`**: Optional 64-hex 32-byte digest key (otherwise the
  server creates `auth.key` beside `vaelsguard.sqlite`).
- **`VAELSGUARD_VAULT_DB`**: Optional path to a separate SQLite database for
  `vault_*` tables (split-DB mode).
- **`VAELSGUARD_VAULT_KEK`**: Optional 64-hex 32-byte server KEK at startup
  (otherwise the server boots locked until unlocked via `/api/v1/system/unlock`
  or `vaelsguard server unlock`).
- **`VAELSGUARD_LITESTREAM`**: Set to `1` or `true` to enable Litestream-managed
  WAL mode on the server database.
- **`VAELSGUARD_VITE_DEV_ORIGIN`**: Set to `1` or `true` to allow Vite loopback
  dev origins (`5173`).

## What this is not

- Not a FIPS-validated module.
- Not a post-quantum-secure vault.
- Not a drop-in client for Bitwarden, 1Password, KeePass, HashiCorp Vault,
  OpenBao, Azure Key Vault, Dashlane, Proton Pass, Infisical, or Vaultwarden.

See [SECURITY.md](SECURITY.md) for security policy and reporting guidelines.
