# vaelguard

`vaelguard` is a credential and secrets manager for people, service accounts,
and automation agents. It uses Rust 1.100 (edition 2024) and is licensed under
MIT.

## Components

- [**`vaelguard-server`**](server/README.md) (`server/`): Production Laravel Rust + Axum API server
  (default loopback `127.0.0.1:8787`, configurable bind + native `rustls` TLS)
  with multi-provider storage (shared or split auth/vault DB modes),
  envelope-encrypted vault storage, tenant RBAC, API keys, TOTP MFA, pure-Rust
   Ed25519 passkeys and passkey management (`DELETE /api/v1/passkeys/{credential_id}`),
   atomic KEK rotation across vault slots, PKI, SSH, KDBX, and wrapped responses,
   idle auto-lock, M-of-N GF(256) Shamir
  quorum unlock, GCRA rate limiting, trusted reverse-proxy CIDRs, W3C OTel audit
  correlation, cryptographic audit hash-chain verification, scoped `vgc_*` agent
  policies/tokens, SSRF-hardened agent credential-injection HTTP proxy, `vg://`
  external secret backends (including the standalone `neotales-vaults` adapter),
  and an optional embedded SvelteKit web client (`--features embed-ui`).
  Supports standalone + Vaelspire API dual auth, unified named access policies
  across native and remote stores, and cross-vault/remote metadata search.
  KeePass `.kdbx` mounts support disk/DB/object storage and import/export;
  X.509 PKI + OpenSSH CA and JIT DB/Cloud/VM access are policy-gated
  (see [JIT provider limits](crates/jit/README.md)).
- [**`vaelguard`**](cli/README.md) (`cli/`): Standalone CLI binary (users may symlink or rename
  it to `vguard`, `vg`, or `vgd`). Supports local-first `.vgdb` databases
  (`vg init`, `vg use`, `vg db`, `vg v`, `vg s`/`g`/`ls`/`show`/`rm`,
  nested groups, KV tags, custom fields, encrypted attachments, icons, passkeys,
  Diceware/CSPRNG `vg gen`, TOTP/HOTP `vg otp`, offline HIBP `vg leak`,
   `age` archive `vg exp`/`imp`, and `.vgdb` `vg merge`), Vault-style single-use
   response wrapping (`POST /api/v1/wrap`/`unwrap`, `vg wrap`/`unwrap`), a shared split-socket
  daemon (`daemon.sock` + `agent.sock` via `vg daemon start`, `vg u`/`l`),
  scoped `vgc_*` agent policies (`vg pol`, `vg x` `AgentExec`), script/template
  secret injection (`vaelguard inject` with `{{ vg://... }}`), remote
  `vaelguard-server` access (`--server`), `vg://` URI resolution,
  `vaelguard sync`, `VACUUM INTO` backups, and Litestream config generation.
- [**`vaelguard-daemon`**](crates/daemon/README.md) (`crates/daemon/`): Split-socket local session daemon
  (`daemon.sock` for unlocked human sessions + timed clipboard, `agent.sock`
  for `vgc_*` scoped `AgentExec` without revealing raw secrets to agents).
- [**`web/`**](web/README.md): SvelteKit + Tailwind CSS + shadcn-svelte web client (built
  statically via `VAELGUARD_UI=static` for embedding in `vaelguard-server` or
  run via Vite dev/preview).
- [**`vaelguard-desktop`**](desktop/README.md) (`desktop/`): Standalone native Rust desktop client
  built with Rune.

### Crates & Fuzzing

All Rust migration definitions, portable schemas, and dialect triggers live in
[`vaelguard-migrations`](crates/migrations/README.md). Stores and the server retain
compatibility re-exports; only migration execution needs dialect driver features.

- **Workspace libraries (`crates/`)**:
  [`vaelguard-core`](crates/core/README.md) (domain types, secret wrappers, codecs, `VaultStore`),
  [`vaelguard-migrations`](crates/migrations/README.md) (single owner of schemas, migrations, and triggers),
  [`vaelguard-access`](crates/access/README.md) (unified named access policies for native and remote stores),
  [`vaelguard-import-kdbx`](crates/import-kdbx/README.md) (bounded KeePass `.kdbx` import/edit/export),
  [`vaelguard-remote`](crates/remote/README.md) (policy-gated provider adapters and KDBX disk/DB/object integration),
  [`vaelguard-pki`](crates/pki/README.md) (X.509 PKI and OpenSSH CA issuance/revocation),
  [`vaelguard-jit`](crates/jit/README.md) (JIT DB/Cloud/VM drivers with explicit provider limits),
  [`vaelguard-seal`](crates/seal/README.md) (`VG01` envelopes, `VGDB1` containers, composite unlock, OTP/pwgen/breach),
  [`vaelguard-store`](crates/store/README.md) (shared `VaultStore` engine, feature-gated SQLite & PostgreSQL drivers, and RAM-only `VGDB1` pool),
  [`vaelguard-client`](crates/client/README.md) (remote/local client SDK, providers, `age` archives, merge, sync, shell trust),
  [`vaelguard-daemon`](crates/daemon/README.md) (split-socket daemon & `VGDA1` IPC).
- **Published auth & platform crates**: Uses published `vaelx-auth*`, `vaelx-laravel-*`,
  `vaelx-audit*`, `neotales-dbapi*`, `neotales-config`, `neotales-notification-sinks`,
  `neotales-age`, and `neotales-vaults` crates on top of `laravel-rust`
  (zero `sqlx`, zero OpenSSL; pure-Rust `rustls` `ring` TLS across server, client, and CLI).
- **Fuzz targets**: [`fuzz/README.md`](fuzz/README.md) (`cargo-fuzz` targets for all untrusted byte parsers).

Typed vault items cover five resource kinds: **Secret** (opaque or KV fields
with version history), **Certificate** (PEM/DER/OpenSSH with `cert_key` links),
**Key** (SSH/TLS/generic), **Login**, and **Note**. Database dialects cover
**SQLite, PostgreSQL, MySQL, MariaDB, MSSQL, libSQL/Turso, and Cloudflare D1**.
SQLite (the default), PostgreSQL, MySQL, and MSSQL support shared auth/vault
storage; any of these auth providers can use a separate PostgreSQL, MySQL,
MariaDB, MSSQL, or libSQL vault. MariaDB auth uses `mysql://` until a dedicated
auth store is published; libSQL auth is not yet available. D1 schema support
is present, but native server startup fails closed: D1 requires a Workers
`wasm32` runtime and cannot provide interactive server pool transactions.
Schemas and migrations are 100% pure Rust and DB-agnostic, rendered to each
dialect by Rust blueprints and tracked by dialect-native migration backends
(no SQL migration files). SQLite/PostgreSQL retain additional database triggers.
DBAPI/migration 0.1.2, notification sinks 0.1.0, vaults 0.1.1, and
auth/audit/Laravel-DBAPI 0.1.0 are the current
baseline; [schema compatibility](server/SCHEMA.md) documents upstream
bootstrap plans, frozen ledger SQL, remaining vault renderer requirements, and
transitive advisory status. Application TLS selects ring, but upstream rustls
feature unification still brings aws-lc into the dependency graph.
Local single-user vaults support 1..=8
composite unlock factors (passphrase, keyfile, keyring, FIDO2 PRF, recovery key)
and Litestream-managed WAL mode (`--litestream`).

## Quick Start (Build, Test, Live Demo)

Zero-dependency engineering scripts live in `eng/` and run with VaelJS
`v0.0.0-alpha.15`; no root `node_modules` installation is needed. The root
`vael.jsonc` manifest defines the project tasks. Pass `VAELGUARD_OFFLINE=1`
for offline Cargo builds and tests.

```sh
# Build web static bundle, Rust workspace, embed-ui server, CLI, and Rune desktop
vjs build
vjs build:offline

# Run full verification (cargo fmt, web check/lint/build/unit tests, clippy, rustdoc, tests, desktop)
vjs verify
vjs verify:offline

# Start an interactive local demo server + seeded vaults/items + local .vgdb / daemon / AgentExec showcase
vjs demo
vjs demo:offline
vjs demo:reset

# Run automated end-to-end smoke check (verifies server/UI/CLI, local .vgdb, daemon, age, AgentExec, cleans .demo/)
vjs demo:smoke

# List tasks, run the VaelJS helper tests, or build and test
vjs tasks
vjs eng:test
vjs all
```

Scripts can also be invoked directly. VaelJS accepts `KEY=VALUE` environment
assignments before the `.vts` entrypoint; `*_ARGS` variables accept
space-delimited script arguments:

```sh
VAELGUARD_OFFLINE=1 vjs eng/build.vts
VAELGUARD_TEST_ARGS="--skip-desktop" vjs eng/test.vts
VAELGUARD_DEMO_ARGS="--offline --split-db" vjs eng/demo.vts
VAELGUARD_SERVER_ARGS="up --build" vjs eng/server.vts
```

## Cross-Compilation & Release Matrix

Local cross-compilation runs via [`eng/cross.vts`](eng/cross.vts) into local
`target/<triple>/<profile>/` and `desktop/target/<triple>/<profile>/`
directories (never `/mnt/stash`):

```sh
# Inspect installed rustup targets and cross-linkers for all 6 platforms
vjs cross:check

# Cross-compile CLI and Rune desktop for Linux arm64 and Windows amd64, collecting binaries + SHA256SUMS.txt
VAELGUARD_CROSS_ARGS="--target linux-arm64,windows-amd64 --only cli,gui --out-dir dist" vjs cross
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
including `vaelguard-server --features embed-ui` on Linux and the static web UI
bundle.

## Server Bootstrap & Configuration

- **`VAELGUARD_CONFIG`**: Optional TOML configuration file loaded via
  `neotales-config` (bind address, native `rustls` TLS, `trusted_proxies`,
  `rate_limits`, `alerts.webhooks`, `logging`, `auto_lock_secs`, `backends`,
  and `agent_proxy`).
- **`VAELGUARD_LISTEN`**: Optional bind address override (defaults to
  `127.0.0.1:8787`).
- **`VAELGUARD_DATABASE_URL`**: Optional auth/shared database URL:
  `postgres://` (`postgresql://`), `mysql://`, or `mssql://` (`sqlserver://`).
  Omit for SQLite.
- **`VAELGUARD_VAULT_DATABASE_URL`**: Optional split vault URL, independent of
  auth provider: PostgreSQL, MySQL, `mariadb://`, MSSQL, or `libsql://`
  (`https://`, numeric-loopback `http://`). Takes precedence over
  `VAELGUARD_VAULT_DB` with SQLite auth. `d1://<BINDING>` is validated then
  rejected with the Workers-runtime requirement.
- **`VAELGUARD_ADMIN_EMAIL` / `VAELGUARD_ADMIN_PASSWORD`**: Required on first
  run before any user exists to bootstrap the initial administrator.
- **`VAELGUARD_AUTH_KEY`**: Optional 64-hex 32-byte digest key (otherwise the
  server creates `auth.key` beside `vaelguard.sqlite`).
- **`VAELGUARD_VAULT_DB`**: Optional path to a separate SQLite database for
  `vault_*` tables (split-DB mode).
- **`VAELGUARD_VAULT_KEK`**: Optional 64-hex 32-byte server KEK at startup
  (otherwise the server boots locked until unlocked via `/api/v1/system/unlock`,
  quorum unlock `/api/v1/system/quorum/share`, or `vaelguard server unlock`).
- **`VAELGUARD_AUTO_LOCK_SECS`**: Optional idle auto-lock timeout in seconds.
- **`VAELGUARD_LITESTREAM`**: Set to `1` or `true` to enable Litestream-managed
  WAL mode on the server database.
- **`VAELGUARD_VITE_DEV_ORIGIN`**: Set to `1` or `true` to allow Vite loopback
  dev origins (`5173`).

## What this is not

- Not a FIPS-validated module.
- Not a post-quantum-secure vault.
- Not a drop-in client for Bitwarden, 1Password, KeePass, HashiCorp Vault,
  OpenBao, Azure Key Vault, Dashlane, Proton Pass, Infisical, or Vaultwarden.

See [SECURITY.md](SECURITY.md) for security policy and reporting guidelines.
