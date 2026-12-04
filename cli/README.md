# vaelsguard (CLI)

Standalone command-line binary (`vaelsguard`, which users may symlink or rename to `vguard`, `vg`, or `vgd`) for local-first `.vgdb` vaults, the split-socket local daemon, and remote `vaelsguard-server` instances.

## Responsibilities & Key Commands

Enforces `#![forbid(unsafe_code)]` explicitly in `src/lib.rs` and `src/main.rs`. The CLI never opens the server SQLite database directly.

- **Local `.vgdb` & Vault Context** — `init`, `use`, `db` (`ls`, `add`, `use`, `rm`, `backup`, `merge`, `seal`), `vault` (`v`: `list`/`ls`, `create`/`add`, `use`, `delete`/`rm`), `local` (`init`, `list-slots`, `revoke-slot`, `backup`, `litestream-config`), `add-slot`.
- **Secrets & Typed Resources** — Succinct `ls`, `show`, `get`, `set`, `rm`, `group`, `tag`, `field`, `files`, `icon`, `passkey`, plus explicit `secret` (`list`, `get`, `set`, `reveal`, `versions`, `delete`), `cert`, `key`, `login`, `note`, and `resolve` (`vg://vault/kind/path[#field]`).
- **Generators, OTP, Breach & Sync** — `gen` (CSPRNG passwords & Diceware passphrases), `otp` (TOTP/HOTP), `leak` (offline SHA-1 / opt-in HIBP), `export`/`import` (`age` `VGA1` archives), `merge`, and `sync` (local ↔ remote).
- **Daemon & Agent Policies** — `daemon` (`dmn`/`agent`: `start`, `stop`, `status`, `clip-clear`), `unlock`, `lock`, `policy` (`ls`, `add`, `rm`), `token` (`issue`, `ls`, `revoke`).
- **Process & Shell Injection** —
  - `exec` (`x`, `run`) injects resolved `vg://` bindings or `.env` files into a child process, or routes via `agent.sock` `AgentExec` when `--token-env` supplies a `vgc_*` agent bearer token (`--timeout 1..=300`).
  - `shell` (`sh`: `hook`, `export`, `trust`, `untrust`, `status`, `completion`) provides directory-scoped `.vaelsguard.toml` env injection and completions across 7 shells (`bash`, `sh`, `zsh`, `fish`, `nushell`/`nu`, `pwsh`, `powershell`).
- **Remote Server** — `server` (`health`, `status`, `unlock`, `lock`, `login`), `api-key` (`list`, `create`, `revoke`), `role` (`list`, `members`, `assign`, `revoke`).
- **Library Exports (`src/lib.rs`)** — Exposes `cli`, `error`, `fs_safe`, and `key_import` so `cargo-fuzz` targets test untrusted byte parsers directly.

## Global Flags & Environment Variables

- `--server <URL>` / **`VAELSGUARD_SERVER`** — Remote `vaelsguard-server` base URL.
- `--api-key` / `--api-key-file` / **`VAELSGUARD_API_KEY`** — Remote API key (read directly into `Zeroizing`).
- `--local-db <PATH>` / **`VAELSGUARD_LOCAL_DB`** — Local `.vgdb` path.
- `-V, --vault <SLUG_OR_ID>` / **`VAELSGUARD_VAULT`** — Target vault slug or UUID.
- `--socket-dir <DIR>` / **`VAELSGUARD_RUNTIME_DIR`** — Daemon runtime socket directory (`daemon.sock` / `agent.sock`).
- `--fips` / **`VAELSGUARD_FIPS`** — Enforce strict FIPS-approved cryptography (`VGDB1` Suite 2/3, PBKDF2, SHA-256, AES-256-GCM, ES256).
- **Unlock & Output Flags** — `--password-env`, `--password-stdin`, `--unlock-password-env`, `--unlock-password-stdin`, `--keyfile`, `--keyring-key-env`, `--fido2-prf-env`, `--recovery-key-env`, `--slot-id`, `--litestream`, `--json`.

## Usage Examples

```sh
cargo run -p vaelsguard -- --help
vaelsguard init
vaelsguard exec -e DB_PASS=vg://default/secrets/db/password -- env
vaelsguard shell hook bash
```

## Verification

```sh
cargo test -p vaelsguard --locked
cargo clippy -p vaelsguard --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelsguard --locked
```

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain model & `vg://` URIs: [`vaelsguard-core`](../crates/core/README.md)
- Unified client SDK: [`vaelsguard-client`](../crates/client/README.md)
- Split-socket local daemon: [`vaelsguard-daemon`](../crates/daemon/README.md)
- Remote server binary: [`vaelsguard-server`](../server/README.md)
- Fuzz targets (`key_import_parsers`, `dotenv_parser`, `shell_config_parser`): [`fuzz/README.md`](../fuzz/README.md)
