# vaelguard (CLI)

Standalone command-line binary (`vaelguard`, which users may symlink or rename to `vguard`, `vg`, or `vgd`) for local-first `.vgdb` vaults, the split-socket local daemon, and remote `vaelguard-server` instances.

## Responsibilities & Key Commands

Enforces `#![forbid(unsafe_code)]` explicitly in `src/lib.rs` and `src/main.rs`. The CLI never opens the server SQLite database directly.

- **Local `.vgdb` & Vault Context** — `init`, `use`, `db` (`ls`, `add`, `use`, `rm`, `backup`, `merge`, `seal`), `vault` (`v`: `list`/`ls`, `create`/`add`, `use`, `delete`/`rm`), `local` (`init`, `list-slots`, `revoke-slot`, `backup`, `litestream-config`), `add-slot`.
- **Secrets & Typed Resources** — Succinct `ls`, `show`, `get`, `set`, `rm`, `group`, `tag`, `field`, `files`, `icon`, `passkey`, plus explicit `secret` (`list`, `get`, `set`, `reveal`, `versions`, `delete`), `cert`, `key`, `login`, `note`, and `resolve` (`vg://vault/kind/path[#field]`).
- **Generators, OTP, Breach & Sync** — `gen` (CSPRNG passwords & Diceware passphrases), `otp` (TOTP/HOTP), `leak` (offline SHA-1 / opt-in HIBP), `export`/`import` (`neotales-age` `VGA1` archives supporting post-quantum `age1pq1...` / `AGE-SECRET-KEY-PQ-1...`, classic `age1...` / `AGE-SECRET-KEY-1...`, SSH keys, and scrypt passphrases), `merge`, and `sync` (local ↔ remote).
- **Daemon & Agent Policies** — `daemon` (`dmn`/`agent`: `start`, `stop`, `status`, `clip-clear`), `unlock`, `lock`, `policy` (`ls`, `add`, `rm`), `token` (`issue`, `ls`, `revoke`).
- **Process, Script & Shell Injection** —
  - `exec` (`x`, `run`) injects resolved `vg://` bindings or `.env` files into a child process, or routes via `agent.sock` `AgentExec` when `--token-env` supplies a `vgc_*` agent bearer token (`--timeout 1..=300`).
  - `inject` renders `{{ vg://... }}` placeholders in script or config templates to stdout or atomically to a `0600` / `0700` file with overwrite protection (`--force`).
  - `shell` (`sh`: `hook`, `export`, `trust`, `untrust`, `status`, `completion`) provides directory-scoped `.vaelguard.toml` env injection and completions across 7 shells (`bash`, `sh`, `zsh`, `fish`, `nushell`/`nu`, `pwsh`, `powershell`).
- **Remote Server** — `server` (`health`, `status`, `unlock`, `lock`, `login`), `api-key` (`list`, `create`, `revoke`), `role` (`list`, `members`, `assign`, `revoke`).
- **Library Exports (`src/lib.rs`)** — Exposes `cli`, `error`, `fs_safe`, `inject`, and `key_import` so `cargo-fuzz` targets test untrusted byte parsers directly.

## Global Flags & Environment Variables

- `--server <URL>` / **`VAELGUARD_SERVER`** — Remote `vaelguard-server` base URL.
- `--api-key` / `--api-key-file` / **`VAELGUARD_API_KEY`** — Remote API key (read directly into `Zeroizing`).
- `--local-db <PATH>` / **`VAELGUARD_LOCAL_DB`** — Local `.vgdb` path.
- `-V, --vault <SLUG_OR_ID>` / **`VAELGUARD_VAULT`** — Target vault slug or UUID.
- `--socket-dir <DIR>` / **`VAELGUARD_RUNTIME_DIR`** — Daemon runtime socket directory (`daemon.sock` / `agent.sock`).
- `--fips` / **`VAELGUARD_FIPS`** — Enforce strict FIPS-approved cryptography (`VGDB1` Suite 2/3, PBKDF2, SHA-256, AES-256-GCM, ES256).
- **Unlock & Output Flags** — `--password-env`, `--password-stdin`, `--unlock-password-env`, `--unlock-password-stdin`, `--keyfile`, `--keyring-key-env`, `--fido2-prf-env`, `--recovery-key-env`, `--slot-id`, `--litestream`, `--json`.

## Usage Examples

```sh
cargo run -p vaelguard -- --help
vaelguard init
vaelguard exec -e DB_PASS=vg://default/secrets/db/password -- env
vaelguard shell hook bash
```

## Verification

```sh
cargo test -p vaelguard --locked
cargo clippy -p vaelguard --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelguard --locked
```

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain model & `vg://` URIs: [`vaelguard-core`](../crates/core/README.md)
- Unified client SDK: [`vaelguard-client`](../crates/client/README.md)
- Split-socket local daemon: [`vaelguard-daemon`](../crates/daemon/README.md)
- Remote server binary: [`vaelguard-server`](../server/README.md)
- Fuzz targets (`key_import_parsers`, `dotenv_parser`, `shell_config_parser`, `agent_proxy_and_inject_parser`): [`fuzz/README.md`](../fuzz/README.md)
