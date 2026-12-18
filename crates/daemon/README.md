# vaelkeep-daemon

Single-process split-socket local session daemon (`vaelkeep-daemon`) and `VKDA1` binary IPC SDK for unlocked `.vkdb` caching, idle auto-lock, timed clipboard management, and hardened `AgentExec`.

## Responsibilities & Key Modules

Enforces `#![forbid(unsafe_code)]` explicitly at crate root and through workspace lints.

- **`protocol`** — Bounded `VKDA1` binary IPC framing (`b"VKDA1" || payload_len(u32_le) || opcode(u16_le) || flags(u16_le) || req_id(u64_le) || body`, `12..=262_144` bytes; exact-size `Zeroizing<Vec<u8>>` frames with zero intermediate bare `String`s) and closed `Opcode` registry:
  - Session & DB control: `Ping`, `DiscoverUnlockSlots`, `UnlockDb`, `LockDb`, `LockAll`, `Shutdown`
  - Vault & secret operations: `ListVaults`, `ListSecrets`, `GetSecret`, `RevealSecret`, `PutSecret`, `DeleteSecret`, `ComputeOtp`
  - Clipboard & policies: `ClipboardSet`, `ClipboardClear`, `PolicyList`, `PolicyUpsert`, `PolicyRevoke`, `IssueAgentToken`
  - Agent capability channel: `AgentExec`, `AgentReadMeta`, `AgentReveal`
- **`server`** — `DaemonServer`, `DaemonConfig`, `daemon.lock`, `0600` 32-byte `daemon.token` (`FLAG_DAEMON_TOKEN`), multi-`.vkdb` session keeper, idle auto-lock reaper (`30..=86_400s`, default `900s`), and timed clipboard reaper (`5..=300s`, default `30s`).
- **`client`** — `DaemonClient` async IPC client for both human and agent channels.
- **`exec`** — Hardened `AgentExec` (`vk x`) runner and `vkc_*` policy evaluation (`AgentReadMeta`, `AgentReveal`):
  - Validates absolute command paths and canonicalized symlink targets via `AgentPolicyMatcher::validate_command_path` (rejecting wildcards, relative paths, shells, and interpreters).
  - Calls `cmd.env_clear()` and injects only a pinned safe `PATH`, allowlisted safe vars (`LANG`, `LC_ALL`, `LC_CTYPE`, `TERM`, `TZ`), and explicitly authorized `vk://` bindings.
  - Rejects loader/interpreter/vault env vars (`LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`, `PYTHONPATH`, `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `PSQLRC`, `VAELKEEP_*`, `VK_*`, `__VAELKEEP_*`).
  - Increments `used_count` and writes `vault_audit` before spawning, enforcing `kill_on_drop(true)`, `<= 300s` timeout (`MAX_EXEC_TIMEOUT_SECS`), and `<= 256 KiB - 64B` combined stdout/stderr (`MAX_EXEC_OUTPUT_BYTES`).
- **`error`** — `DaemonError` sanitized error type.

## Transport, Configuration & Env Vars

- **Unix split sockets**: `0700` runtime directory holding `daemon.sock` (`0600`, `daemon.token`-authenticated human sessions) and `agent.sock` (`0660`, `vkc_*` agent capability channel only).
- **Windows Named Pipes**: Local-only `\\.\pipe\vaelkeep-daemon-<hex32>` and `\\.\pipe\vaelkeep-agent-<hex32>` derived deterministically via SHA-256 from the canonical runtime directory path (`human_socket_path`, `agent_socket_path`).
- **`VAELKEEP_RUNTIME_DIR`** — Overrides `default_runtime_dir()` (`$XDG_RUNTIME_DIR/vaelkeep` -> `$XDG_STATE_HOME/vaelkeep/run` -> `<data_local_dir>/vaelkeep/run`; never falls back to `/tmp`).

## Running & Verification

Run the foreground daemon binary (`vaelkeep-daemon`) directly or via `vaelkeep daemon start`:

```sh
cargo run -p vaelkeep-daemon
cargo test -p vaelkeep-daemon --locked
cargo clippy -p vaelkeep-daemon --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelkeep-daemon --locked
```

### Runtime Limits & Invariants

- Concurrent IPC connection cap: `64`; standard IPC I/O timeout: `30s`; `AgentExec` I/O timeout: `310s`.
- All secret-bearing `VKDA1` frames decode directly into `SecretBytes`, `SecretText`, `KeyBytes`, and `YubiKeyResponse`.

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Unified client SDK: [`vaelkeep-client`](../client/README.md)
- Pure domain types & agent policies: [`vaelkeep-core`](../core/README.md)
- `VK01` / `VKDB1` cryptography: [`vaelkeep-seal`](../seal/README.md)
- CLI binary (`vaelkeep daemon`, `vaelkeep exec`/`x`): [`vaelkeep`](../../cli/README.md)
- Fuzz target (`daemon_ipc_frame`): [`fuzz/README.md`](../../fuzz/README.md)
