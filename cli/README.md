# vaelkeep (CLI)

Standalone command-line binary (`vaelkeep`, which users may symlink or rename to `vkeep`, `vk`, or `vkd`) for local-first `.vkdb` vaults, the split-socket local daemon, and remote `vaelkeep-server` instances.

## Responsibilities & Key Commands

Enforces `#![forbid(unsafe_code)]` explicitly in `src/lib.rs` and `src/main.rs`. The CLI never opens the server SQLite database directly.

- **Local `.vkdb` & Vault Context** — `init`, `use`, `db` (`ls`, `add`, `use`, `rm`, `backup`, `merge`, `seal`), `vault` (`v`: `list`/`ls`, `create`/`add`, `use`, `delete`/`rm`), `local` (`init`, `list-slots`, `revoke-slot`, `backup`, `litestream-config`), `add-slot`.
- **Secrets & Typed Resources** — Succinct `ls`, `show`, `get`, `set`, `rm`, `group`, `tag`, `field`, `files`, `icon`, `passkey`, plus explicit `secret` (`list`, `get`, `set`, `reveal`, `versions`, `delete`), `cert`, `key`, `login`, `note`, and `resolve` (`vk://vault/kind/path[#field]`).
- **Generators, OTP, Breach & Sync** — `gen` (CSPRNG passwords & Diceware passphrases), `otp` (TOTP/HOTP), `leak` (offline SHA-1 / opt-in HIBP), `export`/`import` (`neotales-age` `VKA1` archives supporting post-quantum `age1pq1...` / `AGE-SECRET-KEY-PQ-1...`, classic `age1...` / `AGE-SECRET-KEY-1...`, SSH keys, and scrypt passphrases), `merge`, and `sync` (local ↔ remote).
- **Daemon & Agent Policies** — `daemon` (`dmn`/`agent`: `start`, `stop`, `status`, `clip-clear`), `unlock`, `lock`, `policy` (`ls`, `add`, `rm`), `token` (`issue`, `ls`, `revoke`).
- **Process, Script & Shell Injection** —
  - `exec` (`x`, `run`) injects resolved `vk://` bindings or `.env` files into a child process, or routes via `agent.sock` `AgentExec` when `--token-env` supplies a `vkc_*` agent bearer token (`--timeout 1..=300`).
  - `inject` renders `{{ vk://... }}` placeholders in script or config templates to stdout or atomically to a `0600` / `0700` file with overwrite protection (`--force`).
  - `shell` (`sh`: `hook`, `export`, `trust`, `untrust`, `status`, `completion`) provides directory-scoped `.vaelkeep.toml` env injection and completions across 7 shells (`bash`, `sh`, `zsh`, `fish`, `nushell`/`nu`, `pwsh`, `powershell`).
- **Remote Server** — `server` (`health`, `status`, `unlock`, `lock`, `login`), `api-key` (`list`, `create`, `revoke`), `role` (`list`, `members`, `assign`, `revoke`).
- **Library Exports (`src/lib.rs`)** — Exposes `cli`, `error`, `fs_safe`, `inject`, and `key_import` so `cargo-fuzz` targets test untrusted byte parsers directly.

## Global Flags & Environment Variables

- `--server <URL>` / **`VAELKEEP_SERVER`** — Remote `vaelkeep-server` base URL.
- `--api-key <ENV>` (alias `--api-key-env`) / `--api-key-file <PATH>` / **`VAELKEEP_API_KEY`** — Remote API key. `--api-key` now names an environment variable, **not a raw key**.
- `--access-token-env <ENV>` / **`VAELKEEP_ACCESS_TOKEN`** — Vaelspire Bearer token, read directly into zeroizing secret storage. API keys and access tokens are mutually exclusive. No raw-token argument exists.
- Key/certificate `--passphrase <ENV>` now names an environment variable too; prefer the explicit `--passphrase-env` spelling.
- `set -F KEY=ENV` and `secret set --kv KEY=ENV` read field values from environment variables. `--note` / `--notes` likewise name an environment variable, not plaintext notes.
- `--local-db <PATH>` / **`VAELKEEP_LOCAL_DB`** — Local `.vkdb` path.
- `-V, --vault <SLUG_OR_ID>` / **`VAELKEEP_VAULT`** — Target vault slug or UUID.
- `--socket-dir <DIR>` / **`VAELKEEP_RUNTIME_DIR`** — Daemon runtime socket directory (`daemon.sock` / `agent.sock`).
- `--fips` / **`VAELKEEP_FIPS`** — Enforce strict FIPS-approved cryptography (`VKDB1` Suite 2/3, PBKDF2, SHA-256, AES-256-GCM, ES256).
- **Unlock & Output Flags** — `--password-env`, `--password-stdin`, `--unlock-password-env`, `--unlock-password-stdin`, `--keyfile`, `--keyring-key-env`, `--fido2-prf-env`, `--recovery-key-env`, `--slot-id`, `--litestream`, `--json`.

## Usage Examples

```sh
cargo run -p vaelkeep -- --help
vaelkeep init
vaelkeep exec -e DB_PASS=vk://default/secrets/db/password -- env
vaelkeep shell hook bash
```

## Verification

```sh
cargo test -p vaelkeep --locked
cargo clippy -p vaelkeep --all-targets --locked -- -D warnings
cargo doc --no-deps -p vaelkeep --locked
```

## Search and remote administration

Every new command supports `--json`: structured results, no ANSI styling. Human
metadata listings use aligned, terminal-safe tables; long cells are truncated,
not the JSON data. Color is limited to terminal headings, kinds, and status;
`NO_COLOR` disables it.

`--json exec` captures child stdout/stderr as base64 with its exit code;
`--json inject` emits base64 content or a file-write receipt. Shell hook and
completion scripts are returned in a JSON `script` field.

Remote examples assume `VAELKEEP_SERVER` and either `VAELKEEP_ACCESS_TOKEN` or
`VAELKEEP_API_KEY` are already set securely. Never paste credentials into argv.

### Search (`find`, `q`)

```sh
vk search --q database --kind secret --tag env=prod
vk search --kind cert --expiring 30 --sort expiry --limit 100
vk --server https://vault.example search --backend shared --folder apps
vk search --vault production --status disabled --json
```

Filters: `--q`, `--kind`, global `--vault`, `--backend`, `--folder`, `--tag`
(`key` or `key=value`), `--status`, `--expiring` (1–365 days), `--sort`
(`path`, `updated`, `expiry`, `kind`), `--limit` (1–200). Local searches scan
metadata across vaults without revealing payloads. Remote search uses the
server's permission-filtered `/api/v1/search`; `incomplete` indicates bounded
remote provider listings.

### Authentication discovery

```sh
vk --server https://vault.example server auth-mode
vk --server https://vault.example --access-token-env ACCESS_TOKEN search
```

Discovery reports `standalone`, `vaelspire`, or `hybrid`, plus advertised
authorization/device endpoints. It does not require authentication.

### Access policies (`ap`, `policies`)

Commands: `ls`, `get ID`, `create`, `update ID`, `rm ID`, `bindings ID`,
`bind ID`, `unbind ID BINDING_ID`, `eval`.

```sh
vk ap create --name administrators --file admin.json --priority 100 --bind-caller
vk ap get POLICY_ID --json
vk ap update POLICY_ID --row-version 0 --file admin.json
vk ap bind POLICY_ID --kind group --external-name operators
vk ap bind POLICY_ID --kind user --principal-id USER_UUID
vk ap eval --target slug:production --kind secret --cap read --path apps/database
vk ap bindings POLICY_ID
vk ap unbind POLICY_ID BINDING_ID
vk ap rm POLICY_ID
```

Create files contain a policy document, for example:

```json
{
  "version": 1,
  "rules": [{
    "effect": "allow",
    "targets": ["*"],
    "entry_ids": [],
    "path_patterns": [],
    "kinds": ["*"],
    "capabilities": ["admin", "read", "reveal", "write", "delete"]
  }]
}
```

This is an administrator policy, not a recommended workload policy. The first
policy must preserve caller administration using `--bind-caller`. Update accepts
a document (preserving name/description/priority) or a complete update request;
`--row-version` supplies the concurrency check. Bind kinds are `user`, `group`,
`service_account`, `agent_token`. Evaluation accepts optional `--entry-id` and
`--path`. The server enforces administrator-lockout protection.

### Mounted backends (`remote`, `ext`)

```sh
vk backend ls
vk backend items shared --kind secret --prefix apps --limit 50
vk backend get shared apps/token
vk backend reveal shared apps/token
vk backend set shared apps/token --value-env APP_TOKEN
vk backend set shared apps/token --value-stdin < token.txt
vk backend rm shared apps/token
vk backend kdbx-upload keepass --file team.kdbx --password-env KDBX_PASSWORD
```

`items`, `get`, `reveal`, `set`, `rm` accept `--kind secret|cert|key`.
`get` and listings contain metadata only; only `reveal` prints a stored value.
Upload targets a writable `kdbx_db` mount and accepts optional `--keyfile`.

### KDBX transfer

```sh
vk kdbx export --out backup.kdbx --password-env KDBX_PASSWORD \
  --unlock-password-env VAULT_PASSWORD
vk kdbx import --file backup.kdbx --password-env KDBX_PASSWORD \
  --unlock-password-env VAULT_PASSWORD
vk --server https://vault.example --vault production kdbx export \
  --out remote.kdbx --password-env KDBX_PASSWORD
```

`--password-env` / `--password-stdin` and optional `--keyfile` supply **KDBX**
credentials. Local database credentials are separate: `--unlock-password-env`
or `--unlock-password-stdin`. Do not consume stdin for both passwords.
Exports create new `0600` files and never overwrite existing destinations.
Remote export accepts passwords only: `--keyfile` is rejected rather than
silently ignored. Remote import accepts a keyfile.

Local transfer supports opaque secrets, logins, notes, custom fields, paths,
entry tags, and expiry. Unsupported shapes (including OTP, linked entries,
attachments, keys/certificates, and KV secret bodies on export) fail rather
than silently discarding secret material. Same-path entries of different native
kinds are rejected because KDBX has a single path namespace. KDBX paths determine entry titles.
Imports create entries, not updates; destination conflicts may leave earlier
entries imported. Remote export checks the downloaded KDBX against permitted
payload material before writing; unsupported payload shapes, changed compared
fields, or material loss fail closed. This rejects current server conversions
that would drop tags or additional URLs. It rejects linked entries, but the
server exposes no attachment inventory: remote export always warns that it is
**payload-only, not a full vault backup**, and reports that scope in JSON.
KDBX transfer is unavailable in FIPS mode.
Export accumulation is bounded to 32 MiB of payload data and 10,000 entries.

### PKI and SSH authorities

```sh
vk pki ca-create --name root --level root --alg ec-p256 --cn 'Example CA' --path-len 1
vk pki ca-ls
vk pki ca-get CA_ID
vk pki ca-create --name intermediate --level intermediate --parent-ca-id CA_ID \
  --alg ec-p256 --cn 'Example Intermediate'
vk pki role-create CA_ID --name tls --max-ttl 3600 \
  --alg ec-p256 --allowed-domain example.com --server-flag
vk pki role-ls CA_ID
vk pki issue CA_ID --role ROLE_ID --cn app.example.com --san app.example.com \
  --ttl 900 --out-cert app.pem --out-key app.key
vk pki sign-csr CA_ID --role ROLE_ID --csr app.csr --cn app.example.com
vk pki certs CA_ID
vk pki status SERIAL --ca-id CA_ID
vk pki revoke SERIAL --ca-id CA_ID --reason 1
vk pki crl CA_ID --pem > revoked.pem

vk pki ssh-ca-create --name operations --alg ed25519
vk pki ssh-ca-ls
vk pki ssh-role-create CA_ID --name user --cert-type user --principal alice
vk pki ssh-role-ls CA_ID
vk pki ssh-sign CA_ID --role ROLE_ID --pubkey id_ed25519.pub \
  --principal alice --ttl 900 --out id_ed25519-cert.pub
vk pki ssh-certs CA_ID
vk pki ssh-status SERIAL --ca-id CA_ID
vk pki ssh-revoke SERIAL --ca-id CA_ID
vk pki ssh-krl CA_ID > revoked.krl
```

Serials are issuer-local, so status/revoke **require `--ca-id`**. Domain, SAN,
and principal options are repeatable. New certificate private keys are returned
once by `issue`; use `--out-key` to save privately and omit the key from stdout.
Output files never clobber. CRL/KRL are raw bytes normally, `{ "base64": "…" }`
with `--json`.

### Just-in-time access

```sh
vk jit targets
vk jit target-create --name maintenance --kind ssh_vm --config-file vm.json \
  --max-ttl 900 --approval-required
vk jit request TARGET_ID --ttl 300 --reason 'Database maintenance'
vk jit requests
vk jit approve REQUEST_ID
vk jit deny REQUEST_ID
vk jit issue TARGET_ID --request-id REQUEST_ID --ttl 300 --pubkey id_ed25519.pub
vk jit leases
vk jit revoke LEASE_ID
vk jit target-rm TARGET_ID
```

The config file contains provider configuration, for example
`{"ca_id":"operations","role_id":"user","principals":["alice"],"force_command":null,"source_address":null}`.
A full target config (`max_ttl_secs`, `provider.kind`, `provider.config`) is also
accepted; `--kind` must match. `--credential-env` names a variable **on the
server**, not a local credential to upload. Approval is required by default;
`--approval-required=false` disables it explicitly. Another principal must
approve. `issue` intentionally returns new credentials once; lists never do.

## Related Crates

- Root overview: [`README.md`](../README.md)
- Pure domain model & `vk://` URIs: [`vaelkeep-core`](../crates/core/README.md)
- Unified client SDK: [`vaelkeep-client`](../crates/client/README.md)
- Split-socket local daemon: [`vaelkeep-daemon`](../crates/daemon/README.md)
- Remote server binary: [`vaelkeep-server`](../server/README.md)
- Fuzz targets (`key_import_parsers`, `dotenv_parser`, `shell_config_parser`, `agent_proxy_and_inject_parser`): [`fuzz/README.md`](../fuzz/README.md)
