# Repository constraints

Shared Rust libraries live in `crates/` (with vendored auth crates in `auth/`).
The API server lives in `server/`, the CLI lives in `cli/`, the human web
client lives in `web/`, the native Rust desktop client lives in `desktop/`,
and future browser extensions live in `browser/`. The workspace uses Rust
1.100, edition 2024, and the MIT license. `publish` stays false until a
release is an explicit decision.

This is a standalone project. Crossover with `neo-keepass`,
`neo-vault`/`rs-vaults`, and `skyship` happens through explicit formats,
versioned APIs, or standalone adapters — never monorepo coupling. `vg://` is
the canonical URI scheme; `vaelsguard` may proxy to and/or sync with external
secret services behind `vg://` while remaining a standalone project.

The web client is SvelteKit, Tailwind CSS, and shadcn-svelte, installed with
pnpm on Node. It is not a second store. The API process is Axum. The binary is
`vaelsguard-server`. It may listen on `127.0.0.1:8787` and answer `/health`.
That listener is not a vault until the vault milestone lands. The CLI binary is
`vaelsguard` (users may symlink/rename the single CLI binary to `vguard`, `vg`,
or `vgd`). It is not the server process and never opens the server database
directly. The desktop app is `vaelsguard-desktop` (native Rust using Rune,
themeable, and shipped separately). Browser plugins follow later via Native
Messaging. Do not invent a longer binary name.

Multiple database providers are supported (SQLite first, PostgreSQL next,
additional providers behind dialect-native migrations and a shared conformance
suite). Keeping identity (`auth_*`) and vault material (`vault_*`) in the same
database or in separate databases is a configuration option across every
provider; `vault_*` tables must not carry hard SQL foreign keys into `auth_*`
tables.

Do not add a cipher, a database, or a route that accepts or returns a secret
until the milestone that names that step. A secret value must not be a bare
`String` once secret types exist. `unsafe` is forbidden.

From the repository root, using the pinned toolchain:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- `cargo test --workspace --locked`
- `cargo test --workspace --all-features --locked` when `web/build` exists
- `cargo deny --all-features check`
- `cargo audit`

A byte parser, header decoder, or other function that accepts untrusted
bytes lands with a `cargo-fuzz` target in the same change. See `fuzz/README.md`.

## Security review

Astra (`openai/gpt-6.2-astra`) reviews a change that touches parsing,
cryptography, authorization, or the proxy. Ask whether a named invariant
holds at a named revision. Ask for the file and the fix if it does not.

Do not ask Astra for an exploit, a bypass, a payload, a proof of concept,
or reproduction steps. Do not paste a secret, a key, or a passphrase into
the request. If a review comes back as a refusal, narrow it to the
invariant and the function. Do not rephrase it as an attack.

The integration branch is `dev`, not `main`.

Product decisions and competitor research live in the atlas notebook
`projects/vaelsguard/`. Do not copy that notebook into this repository.
