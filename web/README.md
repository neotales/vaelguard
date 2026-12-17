# vaelguard web

The Vaelguard browser vault client, built with SvelteKit 3, Tailwind CSS v4,
and shadcn-svelte (`style: "nova"`). It provides sign-in and vault, entry,
access, and audit workflows over the `vaelguard-server` API. It is a client,
not a separate vault store: secret material is held ephemerally in memory and
is not written to persistent browser storage.

## Interface structure

Copy-in shadcn-svelte primitives live under `src/lib/components/ui/` (`dialog`,
`sheet`, `popover`, `select`, `dropdown-menu`, `tabs`, `checkbox`, `switch`,
`label`, `textarea`, and `table`) backed by `bits-ui` and the Vael semantic
theme tokens.

The vault workspace is a file-explorer layout: a top vault selector with a
dedicated **Manage vaults** view (create, edit, delete, and open vaults), domain
and view-mode tabs, a compact filter and view-options popover, a folder tree
rooted at the active vault, and a clean entry table. Item details and
create/edit forms open in right-side sheets; group management and destructive
confirmations use dialogs.

In development, same-origin API requests are proxied to
`vaelguard-server` on `127.0.0.1:8787`; the server also serves the embedded
static build. The browser relies on the server for authentication and
authorized vault operations. It does not maintain a persistent plaintext
secret store.

```sh
pnpm install
pnpm check
pnpm dev
```

From the repository root, in another terminal:

```sh
cargo run -p vaelguard-server
```

Imports use the `#lib` package subpaths supported by SvelteKit 3.

## Administration workflows

The workspace includes cross-source search, versioned policies and bindings,
remote item CRUD and KeePass transfers, X.509 and SSH CA lifecycle operations,
JIT targets/approvals/credentials/leases, KEK and quorum controls, TOTP, and
vault-scoped agent policies and tokens. Policy and provider templates are
editable before submission. Authorization is always enforced by the server.

Passkeys can be listed and deleted: deletion uses
`DELETE /passkeys/{credential_id}` (`deletePasskey`).

Secret inputs and one-time results use mutable `SecretBuffer` storage.
Submission, dismissal, context changes, locking, sign-out and unmount wipe
buffers and clear sensitive controls; revealed results also expire after
30 seconds. This is best-effort memory hygiene: JavaScript strings, browser
request bodies, and copied clipboard contents cannot be reliably zeroized.
Copy explicitly leaves a plaintext system-clipboard copy.

## Verification

```sh
pnpm check
pnpm lint
pnpm lint:colors
pnpm test:unit
VAELGUARD_UI=static pnpm build
vjs scripts/ui-smoke.vts
pnpm test:smoke
vjs scripts/live-e2e.vts
pnpm test:e2e
```

The smoke test requires Chromium (`/usr/bin/chromium-browser`, or set `CHROMIUM`)
and the static build. It starts an isolated loopback fixture server, never
connects to a real vault, checks workflows and runtime errors in the browser,
and saves narrow/light and wide/dark screenshots under
`.svelte-kit/ui-smoke/`. Fixture tests do not replace live-server integration
testing.
