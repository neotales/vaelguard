# vaelguard web

The Vaelguard browser vault client, built with SvelteKit 3, Tailwind CSS v4,
and shadcn-svelte. It provides sign-in and vault, entry, access, and audit
workflows over the `vaelguard-server` API. It is a client, not a separate
vault store: secret material is held ephemerally in memory and is not written
to persistent browser storage.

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

shadcn-svelte components import `$lib`; the alias is configured in Vite.
