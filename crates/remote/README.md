# vaelguard-remote

Remote secret adapters and KDBX persistence for the server. This library does
not authorize callers: HTTP integrations must apply named policies before
calling `RemoteStore`, and filter list results per item.

* `NeotalesVaultsRemote`: Vault/OpenBao, AWS, Azure, GCP, Infisical through
  `neotales-vaults` 0.1.1. Environment credentials are loaded at call time.
* `MemoryRemoteStore`: in-process metadata/value adapter.
* `KdbxRemoteStore`: bounded import/edit/export over `KdbxStorage`.
* `DiskKdbxStorage`, `ObjectKdbxStorage`: file and object persistence.
  The server implements database persistence using its existing KEK/envelopes.
* `ObjectStore`: eight-MiB memory, bearer HTTP, and pure-Rust S3 SigV4 transports.

## Mark 2 addressing

Mounts are addressed as `vg://~<mount>/<key>[#<selector>]` with the validated
Mark 2 types from `vaelguard-core` (`SecretKey`, `FieldKey`, `VgSelector`,
`MountSlug`, `VgUri`). Mark 2 methods take an explicit `scope_id`
(`vaelguard_core::Id`); the reserved root scope fails closed.

`RemoteStore::selector_capabilities()` / `supports_selector(&VgSelector)`
declare what an adapter resolves. Flat external adapters advertise
`RemoteSelectorCapabilities::external_value_only()`: `#value`, `#password`,
and no selector resolve, while `#username`, `#url`, `#notes`, custom fields,
and `#attachment:<key>` fail closed with `RemoteError::Unsupported`
(`StoreError::Unsupported`) before any provider call. `KdbxRemoteStore`
advertises `kdbx_full()` and resolves the full set — primary value, common
targets, template aliases (`#password` → passphrase on SSH, `#csv` → `cvv`,
`#number`, `#private_key`, ...), custom fields including `#totp`/`#hotp`,
and `#attachment:<key>` — with missing fields failing as `NotFound` (never
an empty-string or notes fallback). `ItemMeta` carries the validated
`SecretKey` plus, for KDBX mounts, the Mark 2 `secret_type` and strict
`key=value` tags.

Errors are closed categories. Remote values use zeroizing buffers, and metadata
contains no value. KDBX helpers are re-exported from `vaelguard-import-kdbx`.
See [server configuration and route contracts](../../docs/remote-stores.md).

```sh
CARGO_BUILD_JOBS=2 cargo test -p vaelguard-remote --locked
```
