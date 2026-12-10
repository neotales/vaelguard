# vaelguard-remote

Remote secret adapters and KDBX persistence for the server. This library does
not authorize callers: HTTP integrations must apply named policies before
calling `RemoteStore`, and filter list results per item.

* `NeotalesVaultsRemote`: Vault/OpenBao, AWS, Azure, GCP, Infisical through
  `neotales-vaults` alpha.3. Environment credentials are loaded at call time.
* `MemoryRemoteStore`: in-process metadata/value adapter.
* `KdbxRemoteStore`: bounded import/edit/export over `KdbxStorage`.
* `DiskKdbxStorage`, `ObjectKdbxStorage`: file and object persistence.
  The server implements database persistence using its existing KEK/envelopes.
* `ObjectStore`: eight-MiB memory, bearer HTTP, and pure-Rust S3 SigV4 transports.

Errors are closed categories. Remote values use zeroizing buffers, and metadata
contains no value. KDBX helpers are re-exported from `vaelguard-import-kdbx`.
See [server configuration and route contracts](../../docs/remote-stores.md).

```sh
CARGO_BUILD_JOBS=2 cargo test -p vaelguard-remote --locked
```
