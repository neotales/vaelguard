# vaelguard-jit

Standalone Rust JIT drivers. No server, vault-store, migration, background task,
OpenSSL, shell, or cloud SDK dependency.

## APIs

- `TargetConfig::parse`: at most 8 KiB; closed provider schemas, no credentials or
  client URLs. Database endpoints are server-resolved IDs; cloud URLs are
  derived from closed host/region lists. `clamp_ttl` only shortens lifetimes.
- `DbDriver<DbExecutor>`: issue/revoke with fixed dialect templates, generated
  principals, bound passwords, and compensating revocation. `PoolExecutor`
  adapts a dedicated `Arc<dyn neotales_dbapi::Pool>`, retaining one session per
  ordered batch. Recording executors need no database.
  **Live-pool limitation:** the pinned MSSQL adapter rejects provisioning DDL
  and indirect execution. MySQL/MariaDB password DDL requires a literal rather
  than a placeholder. `PoolExecutor` therefore fails closed with
  `UnsupportedProvider` for MSSQL and MySQL/MariaDB issuance. Their templates
  are recording/provisioner contracts, not executable live-pool support.
  MySQL/MariaDB `DROP USER IF EXISTS` remains available for compensation.
  Full live support needs an explicitly supported parameterized provisioning
  channel; this crate does not bypass adapter guards or interpolate passwords.
- `CloudDriver<CloudTokenExchanger>`: SigV4 STS AssumeRole, GCP IAM
  generateAccessToken, and Azure client-secret/federated OIDC exchanges.
  `ReqwestTokenExchanger` explicitly selects rustls/ring, disables proxies and
  redirects, times out after 10 seconds, caps bodies at 256 KiB, and revalidates
  HTTPS provider hosts. Its explicit loopback HTTP test flag cannot be set by
  target JSON. Source credentials are read from environment variables per call;
  AWS uses `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional
  `AWS_SESSION_TOKEN`. There is no implicit IMDS/default-chain or CLI fallback.
- `VmDriver<SshCaSigner>`: CA/role identity binding, user-only certificates,
  principal intersection, TTL/command/network narrowing, and an injected
  idempotent `SshCertificateRevoker` persistence boundary.
- `JitCredential`, `SecretText`, `PreparedDbIssue`, HTTP bodies/headers and
  database bindings redact diagnostics. Passwords use 32 random bytes,
  base64url without padding; audit hashes are SHA-256, never plaintext.

Example database target:

```json
{
  "max_ttl_secs": 1800,
  "provider": {
    "kind": "postgres",
    "config": {
      "endpoint_id": "production_pool",
      "database": "appdb",
      "grant_roles": ["app_readonly"]
    }
  }
}
```

## Integration obligations and provider limits

Authorization is external: require the access layer's JIT capability with
`EmptyPolicy::Deny` before calling drivers. No driver grants policy access.
Bind endpoint IDs to separate, narrowly privileged pools connected to the
configured database. Do not use the vault's own pool.

For durable database issuance, call `DbDriver::prepare`, persist its non-secret
`lease()` as pending, then consume it with `execute_prepared`. Activate the lease
only on success. On failure/crash, retry revoke using pending metadata. The
convenience `issue` method is for callers without persistence; it does not
provide crash safety. Part 2 owns storage, approval, single-use request
consumption, a 30-second expiry reaper, and KRL publication. Return credentials
once over a no-store response.

PostgreSQL utility DDL does not accept password placeholders: a session-local
`SECURITY INVOKER` helper uses bound parameters with `format(%I/%L)`. The pool
needs temporary-table permission and PL/pgSQL. Role expiry is native
`VALID UNTIL`; `DROP OWNED` is scoped to the configured database. MySQL/MariaDB
and MSSQL cannot enforce arbitrary second-resolution password expiry; their
lease deadlines require the caller's reaper. Dropping an account removes its
role grants. MariaDB supports one active default role, so configure one grant
role. Do not grant roles that allow creating durable alternate credentials.
Dropping principals does not necessarily terminate already-established sessions.
No live-database compatibility claim is made by the offline recording tests.

Domain secret allocations are zeroizing. DBAPI alpha.4's `Value::Text` owns and
clones ordinary text allocations; reqwest and serde also allocate internal
transport/parser buffers. Those upstream allocations cannot be guaranteed
zeroized by this crate. No password is interpolated into client-side SQL and
no upstream error body is retained. Configure target-side statement/audit
logging to protect dynamic DDL as well.

AWS never rounds a request below its 900-second minimum upward: it refuses it.
All provider responses must expire no later than the clamped requested
deadline. Azure commonly returns a fixed provider-selected lifetime; a shorter
request may therefore fail rather than falsely advertise earlier token expiry.
Stateless cloud revocation is explicitly logical, **not** provider invalidation.
Provider credentials remain valid until actual expiry.
Azure relative lifetime uses a trusted full-precision response-receipt clock
and is rounded upward before comparison with the original request deadline.

`fuzz/fuzz_targets/jit_config_parser.rs` exercises target JSON, bounded STS
XML/JSON, GCP/Azure response parsing, and cloud endpoint validation. XML nesting
is bounded and DTD/entity expansion is rejected. Tests use synthetic fixtures,
mock exchanges/executors, and real Ed25519/P-256 SSH CA signing and verification.
