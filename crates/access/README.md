# Mark 2 named access policies

`vaelguard-access` owns Mark 2 policy document validation, canonical
serialization, narrowly-scoped pure evaluation, persistence records, and wire
DTOs. It has no database or server dependency.

## Rules and canonical selectors

A `PolicyRule` is a conjunction over targets, entry IDs, `SecretKey` path
patterns, resource kinds, capabilities, and the Mark 2 constraints:

- `secret_ids` — immutable secret UUID binding.
- `secret_types` — exact `secret_type` tokens (e.g. `login`, `ssh`).
- `all_tags` — normalized `key=value` pairs; the secret must carry **all**
  listed `VaultSecretTag` pairs (conjunction, never partial match).
- `field_keys` — canonical selector names only: `value`, `username`, `url`,
  `notes`, a canonical custom `field_key`, or `attachment:<name>`.
- `field_ids` — immutable custom field UUIDs.

Template aliases never reach evaluation raw. Callers resolve a `VgSelector`
through `vaelguard_core::resolve_selector` against the pinned
`SecretTemplateManifest` (plus any user custom field keys) — exposed here as
`canonicalize_selector` / `evaluate_with_selector` — and evaluate the canonical
target. Denying `value` therefore blocks `#password` on `login` and
`#private_key` on `ssh`; denying `cvv` blocks `#csv` on `credit_card`.

Matching denies always win, including disabled denies. A malformed bound policy
fails closed. User, service-account, agent-token, UUID group, and case-sensitive
external group bindings are supported, now scoped by `scope_id` (the sole
instance scope in Core) instead of any tenant identifier.

## Capabilities

Mark 2 data-plane capabilities are `read_metadata`, `reveal_field`,
`download_attachment`, `write`, `read_history`, `ssh_sign`,
`manage_access_tags`, and `share` (`AccessCapability::{ReadMetadata,
RevealField, DownloadAttachment, Write, ReadHistory, SshSign,
ManageAccessTags, Share}`). No capability implies another: `read_metadata` or
`write` never implies `reveal_field`, and `ssh_sign` is distinct from
`reveal_field` — signing with an `ssh` secret never exports its private key.

The operational capabilities and kinds the PKI, SSH CA, JIT, and
remote/backend integrations rely on remain first-class: kinds `pki`, `ssh_ca`,
`jit`, and `backend` (with `backend:<slug>`, `pki:<slug>`, `jit:<slug>`, and
`ssh-ca:<slug>` targets), and capabilities `sign`, `issue_cert`, `revoke_cert`,
`jit_request`, `jit_approve`, `jit_revoke`, `use`, `delete`, and `admin`.
Operational `sign` (CA signing) is distinct from native `ssh_sign`.

Native requests supply equivalent vault UUID, slug, and canonical `vg://`
targets plus the verified Mark 2 snapshot (`scope_id`, `vault_id`, `secret_id`,
`SecretKey`, `secret_type`, tags, canonical selector, `field_id`). A named
allow can grant entry access without a legacy allow, but never overrides an
explicit legacy grant deny. Without live policies, native authorization defers
to the existing grant checks. Backend integrations must use `EmptyPolicy::Deny`.

## Scope resolution seam

`ScopeResolver` is the single-instance extension seam:
`(VerifiedPrincipal, ScopeSelection) -> ScopedActor`. `CoreScopeResolver`
accepts only the sole instance `scope_id` (`scope_id != ROOT_UUID`) and rejects
absent, zero-UUID, or mismatched selections fail-closed — there is no
"default org" fallback. Resolution never bypasses `PolicyDocument`
evaluation; it only binds a verified principal to its scope. The synchronous
trait needs no I/O: membership state travels in `VerifiedPrincipal`.

## Server API

Unlocked, authenticated `/api/v1/policies` supports list/create, get/update/revoke,
binding list/create/revoke, and `/evaluate` simulation. Updates require
`row_version`; DELETE accepts an optional `{ "row_version": N }`. Revocation
retains records and increments their revision. Conflicts return HTTP 409.

Policy administration requires the coarse `vault:admin` scope and an
administrator identity, plus named `admin` authority on `*` once policies exist.
The first policy must use `bind_caller: true` and allow that caller `admin` on `*`.
Creation rechecks authority within the serialized persistence transaction.

`/evaluate` accepts `target`, optional `entry_id`/`path`, `kind`, `capability`,
and an optional scope-local `principal`, plus the optional Mark 2 snapshot
fields (`scope_id`, `secret_id`, `secret_type`, `key=value` `tags`, `field_key`,
`field_id`). It never reads a backend or decrypts an item. Matched rule
internals are never returned from data routes.

All policy mutations/simulations emit hash-chained audit events without documents
or secret values. API responses use `Cache-Control: no-store`.
