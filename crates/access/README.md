# Named access policies

`vaelguard-access` owns policy document validation, canonical serialization, pure
evaluation, persistence records, and wire DTOs. It has no database or server
dependency.

Rules combine targets, entry IDs, paths, kinds, and explicit capabilities.
Matching denies always win, including disabled denies. A malformed bound policy
fails closed. User, service-account, agent-token, UUID group, and case-sensitive
external group bindings are supported.

Native requests supply equivalent vault UUID, slug, and canonical `vg://` targets.
A named allow can grant entry access without a legacy allow, but never overrides
an explicit legacy grant deny. Without live policies, native authorization defers
to the existing grant checks. Backend integrations must use `EmptyPolicy::Deny`.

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
and an optional tenant-local `principal`. It never reads a backend or decrypts
an item. Matched rule internals are never returned from data routes.

Policy persistence lives in `vaelguard-store::ext::access`; migration 2 and its
portable module live in `vaelguard-migrations::ext::access`. Migration 1 and the
original 27-table schema remain frozen. Schema version 4 retains reader minimum 3.

All policy mutations/simulations emit hash-chained audit events without documents
or secret values. API responses use `Cache-Control: no-store`.
