# vaelguard-pki

CA-signed X.509 issuance, verified CSR signing, RFC 5280 v2 CRLs, and OpenSSH
v01 certificates/KRLs. Ed25519 and ECDSA P-256 signing use RustCrypto; no OpenSSL
API or executable is used. `unsafe` is forbidden in this crate.

- `create_root_ca`, `create_intermediate_ca`: random positive serials, CA key
  usages, strict subordinate path limits, parent-bounded validity.
- `issue_leaf_cert`, `sign_csr`: exact DNS label-boundary suffix policies,
  bounded lifetimes, algorithm allowlists, role-derived KU/EKU. CSR signing
  preserves the external subject key and never returns a private key.
- `build_crl`, `parse_and_verify_crl`, `crl_der_to_pem`: v2 CRLs with original
  issuer DN, AKI, sequence number, revocation times/reasons, signature checking.
  `ParsedCrl::status` requires the caller's issuance index to distinguish known
  good from unknown certificates. Only complete, direct, issuer-wide CRLs are
  accepted. Signature verification alone is not freshness; callers must retain
  an issuer-local sequence high-water mark to prevent CRL rollback.
  `build_crl_with_fips` gates CRL signing algorithms in FIPS-enabled processes.
- `create_ssh_ca`, `sign_ssh_certificate`: both supported subject/CA algorithms,
  user/host lifetimes, principal narrowing, closed extensions, mandatory critical
  options. Issuance always parses and verifies its output before returning.
  `build_ssh_krl` creates CA-scoped serial revocations using OpenSSH's binary KRL
  v1 format. `SshCaSigner` exposes signing and user-only JIT signing hooks.
- `seal_ca_key`, `open_ca_key`: VG envelopes binding tenant, CA, and purpose,
  selecting AES-256-GCM when sealing in FIPS mode.

Private keys are PKCS#8 DER in zeroizing, redacted containers. Public certificate
and SSH blobs are not secrets. Callers own authorization, persistence, serial/CRL
sequence allocation, CA trust anchors, and revocation distribution. The FIPS flag
restricts algorithms; it does **not** claim a validated FIPS cryptographic module.

Untrusted CSR, CRL, and SSH key inputs are capped at 64 KiB, 1 MiB, and 16 KiB.
The `pki_untrusted_parser` fuzz target exercises all three parsers independently
of valid issuer credentials. Lifecycle tests use real signatures and no network.
