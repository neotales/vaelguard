# Fuzz targets

`cargo-fuzz` targets live in `fuzz/fuzz_targets/`:

1. `cookie_origin` — cookie and origin handling (`vaelguard-server` / `neotales-x-auth`).
2. `auth_token_and_hex` — auth token and hex decoding.
3. `envelope_decoder` — `VG01` header parsing, pre-KDF DoS bounds, X25519/double-layer (`outer -> inner`) open, `OpenLimits::for_key_backup()`, and bit-flip tamper rejection.
4. `vgpm2_codec` — `Vgpm2Codec` decoding and canonical round-trip stability, expected-tag validation, legacy-prefix rejection, and wrapped DEK/local-MK/principal-key-backup bodies.
5. `vg_uri_parser` — Mark 2 `VgUri`, slug, path/key/selector parsers, plaintext URL validation, and secret-tag pair parsing; checks canonical URI round trips and non-echoing errors.
6. `local_unlock_slot_codec` — `FactorManifest::decode` and pre-KDF `unlock_local_mk` rejection.
7. `grant_permissions_and_manifest` — `parse_canonical_permissions`, `parse_field_manifest`, RFC3339 microsecond timestamp parsing, and `validate_sqlite_open_path` (including arbitrary non-UTF-8 `OsStr` bytes on Unix).
8. `api_filter_and_bounds` — `vaelguard_server::parse_auth_channel` (dual-channel auth parsing, mixed cookie+API-key rejection, redacted `Debug`) and `/api/v1/**` query/filter bounds (`parse_items_query`, `parse_changes_query`, `parse_audit_query`, `parse_purge_query`, `parse_delete_secret_query`, `parse_optional_secret_id_query`).
9. `key_import_parsers` — `vaelguard::key_import` and `vaelguard_seal` untrusted byte parsers (`detect_cert_encoding`, `split_pem_cert_blocks`, `decode_openssh_cert_bytes`, `parse_openssh_public_blob`, `parse_openssh_private_key`, `parse_age_secret_key`, `decode_plain_private_key_pem`, `unified_key_from_pkcs8_der`, `is_openssh_private_key_encrypted`, `openssh_pub_to_spki`, `is_pfx_der`, `decode_cert_pem_to_der`, `extract_pem_cert_chain`).
10. `otpauth_uri_parser` — strict `&str`-slicing `OtpAuthUri::parse`, Base32 secret/period/counter bounds, and `[redacted]` `Debug`.
11. `icon_image_validator` — `validate_and_normalize_icon` (PNG `zTXt` bomb / JPEG dimension bounds, RGBA8 canonical PNG re-encode stability).
12. `agent_policy_matcher` — `parse_agent_allowed_fields`, `parse_agent_allowed_commands`, `parse_agent_policy_ids`, `validate_local_factor_hint_json`, and `evaluate_agent_policies` invariants.
13. `hibp_range_parser` — bounded HIBP k-anonymity range response parser (`parse_hibp_range_response`).
14. `age_archive_import` — `VGA1` binary archive decoder/round-tripper and bounded `age` decryptor (`decode_vga1_archive`, `decrypt_age_bytes`) with `[redacted]` `Debug` checks.
15. `daemon_ipc_frame` — `VGDA1` IPC wire frame decoder and request body parser (`decode_frame`, `decode_request`) with `[redacted]` `Debug` checks.
16. `config_and_hints_parser` — strict XDG `config.json` parser (`parse_config_json`) and local unlock slot factor hint JSON validator (`validate_local_factor_hint_json`).
17. `vgdb1_container_parser` — `VGDB1` container header parsing (`verify_vgdb1_header_only`, `Vgdb1Header::decode_unverified`), `FIPS_MODE` gating, `FactorManifest` FIPS descriptors (`PasswordPbkdf2` / `KeyFileSha256`, `password_count <= 1`), and Suite 1/2/3 round-trips & tamper rejection.
18. `dotenv_parser` — pure byte-cursor `.env` parser (`parse_dotenv_bytes`), variable key validation (`validate_dotenv_key`), size/entry/value bounds, and redacted `Debug` sentinel checks.
19. `shell_config_parser` — `.vaelguard.toml` parser (`parse_shell_config_toml`), `shell_trust.json` parser (`parse_shell_trust_json`), `__VAELGUARD_EXPORTED` parser (`parse_exported_env_names`), and unified `validate_shell_env_var` blocklist enforcement.
20. `pkcs12_parser` — bounded PBES2/plain PKCS#8 PEM/DER, `unified_key_from_pkcs8_der`, and RFC 7292 PKCS#12/PFX parsers (`is_pfx_der`, `decode_plain_private_key_pem`, `unified_key_from_pkcs8_der`, `decrypt_pkcs8_encrypted_pem`, `decrypt_pkcs8_encrypted_der`, `open_pfx`).
21. `openssh_key_codec` — bounded `openssh-key-v1` header/decryptor and encryptor/SPKI formatter (`is_openssh_private_key_encrypted`, `openssh_pub_to_spki`, `decrypt_openssh_private_key`, `encrypt_openssh_private_key_with_rounds`, `format_openssh_public_key`, `convert_unified_public_key_for_usage`, `derive_openssh_public_key_line` including over-long/control-bearing comment and over-long passphrase pre-KDF bounds, `openssh_public_key_matches`, and mandatory-expected-key `sign_ssh_message` parity).
22. `x509_cert_inspector` — bounded X.509 PEM/DER and OpenSSH certificate metadata inspector, PEM chain extractor, and SPKI matcher (`detect_cert_encoding`, `decode_cert_pem_to_der`, `extract_pem_cert_chain`, `parse_cert_metadata`, `extract_leaf_spki_der`, `spki_matches_private_key_der`).
23. `proxy_and_trace_headers` — trusted-proxy CIDR (`CidrNet::parse`), RFC 7239 `Forwarded` / `X-Forwarded-For` / `X-Forwarded-Proto` parsers, and W3C `traceparent` / `tracestate` parsers (`vaelguard_server`).
24. `quorum_share_parser` — authenticated GF(256) Shamir `vgq1:` share parser and MAC verification (`vaelguard_server::parse_quorum_share`).
25. `agent_proxy_and_inject_parser` — agent credential-injection HTTP proxy request/URL validator (`parse_agent_proxy_request`, `validate_proxy_target_url`) and CLI `{{ vg://... }}` template parser (`vaelguard::inject::parse_template_segments`).
26. `vaelspire_claims_parser` — bounded JWT compact/header/claims, delegation, JWKS and authenticated forward-auth response-header parsers (including duplicate and missing identity rejection).
27. `access_policy_document` — canonical named policy documents and bounded policy/binding/evaluation HTTP request schemas.
28. `kdbx_import_parser` — bounded KeePass KDBX import and export.
29. `pki_untrusted_parser` — bounded CSR, CRL, and SSH public-key parsing.
30. `remote_store_inputs` — remote paths, object endpoint validation, S3 URI canonicalization, bounded HTTP secret JSON, and KDBX upload envelopes.
31. `jit_config_parser` — bounded JIT target configuration, AWS STS XML/JSON, GCP/Azure responses, and cloud endpoint validation.
32. `pki_http_json` — PKI/SSH HTTP request serde schemas, bounded at 256 KiB.
33. `jit_http_json` — bounded JIT target, approval request, and issuance request schemas.
34. `search_query_parser` — strict cross-source search query decoding, filter validation, and bounds.
35. `cli_csr_identity` — bounded CLI CSR identity and SAN extraction (`vaelguard::pki_input::csr_identity`), without signing, server, or vault access.
36. `wrap_http_json` — bounded single-use response-wrap request schemas (`POST /api/v1/wrap`, `/unwrap`, `/wrap/lookup`), including the 64 KiB body limit, `ttl_secs` range, closed JSON object shapes, and strict `vgw_` token prefix/length/base64url validation.

37. `vaelspire_oidc_token_parser` — bounded OAuth token-response JSON and strict callback query parsing.

A change that adds a decoder, a header parser, or any function that accepts
a byte slice from outside the process must add a fuzz target in the same
change. The target calls that function and checks the invariant. It does
not embed a sample secret, a key, or a passphrase.

Build and run, on nightly, from the repository root:

```sh
cargo install cargo-fuzz --locked
cargo fuzz build
cargo fuzz run <target> -- -max_total_time=60
```

A one-minute run is the local check. It is not a proof. A crash is a
failure. Do not silence it with a corpus exception.
