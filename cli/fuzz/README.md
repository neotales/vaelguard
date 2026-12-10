# CLI CSR identity fuzz target

The bounded CSR identity extractor uses shared PEM/DER parsers. Exercise its
identity and SAN projection with:

```sh
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=/home/dev/work/trees/cli-overhaul/target \
  cargo +nightly fuzz run csr_identity --fuzz-dir cli/fuzz
```

This target does not sign certificates, contact a server, or access a vault.
