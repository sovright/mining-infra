# Sovright patch of crabgrind 0.4.0

This is the crates.io package `crabgrind` 0.4.0 (package sha256
`e3f4bc9b199b6cfdf87ef7960ac7be99306a1ad4d6c442b1c3701cddb22ea47d`, upstream git `b9ad1589`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `0.4.0+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `src/requests/valgrind.rs` | modified |

### crabgrind 0.4.0: stop reading past the 64-byte buffer in map_ip_to_srcloc

Outside Valgrind the client request leaves the buffer untouched, and CStr::from_ptr then
read past the 64 bytes if the caller's buffer held no NUL. Use CStr::from_bytes_until_nul,
which stays inside the buffer and returns None without a NUL. The unsafe block is gone;
the empty-location check is unchanged.

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`crabgrind` 0.4.0 does not cover `0.4.0+sovright.1`, and the reverse. cargo vet
cannot download `0.4.0+sovright.1` from crates.io (`inspect` and `diff` fail
with HTTP 404), so review this directory and its git history instead. cargo vet
does not notice changes to this directory that keep the same version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
