# Sovright patch of fixedbitset 0.5.9

This is the crates.io package `fixedbitset` 0.5.9 (package sha256
`5905ec755cc8386d7928353e4d356d2be3e89e81e5ca01fe630a1ca4d08dc175`, upstream git `c2aa9b71`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `0.5.9+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `src/serde_impl.rs` | modified |

### fixedbitset 0.5.9: validate serde input and canonicalize trailing bits

Deserialize (bincode and map forms) now:
- checks, before any allocation, that the data holds exactly ceil(length / BITS) blocks,
  so short data no longer panics and a huge length with little data is an error;
- clears bits at index >= length in the last block (canonical form).

A set whose last block carries such bits (possible through the safe
with_capacity_and_blocks and as_mut_slice) therefore deserializes to its canonical form:
same len, contains and count_ones, but unequal under ==, Hash and Ord to the source.
Serialization and the format are unchanged. In-memory sets are not touched.

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`fixedbitset` 0.5.9 does not cover `0.5.9+sovright.1`, and the reverse. cargo
vet cannot download `0.5.9+sovright.1` from crates.io (`inspect` and `diff` fail
with HTTP 404), so review this directory and its git history instead. cargo vet
does not notice changes to this directory that keep the same version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
