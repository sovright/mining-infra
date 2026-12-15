# Sovright patch of minimal-lexical 0.2.1

This is the crates.io package `minimal-lexical` 0.2.1 (package sha256
`68354c5c6bd36d73ff3feceb05efa59b6acb7626617f4962be322a825e61f79a`, upstream git `e997c466`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `0.2.1+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `src/bigint.rs` | modified |
| `src/num.rs` | modified |

### minimal-lexical 0.2.1: fix shl_limbs capacity check and seal Float

- shl_limbs: `n + x.len() > x.capacity()` could overflow and allow an out-of-bounds
  write (upstream issue #18). Use the check from upstream PR #19:
  `n > x.capacity() - x.len()`.
- Float: the trait's constants drive unchecked table lookups, but any crate could
  implement it (upstream issue #10). Add a private supertrait so only f32 and f64 can.

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`minimal-lexical` 0.2.1 does not cover `0.2.1+sovright.1`, and the reverse.
cargo vet cannot download `0.2.1+sovright.1` from crates.io (`inspect` and
`diff` fail with HTTP 404), so review this directory and its git history
instead. cargo vet does not notice changes to this directory that keep the same
version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
