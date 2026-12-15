# Sovright patch of core-models 0.0.7

This is the crates.io package `core-models` 0.0.7 (package sha256
`ee3344d349528f449816cfa85e558c439bdca5a6d8a738cfb21e69f0b2b1952f`, upstream git `c5fb80f3`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `0.0.7+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `LICENSE` | added |
| `src/core_arch/x86.rs` | modified |
| `src/core_arch/x86/interpretations.rs` | modified |

### core-models 0.0.7: no SIMD in conversions, unsafe storeu, fix bsrli

- From conversions between BitVec and __m128i/__m256i used real AVX/SSE2 load and
  store intrinsics without checking the CPU; they are now byte-array transmutes.
- _mm_storeu_si128 wrote through a raw pointer from a safe fn; it is now `unsafe fn`
  with a Safety section, matching core::arch. Its existing length handling is unchanged.
- _mm256_bsrli_epi128 was wrong for shifts of 16 and more; backport of libcrux PR #1498.

### core-models 0.0.7: add the Apache-2.0 license text from libcrux

The published core-models-0.0.7.crate declares `license = "Apache-2.0"` but
carries no license file. Its source commit (.cargo_vcs_info.json) is
cryspen/libcrux c5fb80f37530ee9b2df9501ae5ff8cb4a973a4bd, path
crates/utils/core-models, which has no license file of its own either.
This adds that commit's repository-root LICENSE unchanged (git blob
b9000b9bdcba593e73aa283f9a7a7b4cc16e3d26, 10756 bytes, Apache License 2.0
with "Copyright 2023 Cryspen Sarl"). The libcrux tree at that commit has no
NOTICE file. No source file changes.

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`core-models` 0.0.7 does not cover `0.0.7+sovright.1`, and the reverse. cargo
vet cannot download `0.0.7+sovright.1` from crates.io (`inspect` and `diff` fail
with HTTP 404), so review this directory and its git history instead. cargo vet
does not notice changes to this directory that keep the same version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
