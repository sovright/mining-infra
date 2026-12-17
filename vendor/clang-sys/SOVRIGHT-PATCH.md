# Sovright patch of clang-sys 1.9.1

This is the crates.io package `clang-sys` 1.9.1 (package sha256
`157a8ba7b480713b56f4c09fd13fc3e0a22a5dfab8097ba61cbc5feef950788a`, upstream git `8844c212`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `1.9.1+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `src/lib.rs` | modified |

### clang-sys 1.9.1: pass CXIndexOptions to clang_createIndexWithOptions by pointer

libclang declares `CXIndex clang_createIndexWithOptions(const CXIndexOptions *options)`
(clang-c/Index.h, llvmorg-20.1.8, line 447). clang-sys 1.9.1 declared the parameter by
value, so every call passed the struct where libclang reads a pointer. The parameter is
now `*const CXIndexOptions`. Only the declaration behind feature clang_17_0 changes;
the struct layout already matches the C header on x86_64 Linux.

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`clang-sys` 1.9.1 does not cover `1.9.1+sovright.1`, and the reverse. cargo vet
cannot download `1.9.1+sovright.1` from crates.io (`inspect` and `diff` fail
with HTTP 404), so review this directory and its git history instead. cargo vet
does not notice changes to this directory that keep the same version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
