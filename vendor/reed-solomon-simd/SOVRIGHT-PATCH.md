# Sovright patch of reed-solomon-simd 3.1.0

This is the crates.io package `reed-solomon-simd` 3.1.0 (package sha256
`cffef0520d30fbd4151fb20e262947ae47fb0ab276a744a19b6398438105a072`, upstream git `df1b4fee`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `3.1.0+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `src/engine/engine_avx2.rs` | modified |
| `src/engine/engine_neon.rs` | modified |
| `src/engine/engine_ssse3.rs` | modified |
| `src/engine/utils.rs` | modified |

### reed-solomon-simd 3.1.0: check CPU support before running SIMD code

Avx2::new, Ssse3::new and Neon::new (and so Default) are safe and handed out engines
without checking the CPU, and <Engine>::eval_poly for those engines needs no engine value
at all. Both now check with the crate's own cpufeatures detection and panic with a clear
message if the feature is missing. The public API is unchanged.

## Local change: build script version check

`build.rs` passes the package version to `readme_rustdocifier::rustdocify`,
which requires every docs.rs URL in `README.md` to carry exactly that version.
With `3.1.0+sovright.1` the URLs (`https://docs.rs/reed-solomon-simd/3.1.0/...`)
no longer matched and the build failed with `WrongVersionInUrl`. `build.rs` now
passes the version without build metadata (`3.1.0`). The other checks are
unchanged: a docs.rs URL with another version, or without a version, still fails
the build.

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`reed-solomon-simd` 3.1.0 does not cover `3.1.0+sovright.1`, and the reverse.
cargo vet cannot download `3.1.0+sovright.1` from crates.io (`inspect` and
`diff` fail with HTTP 404), so review this directory and its git history
instead. cargo vet does not notice changes to this directory that keep the same
version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
