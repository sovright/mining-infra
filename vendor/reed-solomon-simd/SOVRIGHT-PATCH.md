# Sovright patch of reed-solomon-simd 3.1.0

This is the crates.io package `reed-solomon-simd` 3.1.0 (package sha256
`cffef0520d30fbd4151fb20e262947ae47fb0ab276a744a19b6398438105a072`, upstream git `df1b4fee`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is unchanged, so the
patch applies to the existing requirements.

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

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
