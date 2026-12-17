# Sovright patch of const-hex 1.20.0

This is the crates.io package `const-hex` 1.20.0 (package sha256
`dec64a10a1f3012c9950a1759c99e09444a61087441a9b1ced0039c21365f859`, upstream git `ff37dd69`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `1.20.0+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `src/buffer.rs` | modified |
| `src/traits.rs` | modified |

### const-hex 1.20.0: make Buffer::as_mut_byte_array unsafe; sound Vec<i8> decode

- as_mut_byte_array let safe code write non-UTF-8 bytes that as_str later returns via
  from_utf8_unchecked. It is now `unsafe fn`, like the existing as_mut_bytes.
- FromHex for Vec<i8> transmuted Vec<u8> to Vec<i8>; it now rebuilds the Vec with
  ManuallyDrop and Vec::from_raw_parts.

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`const-hex` 1.20.0 does not cover `1.20.0+sovright.1`, and the reverse. cargo
vet cannot download `1.20.0+sovright.1` from crates.io (`inspect` and `diff`
fail with HTTP 404), so review this directory and its git history instead. cargo
vet does not notice changes to this directory that keep the same version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with an equivalent fix.
