# Sovright patch of blake2 0.11.0

This is the crates.io package `blake2` 0.11.0 (package sha256
`5b5d4d889834ee8ecfc0f8426ad30faf7cdcb10f741a8e6d7224d95325479f6f`, upstream git `fa308408`). The workspace uses it through
`[patch.crates-io]` in the root `Cargo.toml`. The version is `0.11.0+sovright.1`:
Cargo ignores build metadata when matching requirements, so the patch applies
to the existing requirements. blake2 0.10.6, also in the graph, is not patched.

The first commit adds the package unmodified. The commit after it applies the
change below and adds this file.

## What changed

| File | Status |
|---|---|
| `src/macros.rs` | modified |

### blake2 0.11.0: zeroize the stored MAC key on drop (backport of upstream 13ef7915)

- With the `zeroize` and `reset` features both enabled, the `Drop` impl of the
  MAC types (`Blake2bMac`, `Blake2sMac`) ran
  `if let Some(mut key_block) = self.key_block { key_block.zeroize(); }`.
  The key block is a `Copy` array, so this zeroized a copy and left the key in
  the struct field.
- The line now reads `if let Some(key_block) = self.key_block.as_mut()`, so the
  field itself is zeroized.
- The change is byte-identical to the `src/macros.rs` hunk of upstream commit
  `13ef79150e1b74efbd69e219b67902f98249841f` ("blake2: fix zeroization of
  `key_block` (#966)", 2026-12-01). As of 2026-12-15 no release contains it;
  crates.io's newest blake2 is 0.11.0. The upstream CHANGELOG entry is not
  copied.
- In this workspace blake2 0.11.0 is reached only through snow
  (sovright-noise), with no features enabled, so the changed line is not
  compiled today. The patch keeps the fix in place if a dependency later enables
  `zeroize` and `reset`.

## Known issues not changed here

These are off the Blake2s256 path this workspace uses and are still present
upstream:

- The MAC constructors panic instead of returning `Err` for some key, salt and
  persona lengths that their documentation says are errors (for example a
  BLAKE2s key of 33 or 64 bytes through `new_with_salt_and_personal`).
- `new_from_slice(&[])` treats an empty key as 64 zero bytes, not as unkeyed
  as RFC 7693 defines it.
- Copies of the key that `new_from_slice`, `new_with_salt_and_personal` and
  `Reset::reset` make on the stack are not zeroized, here or upstream (from the
  source; not measured).

## Supply-chain review

`supply-chain/config.toml` sets `audit-as-crates-io = true` for this crate, so
cargo vet checks it like a crates.io dependency instead of skipping it as
first-party code.

cargo vet compares versions including build metadata, so an audit of crates.io
`blake2` 0.11.0 does not cover `0.11.0+sovright.1`, and the reverse. cargo
vet cannot download `0.11.0+sovright.1` from crates.io (`inspect` and `diff`
fail with HTTP 404), so review this directory and its git history instead. cargo
vet does not notice changes to this directory that keep the same version.

## Dropping the patch

Remove this directory, its `[patch.crates-io]` entry, its `exclude` entry and
its `[policy]` entry once upstream publishes a release with this fix (the
upstream CHANGELOG lists it under 0.11.1).
