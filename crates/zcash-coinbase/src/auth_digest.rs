//! The auth data Merkle root used in block commitments (NU5+).
//!
//! Per-transaction auth digests come from [`crate::digest`].

use blake2b_simd::Params as Blake2bParams;

/// BLAKE2b-256 personalization for auth data Merkle tree nodes (ZIP 244).
pub const AUTH_DATA_HASH_PERSONALIZATION: &[u8; 16] = b"ZcashAuthDatHash";

/// Compute the auth data Merkle root from a list of per-transaction auth digests.
///
/// Uses a binary Merkle tree with BLAKE2b-256 personalized with `ZcashAuthDatHash`.
/// The leaf list is padded to the next power of two with `[0u8; 32]` leaves, as
/// ZIP 244 specifies ("padded with leaves having the 'null' hash value") and
/// Zakura computes it (`AuthDataRoot::from_iter` in `zakura-chain`). A single
/// leaf is the root.
pub fn compute_auth_data_root(tx_auth_digests: &[[u8; 32]]) -> [u8; 32] {
    assert!(!tx_auth_digests.is_empty(), "need at least one auth digest");

    // Pad to next power of two
    let n = tx_auth_digests.len().next_power_of_two();
    let mut layer: Vec<[u8; 32]> = Vec::with_capacity(n);
    layer.extend_from_slice(tx_auth_digests);
    layer.resize(n, [0u8; 32]);

    // Build tree bottom-up
    while layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks(2) {
            let mut data = Vec::with_capacity(64);
            data.extend_from_slice(&pair[0]);
            data.extend_from_slice(&pair[1]);

            let hash = Blake2bParams::new()
                .hash_length(32)
                .personal(AUTH_DATA_HASH_PERSONALIZATION)
                .hash(&data);
            let mut result = [0u8; 32];
            result.copy_from_slice(hash.as_bytes());
            next_layer.push(result);
        }
        layer = next_layer;
    }

    layer[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_data_merkle_root_single_tx() {
        let digest = [0x42u8; 32];
        let root = compute_auth_data_root(&[digest]);
        assert_eq!(root, digest);
    }

    #[test]
    fn auth_data_merkle_root_two_txs() {
        let d1 = [0x01u8; 32];
        let d2 = [0x02u8; 32];

        // Manual BLAKE2b of d1 || d2
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&d1);
        data.extend_from_slice(&d2);
        let expected = Blake2bParams::new()
            .hash_length(32)
            .personal(AUTH_DATA_HASH_PERSONALIZATION)
            .hash(&data);
        let mut expected_bytes = [0u8; 32];
        expected_bytes.copy_from_slice(expected.as_bytes());

        let root = compute_auth_data_root(&[d1, d2]);
        assert_eq!(root, expected_bytes);
    }

    /// Roots of the leaves `[i; 32]`, i = 1..=n, as ZIP 244 defines them and
    /// Zakura computes them (`AuthDataRoot::from_iter`, padding with `[0u8; 32]`).
    /// The values come from `notes/jd-auth-root-oracle.py`, a separate Python
    /// implementation, not from this module.
    #[test]
    fn auth_data_root_matches_zip_244_for_any_leaf_count() {
        for (n, expected) in [
            (
                1,
                "0101010101010101010101010101010101010101010101010101010101010101",
            ),
            (
                2,
                "754f093fbd3f95959470193b4ecb0c1c4a836b644d8a3fe0506ef92bbee2d490",
            ),
            (
                3,
                "63ff4fbeadfc7fc7e7eafecd624b59f292c84c3fda5662f9ffcf5e9b041ccc21",
            ),
            (
                5,
                "8e21cedae70e9db0db062224d753920c37ab33bc40d00980993152a45765445c",
            ),
            (
                6,
                "a9067618db0df9a6f1a38c005bb39b97652c05c4f6ace48de6dcb304491397b2",
            ),
        ] {
            let leaves: Vec<[u8; 32]> = (1..=n).map(|i| [i as u8; 32]).collect();
            assert_eq!(
                hex::encode(compute_auth_data_root(&leaves)),
                expected,
                "{n} leaves"
            );
        }
    }

    #[test]
    fn auth_data_merkle_root_pads_to_power_of_two() {
        let d1 = [0x01u8; 32];
        let d2 = [0x02u8; 32];
        let d3 = [0x03u8; 32];

        // 3 digests are padded to 4 with a null leaf (ZIP 244)
        // Layer 0: [d1, d2, d3, 0]
        // Layer 1: [H(d1||d2), H(d3||0)]
        // Root: H(H(d1||d2) || H(d3||0))

        let hash_pair = |a: &[u8; 32], b: &[u8; 32]| -> [u8; 32] {
            let mut data = Vec::with_capacity(64);
            data.extend_from_slice(a);
            data.extend_from_slice(b);
            let h = Blake2bParams::new()
                .hash_length(32)
                .personal(AUTH_DATA_HASH_PERSONALIZATION)
                .hash(&data);
            let mut result = [0u8; 32];
            result.copy_from_slice(h.as_bytes());
            result
        };

        let left = hash_pair(&d1, &d2);
        let right = hash_pair(&d3, &[0u8; 32]);
        let expected = hash_pair(&left, &right);

        let root = compute_auth_data_root(&[d1, d2, d3]);
        assert_eq!(root, expected);
    }
}
