//! v5, v6 and v7 coinbases checked against digests that Zebra and Zakura
//! computed (see `fixtures/coinbases.json` for where each one comes from).

use sha2::{Digest, Sha256};
use zcash_coinbase::builder::{BuilderError, build_coinbase};
use zcash_coinbase::tx_parse::{TxOut, parse_transaction};
use zcash_coinbase::versioned;

fn fixtures() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/coinbases.json")).unwrap()
}

fn bytes(v: &serde_json::Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap()).unwrap()
}

/// A 32-byte digest stored in internal (wire) order.
fn internal(v: &serde_json::Value, key: &str) -> [u8; 32] {
    bytes(v, key).try_into().unwrap()
}

/// A 32-byte digest as the RPCs print it (reversed), returned in internal order.
fn from_rpc(v: &serde_json::Value, key: &str) -> [u8; 32] {
    let mut out = internal(v, key);
    out.reverse();
    out
}

fn sha256d_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(left);
    data[32..].copy_from_slice(right);
    Sha256::digest(Sha256::digest(data)).into()
}

#[test]
fn v5_template_coinbase_matches_zebra() {
    let f = &fixtures()["v5_mainnet_template"];
    let tx = bytes(f, "tx");
    assert!(versioned::is_versioned_tx(&tx));

    assert_eq!(versioned::txid(&tx).unwrap(), from_rpc(f, "txid_rpc"));
    assert_eq!(
        versioned::auth_data_leaf(&tx).unwrap(),
        from_rpc(f, "authdigest_rpc")
    );
    // The template has no other transactions, so Zebra's authdataroot is the
    // coinbase-only root.
    assert_eq!(
        versioned::coinbase_only_auth_data_root(&tx).unwrap(),
        from_rpc(f, "authdataroot_rpc")
    );

    let parsed = parse_transaction(&tx).unwrap();
    assert_eq!(parsed.version, 5);
    assert_eq!(parsed.inputs.len(), 1);
    assert!(!parsed.outputs.is_empty());
}

#[test]
fn v6_coinbase_matches_testnet_block() {
    let f = &fixtures()["v6_testnet_block_4465026"];
    let coinbase = bytes(f, "tx");
    let second = bytes(f, "second_tx");

    let coinbase_txid = versioned::txid(&coinbase).unwrap();
    let second_txid = versioned::txid(&second).unwrap();
    assert_eq!(coinbase_txid, from_rpc(f, "txid_rpc"));
    assert_eq!(second_txid, from_rpc(f, "second_txid_rpc"));
    assert_eq!(
        versioned::auth_data_leaf(&coinbase).unwrap(),
        from_rpc(f, "authdigest_rpc")
    );
    assert_eq!(
        versioned::auth_data_leaf(&second).unwrap(),
        from_rpc(f, "second_authdigest_rpc")
    );

    // The block header commits to both txids.
    assert_eq!(
        sha256d_pair(&coinbase_txid, &second_txid),
        internal(f, "header_merkle_root_internal")
    );

    let parsed = parse_transaction(&coinbase).unwrap();
    assert_eq!(parsed.version, 6);
    assert_eq!(parsed.inputs.len(), 1);
    assert!(!parsed.outputs.is_empty());
}

#[test]
fn v7_coinbases_match_zakura_vectors() {
    let all = fixtures();
    for name in ["v7_coinbase_transparent", "v7_coinbase_pq_output"] {
        let f = &all[name];
        let tx = bytes(f, "tx");
        assert_eq!(
            versioned::txid(&tx).unwrap(),
            internal(f, "txid_internal"),
            "{name}"
        );
        assert_eq!(
            versioned::auth_data_leaf(&tx).unwrap(),
            internal(f, "authdigest_internal"),
            "{name}"
        );
        let parsed = parse_transaction(&tx).unwrap();
        assert_eq!(parsed.version, 7, "{name}");
        // A v7 coinbase carries its height in the coinbase bundle, not an input.
        assert!(parsed.inputs.is_empty(), "{name}");
    }
}

#[test]
fn v7_coinbase_outputs_can_be_replaced() {
    let f = &fixtures()["v7_coinbase_transparent"];
    let tx = bytes(f, "tx");
    let mut outputs = parse_transaction(&tx).unwrap().outputs;
    assert!(!outputs.is_empty());

    // Pay output 0 to another script and split 1 zatoshi off to a new output,
    // the way the JD client does.
    outputs[0].script_pubkey = vec![0x51, 0x52, 0x53];
    outputs[0].value -= 1;
    outputs.push(TxOut {
        value: 1,
        script_pubkey: vec![0x54],
    });

    let rebuilt = versioned::with_transparent_outputs(&tx, &outputs).unwrap();
    let reparsed = parse_transaction(&rebuilt).unwrap();
    assert_eq!(reparsed.version, 7);
    assert_eq!(reparsed.outputs.len(), outputs.len());
    for (got, want) in reparsed.outputs.iter().zip(&outputs) {
        assert_eq!(got.value, want.value);
        assert_eq!(got.script_pubkey, want.script_pubkey);
    }
    assert_ne!(
        versioned::txid(&rebuilt).unwrap(),
        versioned::txid(&tx).unwrap()
    );
    // Changing only outputs leaves the authorizing data, and so the leaf, alone.
    assert_eq!(
        versioned::auth_data_leaf(&rebuilt).unwrap(),
        versioned::auth_data_leaf(&tx).unwrap()
    );

    // Writing the original outputs back gives the original bytes.
    let original = parse_transaction(&tx).unwrap().outputs;
    assert_eq!(
        versioned::with_transparent_outputs(&rebuilt, &original).unwrap(),
        tx
    );
}

#[test]
fn replacement_must_keep_the_output_total() {
    let f = &fixtures()["v7_coinbase_transparent"];
    let tx = bytes(f, "tx");
    let mut outputs = parse_transaction(&tx).unwrap().outputs;
    outputs[0].value += 1;
    assert!(versioned::with_transparent_outputs(&tx, &outputs).is_err());
}

/// The NU7 testnet coinbase pays its miner reward through an Ironwood action, and
/// that bundle's binding signature commits to the transparent outputs. Rewriting
/// them would leave a signature that no longer verifies, so it is refused.
#[test]
fn a_shielded_v6_coinbase_is_not_rewritten() {
    let f = &fixtures()["v6_testnet_block_4465026"];
    let tx = bytes(f, "tx");
    let mut outputs = parse_transaction(&tx).unwrap().outputs;
    outputs[0].script_pubkey = vec![0x51];

    let error = versioned::with_transparent_outputs(&tx, &outputs)
        .unwrap_err()
        .to_string();
    assert!(error.contains("Ironwood"), "{error}");
}

#[test]
fn trailing_bytes_are_rejected() {
    let f = &fixtures()["v7_coinbase_transparent"];
    let mut tx = bytes(f, "tx");
    tx.push(0);
    assert!(versioned::read(&tx).is_err());
    assert!(parse_transaction(&tx).is_err());
}

#[test]
fn pre_v5_leaf_is_the_placeholder() {
    let mut v4 = Vec::new();
    v4.extend_from_slice(&0x8000_0004u32.to_le_bytes());
    v4.extend_from_slice(&[0u8; 20]);
    assert!(!versioned::is_versioned_tx(&v4));
    assert_eq!(versioned::auth_data_leaf(&v4).unwrap(), [0xff; 32]);
}

#[test]
fn auth_data_root_pads_with_zero_leaves() {
    let leaf = |b: u8| [b; 32];
    let node = |l: &[u8; 32], r: &[u8; 32]| -> [u8; 32] {
        let h = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"ZcashAuthDatHash")
            .to_state()
            .update(l)
            .update(r)
            .finalize();
        h.as_bytes().try_into().unwrap()
    };
    assert_eq!(versioned::auth_data_root(&[leaf(7)]), leaf(7));
    let three = versioned::auth_data_root(&[leaf(1), leaf(2), leaf(3)]);
    assert_eq!(
        three,
        node(&node(&leaf(1), &leaf(2)), &node(&leaf(3), &[0u8; 32]))
    );
}

#[test]
fn pool_tag_injection_refuses_v5_and_later() {
    let all = fixtures();
    for (name, version) in [
        ("v5_mainnet_template", 5),
        ("v6_testnet_block_4465026", 6),
        ("v7_coinbase_transparent", 7),
    ] {
        let tx = bytes(&all[name], "tx");
        assert!(
            matches!(build_coinbase(&tx, b"/Sovright/"), Err(BuilderError::UnsupportedVersion(v)) if v == version),
            "{name}"
        );
    }
}
