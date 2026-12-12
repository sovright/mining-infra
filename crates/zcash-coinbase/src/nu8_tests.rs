//! v7 (ZIP 248, NU8) coinbase parsing and tag injection, checked against the
//! Zakura v7 vectors that `sovright-relay` keeps and against `zcash_primitives`.

use crate::builder::{
    BuilderError, MAX_COINBASE_DATA_LEN, build_coinbase, replace_v7_coinbase_outputs,
    v7_coinbase_legacy_outputs,
};
use crate::digest;
use crate::tx_parse::{ParseError, parse_transaction};
use zcash_primitives::transaction::Transaction;
use zcash_primitives::transaction::bytes::{
    TransactionBodyBytes, TransactionBytes, V7EffectBundleBytes,
};
use zcash_protocol::consensus::BranchId;

struct Vector {
    bundles: String,
    tx: Vec<u8>,
    txid: [u8; 32],
    auth_digest: [u8; 32],
}

fn vectors() -> Vec<Vector> {
    let listed: serde_json::Value = serde_json::from_str(include_str!(
        "../../sovright-relay/tests/fixtures/zakura_v7_vectors.json"
    ))
    .unwrap();
    let hash = |v: &serde_json::Value| -> [u8; 32] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    listed["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Vector {
            bundles: v["bundles"].as_str().unwrap().to_owned(),
            tx: hex::decode(v["tx"].as_str().unwrap()).unwrap(),
            txid: hash(&v["txid"]),
            auth_digest: hash(&v["auth_digest"]),
        })
        .collect()
}

fn read(raw: &[u8]) -> Transaction {
    Transaction::read(raw, BranchId::Nu8).unwrap()
}

fn is_coinbase(vector: &Vector) -> bool {
    parse_transaction(&vector.tx)
        .unwrap()
        .v7
        .unwrap()
        .coinbase
        .is_some()
}

/// Everything in a v7 transaction except the coinbase bundle's `coinbaseData`,
/// as the `zcash_primitives` byte layer reads it.
fn everything_but_coinbase_data(raw: &[u8]) -> Vec<String> {
    let tx = TransactionBytes::read(raw).unwrap();
    let mut parts = vec![
        format!("{:?}", tx.raw_consensus_branch_id()),
        format!("{:?}", tx.expiry_height()),
    ];
    let TransactionBodyBytes::V7(body) = tx.body() else {
        panic!("not a v7 body");
    };
    parts.push(format!("{:?}", body.value_pool_deltas()));
    parts.push(format!("{:?}", body.auth_bundles()));
    for bundle in body.effect_bundles() {
        parts.push(match bundle {
            V7EffectBundleBytes::Coinbase(coinbase) => format!(
                "{:?} {} {:?} {:?}",
                coinbase.block_height(),
                coinbase.block_subsidy(),
                coinbase.lockbox_deposits(),
                coinbase.miner_signals()
            ),
            other => format!("{other:?}"),
        });
    }
    parts
}

#[test]
fn every_zakura_v7_vector_parses_with_the_fields_zcash_primitives_reads() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 8);
    for vector in &vectors {
        let parsed = parse_transaction(&vector.tx).expect(&vector.bundles);
        let tx = read(&vector.tx);

        assert_eq!(parsed.version, 7, "{}", vector.bundles);
        assert!(parsed.is_overwinter_plus);
        assert_eq!(
            parsed.consensus_branch_id,
            Some(u32::from(tx.consensus_branch_id()))
        );
        assert_eq!(parsed.lock_time, tx.lock_time());
        assert_eq!(parsed.expiry_height, Some(u32::from(tx.expiry_height())));
        assert_eq!(parsed.raw, vector.tx);
        assert_eq!(parsed.input0_script_span, None, "no v4-v6 splice for v7");
        assert_eq!(parsed.outputs_span, None, "no v4-v6 splice for v7");
        assert_eq!(parsed.trailing_data_offset, None);

        let v7 = parsed.v7.as_ref().expect("v7 fields");
        let transparent = tx.transparent_bundle();
        assert_eq!(
            parsed.inputs.len(),
            transparent.map_or(0, |b| b.vin().len())
        );
        assert_eq!(
            parsed.outputs.len(),
            transparent.map_or(0, |b| b.vout().len())
        );
        assert_eq!(
            v7.pq_input_count,
            transparent.map_or(0, |b| b.pq_inputs().len())
        );
        assert_eq!(
            v7.pq_output_values.len(),
            transparent.map_or(0, |b| b.pq_outputs().len())
        );
        if let Some(bundle) = transparent {
            for (ours, theirs) in parsed.outputs.iter().zip(bundle.vout()) {
                assert_eq!(ours.value, u64::from(theirs.value()));
                assert_eq!(ours.script_pubkey, theirs.script_pubkey().0.0);
            }
            for (ours, theirs) in v7.pq_output_values.iter().zip(bundle.pq_outputs()) {
                assert_eq!(*ours, u64::from(theirs.value()));
            }
        }
        match (&v7.coinbase, tx.coinbase_bundle()) {
            (Some(ours), Some(theirs)) => {
                assert_eq!(ours.block_height, u32::from(theirs.block_height()));
                assert_eq!(ours.coinbase_data, theirs.coinbase_data());
            }
            (None, None) => {}
            _ => panic!("coinbase bundle mismatch: {}", vector.bundles),
        }

        // The digests JD uses for v7 are the ones Zakura publishes.
        assert_eq!(digest::txid(&vector.tx).unwrap(), vector.txid);
        assert_eq!(digest::auth_digest(&vector.tx).unwrap(), vector.auth_digest);
    }
}

#[test]
fn the_zakura_vectors_hold_three_coinbases() {
    assert_eq!(vectors().iter().filter(|v| is_coinbase(v)).count(), 3);
}

#[test]
fn injecting_the_coinbase_data_a_v7_coinbase_already_has_writes_it_back_byte_for_byte() {
    for vector in vectors().iter().filter(|v| is_coinbase(v)) {
        let data = parse_transaction(&vector.tx)
            .unwrap()
            .v7
            .unwrap()
            .coinbase
            .unwrap()
            .coinbase_data;
        let built = build_coinbase(&vector.tx, &data).unwrap();
        assert_eq!(built.tx_bytes, vector.tx, "{}", vector.bundles);
        assert_eq!(built.txid, vector.txid);
    }
}

#[test]
fn a_v7_tag_replaces_coinbase_data_and_keeps_every_other_field() {
    let tag = b"/Sovright/";
    for vector in vectors().iter().filter(|v| is_coinbase(v)) {
        let before = parse_transaction(&vector.tx).unwrap();
        let built = build_coinbase(&vector.tx, tag).unwrap();
        let after = parse_transaction(&built.tx_bytes).unwrap();
        let (b7, a7) = (before.v7.unwrap(), after.v7.unwrap());
        let (bc, ac) = (b7.coinbase.unwrap(), a7.coinbase.unwrap());

        assert_eq!(ac.coinbase_data, tag);
        assert_eq!(ac.block_height, bc.block_height);
        assert_eq!(a7.pq_output_values, b7.pq_output_values);
        assert_eq!(a7.pq_input_count, b7.pq_input_count);
        assert_eq!(after.outputs.len(), before.outputs.len());
        for (a, b) in after.outputs.iter().zip(&before.outputs) {
            assert_eq!((a.value, &a.script_pubkey), (b.value, &b.script_pubkey));
        }
        assert_eq!(after.consensus_branch_id, before.consensus_branch_id);
        assert_eq!(after.expiry_height, before.expiry_height);
        assert_eq!(
            everything_but_coinbase_data(&built.tx_bytes),
            everything_but_coinbase_data(&vector.tx),
            "{}",
            vector.bundles
        );

        // The tagged coinbase is a valid transaction, the reported txid is its
        // txid, and the txid commits to the new coinbase data.
        read(&built.tx_bytes);
        assert_eq!(built.txid, digest::txid(&built.tx_bytes).unwrap());
        assert_ne!(built.txid, vector.txid);
    }
}

#[test]
fn a_v7_tag_longer_than_zip_248_allows_is_refused() {
    let vector = vectors().into_iter().find(is_coinbase).unwrap();
    build_coinbase(&vector.tx, &[0x2f; MAX_COINBASE_DATA_LEN]).unwrap();
    let err = build_coinbase(&vector.tx, &[0x2f; MAX_COINBASE_DATA_LEN + 1]).unwrap_err();
    assert!(
        matches!(err, BuilderError::CoinbaseDataTooLarge(n) if n == MAX_COINBASE_DATA_LEN + 1),
        "{err}"
    );
}

#[test]
fn a_v7_transaction_without_a_coinbase_bundle_takes_no_tag() {
    let vector = vectors().into_iter().find(|v| !is_coinbase(v)).unwrap();
    let err = build_coinbase(&vector.tx, b"/Sovright/").unwrap_err();
    assert!(matches!(err, BuilderError::NotV7Coinbase), "{err}");
}

fn a_v7_coinbase() -> Vec<u8> {
    vectors().into_iter().find(is_coinbase).unwrap().tx
}

#[test]
fn bytes_after_a_v7_transaction_are_refused() {
    let mut raw = a_v7_coinbase();
    raw.push(0);
    assert!(matches!(
        parse_transaction(&raw),
        Err(ParseError::V7TrailingBytes(1))
    ));
}

#[test]
fn a_v7_header_without_the_overwinter_flag_is_refused() {
    let mut raw = a_v7_coinbase();
    raw[3] &= 0x7f;
    assert!(matches!(
        parse_transaction(&raw),
        Err(ParseError::MissingOverwinterFlag(7))
    ));
}

#[test]
fn a_truncated_v7_transaction_is_refused() {
    let raw = a_v7_coinbase();
    assert!(matches!(
        parse_transaction(&raw[..raw.len() - 1]),
        Err(ParseError::V7(_))
    ));
}

#[test]
fn versions_past_7_stay_unsupported() {
    let mut raw = a_v7_coinbase();
    raw[0] = 8;
    assert!(matches!(
        parse_transaction(&raw),
        Err(ParseError::UnsupportedVersion(8))
    ));
}

#[test]
fn the_payout_validator_finds_a_legacy_output_of_a_v7_coinbase() {
    use crate::validator::CoinbaseValidator;
    let (vector, output) = vectors()
        .into_iter()
        .filter(is_coinbase)
        .find_map(|v| {
            let output = parse_transaction(&v.tx)
                .unwrap()
                .outputs
                .into_iter()
                .next()?;
            Some((v, output))
        })
        .expect("a Zakura v7 coinbase with a legacy transparent output");
    CoinbaseValidator::new(output.script_pubkey.clone(), output.value)
        .validate_payout_outputs(&vector.tx)
        .unwrap();
}

#[test]
fn the_payout_validator_does_not_count_post_quantum_outputs() {
    // A PQ output has a commitment, not a script, so a pool payout script can
    // only match a legacy output. Whether and how a pool should be paid through
    // a PQ output is not decided here.
    use crate::validator::{CoinbaseError, CoinbaseValidator};
    let vector = vectors()
        .into_iter()
        .find(|v| v.bundles == "coinbase paying one PQ output")
        .unwrap();
    let parsed = parse_transaction(&vector.tx).unwrap();
    assert!(parsed.outputs.is_empty());
    assert_eq!(parsed.v7.unwrap().pq_output_values.len(), 1);
    let err = CoinbaseValidator::new(vec![0x76, 0xa9], 1)
        .validate_payout_outputs(&vector.tx)
        .unwrap_err();
    assert!(matches!(err, CoinbaseError::MissingPoolPayout(_)), "{err}");
}

/// The Zakura vector of a coinbase whose only effects are transparent outputs
/// and the coinbase bundle, so its miner reward is in a legacy output.
fn the_legacy_reward_coinbase() -> Vector {
    vectors()
        .into_iter()
        .find(|v| {
            v.bundles == "deltas: transparent, coinbase; effects: transparent, coinbase; auth: none"
        })
        .unwrap()
}

/// Everything in a v7 transaction except its legacy transparent outputs, as the
/// `zcash_primitives` byte layer reads it.
fn everything_but_legacy_outputs(raw: &[u8]) -> Vec<String> {
    let tx = TransactionBytes::read(raw).unwrap();
    let mut parts = vec![
        format!("{:?}", tx.raw_consensus_branch_id()),
        format!("{:?}", tx.expiry_height()),
    ];
    let TransactionBodyBytes::V7(body) = tx.body() else {
        panic!("not a v7 body");
    };
    parts.push(format!("{:?}", body.value_pool_deltas()));
    parts.push(format!("{:?}", body.auth_bundles()));
    for bundle in body.effect_bundles() {
        parts.push(match bundle {
            V7EffectBundleBytes::Transparent(effects) => format!(
                "{:?} {:?} {:?} {}",
                effects.inputs(),
                effects.pq_inputs(),
                effects.pq_outputs(),
                effects.lock_time()
            ),
            other => format!("{other:?}"),
        });
    }
    parts
}

#[test]
fn the_legacy_outputs_a_v7_coinbase_has_are_written_back_byte_for_byte() {
    let vector = the_legacy_reward_coinbase();
    let outputs = v7_coinbase_legacy_outputs(&vector.tx).unwrap();
    assert!(!outputs.is_empty());
    let parsed = parse_transaction(&vector.tx).unwrap();
    assert_eq!(
        outputs,
        parsed
            .outputs
            .iter()
            .map(|o| (o.value, o.script_pubkey.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        replace_v7_coinbase_outputs(&vector.tx, &outputs).unwrap(),
        vector.tx
    );
}

#[test]
fn a_v7_output_rewrite_changes_the_outputs_and_the_txid_and_nothing_else() {
    let vector = the_legacy_reward_coinbase();
    let mut outputs = v7_coinbase_legacy_outputs(&vector.tx).unwrap();
    let pool_script = vec![0x76, 0xa9, 0x14, 0x5a, 0x5a, 0x5a, 0x5a, 0x88, 0xac];
    outputs[0].1 = pool_script.clone();

    let rewritten = replace_v7_coinbase_outputs(&vector.tx, &outputs).unwrap();
    assert_eq!(v7_coinbase_legacy_outputs(&rewritten).unwrap(), outputs);
    assert_eq!(
        everything_but_legacy_outputs(&rewritten),
        everything_but_legacy_outputs(&vector.tx)
    );

    // zcash_primitives still reads it, as the coinbase it was.
    let tx = read(&rewritten);
    assert_eq!(
        tx.transparent_bundle().unwrap().vout()[0]
            .script_pubkey()
            .0
            .0,
        pool_script
    );
    assert!(tx.coinbase_bundle().is_some());
    // The txid commits to the outputs; this coinbase has no authorizing data
    // that does, so its auth digest stays.
    assert_ne!(digest::txid(&rewritten).unwrap(), vector.txid);
    assert_eq!(digest::txid(&rewritten).unwrap(), *tx.txid().as_ref());
    assert_eq!(digest::auth_digest(&rewritten).unwrap(), vector.auth_digest);
}

#[test]
fn a_v7_output_rewrite_that_changes_the_total_is_refused() {
    let vector = the_legacy_reward_coinbase();
    let mut outputs = v7_coinbase_legacy_outputs(&vector.tx).unwrap();
    outputs[0].0 += 1;
    let err = replace_v7_coinbase_outputs(&vector.tx, &outputs).unwrap_err();
    assert!(
        matches!(err, BuilderError::V7OutputValueChanged { .. }),
        "{err}"
    );
}

#[test]
fn a_v7_coinbase_paying_through_a_post_quantum_output_takes_no_output_rewrite() {
    let vector = vectors()
        .into_iter()
        .find(|v| v.bundles == "coinbase paying one PQ output")
        .unwrap();
    for err in [
        v7_coinbase_legacy_outputs(&vector.tx).unwrap_err(),
        replace_v7_coinbase_outputs(&vector.tx, &[]).unwrap_err(),
    ] {
        assert!(
            matches!(
                err,
                BuilderError::V7RewardNotLegacy("it has post-quantum outputs")
            ),
            "{err}"
        );
    }
}

#[test]
fn a_v7_coinbase_with_a_shielded_bundle_takes_no_output_rewrite() {
    let vector = vectors()
        .into_iter()
        .find(|v| {
            v.bundles
                .starts_with("deltas: transparent, coinbase, Ironwood")
        })
        .unwrap();
    // It has legacy outputs, but the reward may be in the Ironwood bundle.
    assert!(!parse_transaction(&vector.tx).unwrap().outputs.is_empty());
    let err = v7_coinbase_legacy_outputs(&vector.tx).unwrap_err();
    assert!(
        matches!(
            err,
            BuilderError::V7RewardNotLegacy("it has an Ironwood bundle")
        ),
        "{err}"
    );
}

#[test]
fn a_v7_transaction_without_a_coinbase_bundle_takes_no_output_rewrite() {
    for vector in vectors().iter().filter(|v| !is_coinbase(v)) {
        let err = v7_coinbase_legacy_outputs(&vector.tx).unwrap_err();
        assert!(matches!(err, BuilderError::NotV7Coinbase), "{err}");
    }
}

/// The Zakura coinbase that pays its miner through a PQ output, with part of
/// that value moved to a legacy P2SH output, as a funding stream would be. The
/// transparent total, and so the value pool delta, is unchanged.
fn a_pq_reward_coinbase_with_a_legacy_funding_stream() -> Vec<u8> {
    use zcash_primitives::transaction::bytes::{
        PqOutputBytes, TransparentEffectsBytes, TransparentOutputBytes,
        TransparentOutputValueBytes, TransparentScriptBytes, V7TransactionBodyBytes,
    };

    let vector = vectors()
        .into_iter()
        .find(|v| v.bundles == "coinbase paying one PQ output")
        .unwrap();
    let tx = TransactionBytes::read(vector.tx.as_slice()).unwrap();
    let TransactionBodyBytes::V7(body) = tx.body() else {
        panic!("not a v7 body");
    };
    let funding_stream = 1_000;
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend_from_slice(&[0x33; 20]);
    p2sh.push(0x87);
    let effects = body
        .effect_bundles()
        .iter()
        .map(|bundle| match bundle {
            V7EffectBundleBytes::Transparent(effects) => {
                let reward = &effects.pq_outputs()[0];
                V7EffectBundleBytes::Transparent(TransparentEffectsBytes::from_parts(
                    effects.inputs().to_vec(),
                    vec![TransparentOutputBytes::from_parts(
                        TransparentOutputValueBytes::from_i64(funding_stream),
                        TransparentScriptBytes::from_bytes(p2sh.clone()),
                    )],
                    effects.pq_inputs().to_vec(),
                    vec![PqOutputBytes::from_parts(
                        TransparentOutputValueBytes::from_i64(
                            reward.value().to_i64() - funding_stream,
                        ),
                        reward.format(),
                        reward.scheme(),
                        reward.commitment().clone(),
                    )],
                    effects.lock_time(),
                ))
            }
            other => other.clone(),
        })
        .collect();
    let body = V7TransactionBodyBytes::from_parts(
        body.value_pool_deltas().to_vec(),
        effects,
        body.auth_bundles().to_vec(),
    )
    .unwrap();
    let mut raw = Vec::new();
    TransactionBytes::from_v7_parts(
        tx.raw_consensus_branch_id().unwrap(),
        tx.expiry_height(),
        body,
    )
    .unwrap()
    .write(&mut raw)
    .unwrap();
    raw
}

#[test]
fn a_pq_reward_coinbase_with_a_legacy_funding_stream_takes_no_output_rewrite() {
    let coinbase = a_pq_reward_coinbase_with_a_legacy_funding_stream();
    // zcash_primitives reads it as a coinbase whose first legacy output is the
    // funding stream, not the reward.
    let tx = read(&coinbase);
    assert!(tx.coinbase_bundle().is_some());
    let parsed = parse_transaction(&coinbase).unwrap();
    assert_eq!(parsed.outputs.len(), 1);
    assert_eq!(parsed.outputs[0].value, 1_000);
    assert_eq!(parsed.v7.unwrap().pq_output_values.len(), 1);

    let outputs = vec![(1_000, vec![0x76, 0xa9])];
    for err in [
        v7_coinbase_legacy_outputs(&coinbase).unwrap_err(),
        replace_v7_coinbase_outputs(&coinbase, &outputs).unwrap_err(),
    ] {
        assert!(
            matches!(
                err,
                BuilderError::V7RewardNotLegacy("it has post-quantum outputs")
            ),
            "{err}"
        );
    }
}
