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
                        *reward.commitment(),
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

/// A real pre-v5 (Sapling v4) transaction, as `sovright-p2p-ingress` keeps it.
const V4_TX_HEX: &str = "0400008085202f89018f642996df1e93a6d79ae5baae3493f423ca6c82e99f3e8d9524fa78bcf16167000000006b483045022100b65e37229707d9cd483940d2ab8bdc0b74b12dda66d02dbdf36fd383b9602a5102204be7fd7a39a4a42dff071a5a2bc51b492d33f0bc394bc87861e1bcaaf2bac93b01210248e78bdc18f1a83110c12e4008b764026961b168fe8d5a8d947efe6af83cc88effffffff01f0f27018020000001976a914a284d0511d0e520d36f444a36c10bf54b4b017cd88ac00000000d7450400000000000000000000000100ca9a3b0000000000000000000000001331a3059e66aa6ca97a62f56ea234207568566f6971b3722ae0dd82c00399692aacb5fb12ac580ac26624a8cf0a904cd6f4bfea55625205cb58f06b1c197423280deac74eea97598c4314d899a4fd85311e046257d2d4c297f1406cf709d92a8607f7698d45fe9f41dea3a0571c5da5cfa78e18ebf580c36179d9d6e6320a348f146c407adab4cb310392a5f5b5ab283b78343ba91abc7c4bfe23a3dbaf8037c676e595a26574b1813bc2bf2d2e911f6f3abb0ba6bcac7a2901fbdce65fb07b5636017ef14dff44cdeea730477294f2f8619bd3d5e6be4898bf8d39c0e0eae5a36864625206b9a8f9940bf16650def7926eb0db43b7d7615e4774cf109482f2e807fee6c0c884e8314c67c5d85f4c229cdeab1e964cf0c1adcb47cebfc7c067a0f3c806814a285edbb624f4710629098944ac75e7c9cbc56bd0a029e1110eac60cb4077ebf108fe3e67cd061391e5d6916d5f41c02b8914c12cf605db7d959226e2e8ff71263b9af4c59b0f4db315b74ca2b0b7d25213d5293954c3e51172370fb6c35abe9ce36ef253e3a72e19dac9bd7362c44992974215c82cb90c99488dbde11963e857cea6b81b8eaae34b7cf5a97d6b60d49fdfa20f5f3c120ef382ca2469604fb0c6842c6d4fae9661665b5cbc612cef132f88fb7da393f356e3ad13fc3557980a7734231453e44079042fb432f55e751484d5d6d30fbc4f999013d5d4f2fb62f7144e8dcd2ae59546cc4379ad9f1859ef80dec66b1a9b0b7fd2c47bd38302d29c31990329a895876ed1d84db757856e75ce9a1dc7c7472bc218fb8d7c7d028bb02f10efe7fe6a8c9ce034fea66b909c8d4126251c7d6e54f4cfc778cd4f0e0bad1096176f2dd45c45cbe15e118f90ff2545f832f23698f2c9531b52655a4c0c8953559928eedfc756c365cf929b8447dcdc7d823849e02ff68b6278d7542ce0f1070bb1ad913c1a353625f5d35b14cfec84a633d7fe25256dcffe92f9a6f0fe00caaaa5b39cc2ab06768a42a5b40083cea01c96b3e68d0f6a587eaf2da6fdadc82527f186a60471ce98e27d2b11efc47998f3030a7a2e5d0b0a7eb80f6bd0e4b9c8367c6c522d9415f8caec7b0a7318d53dce391cf7e7389c9a74aa6a4c217c288519af81ba2122ca0c5840cc02cf1bcf150cd3df33c0acfd0053e668b926561b924098d97aaab57ee1113df966a422ef9b014617bceef05fb6468e330e2dece3f375e98ef03e5b18a953e2301fccec86200ae432c9c12c30775437f3629714a9fabeb53289402b7fd386cef2b1146723a89d0f81651e00caea2f3ac9eefefb868d85ed2354f530fe38fe3a3a6aab47d42dc21329e3ad1b9d06c0c8d6537456f54ad0453f444175d87ef5cdd1694662e0a1e6e3632ed7a8e76bc7b1b5a418f086d340815ec398f092e97869f5e201c22c87918f766a3532eb9a4fc9acf196cbc2d0285119a4216d2581cd2d91bcdce868c468f6f34cf49e3a56ce249a2fd8cf36b01b0f77de722bbce267e3e5521688e65222235c91c263d80e28297e929d885b7b9c1a1654b2d0b87577c9a1c725f54415dc5f52dde0695f9f6dcb4b6ee3e3ea702904c11ff92f55534c7ef98ce793d74756a45d4e320a425e982d5b372d6a8d41fb86ba5164816832a481825c8c6ad7270969859e55d2367535060f99857065170466bdb70cb93ab2f9c0e293a0a919843bbf34c2fe61b0c3e32aa7078e83d4c1929e1e1d86141cdeb18920910975db3a7626820599630c423ade233d5d60685524e8d8032b861b4aad2002a8fd17c9282b825f02d353e291379ced00ebaa3c03e01d9c59f405099d1c3432bad06358d6b1942f0baf710998d10a22d155b0fe849952893126949ff92de3a4c2eeafdf688435e325d81c2ce008cf6c76030d4d46342ac3372c73986560c4ec35a6f649ef02c11936b7039bc6f5d09438dbe476251b5964b68f02eedff7a9e0ed3e3090965a22f2c552ce3b2b474fd2fc06b50927830a05a303faffd68482d7b78538432540dd3261ab759b6582129a7f18d801c54319ca52a3c6a3db635044d625e24038ad4277f8d5bf016035165f21b070e8169d657d6ed1fa7f8ed09b4e1d9ca2e51a24da55e43b3fca9859b2408c26aacbad749ebe882c31e7205e638bb7e2bfc8a3f1c02c0ca7bb9daaab7fcbf845d8002c3de79924dcaadc24bdc0082f4a6b61876f3192a881f59a682d273685d4795c9bd7cccf49de34443a9f9cb35bbf254c50611b7c1324b11094667b6b608c39d1252cebcc4877ceea76e19b842b67f626743fab297776cc9cf79e90e8fce1001790c2e7d5c958647cca5d3397d20afcf29ba44f62a7c62e908d848d81a79fadbb370aba93b03e41d4bc49e299d6d33faf869f36371414ce646fc2ca6dcff55a6e0639d50caeb114c418c626b86715436481d1928d55a756a603e7110c3afe963c2b29a478f9d4397b885a67b093a345796219c111b7e94db390aa4bb76b66a534e5e2679b27db5f95fd09a36b05";

#[test]
fn block_auth_digests_are_zakuras_for_v7_and_the_placeholder_for_v4() {
    let others: Vec<Vector> = vectors().into_iter().filter(|v| !is_coinbase(v)).collect();
    let v4 = hex::decode(V4_TX_HEX).unwrap();
    let mut transactions: Vec<Vec<u8>> = others.iter().map(|v| v.tx.clone()).collect();
    transactions.push(v4);
    let digests = digest::block_auth_digests(&transactions).unwrap();
    let mut expected: Vec<[u8; 32]> = others.iter().map(|v| v.auth_digest).collect();
    expected.push([0xFF; 32]);
    assert_eq!(digests, expected);
}

#[test]
fn a_block_transaction_that_does_not_parse_is_refused_with_its_index() {
    let good = vectors().into_iter().find(|v| !is_coinbase(v)).unwrap().tx;
    let mut trailing = good.clone();
    trailing.push(0);
    let truncated = good[..good.len() - 1].to_vec();
    let mut v4_truncated = hex::decode(V4_TX_HEX).unwrap();
    v4_truncated.truncate(40);
    for (bad, what) in [
        (trailing, "trailing"),
        (truncated, "truncated"),
        (v4_truncated, "v4"),
    ] {
        let err = digest::block_auth_digests(&[good.clone(), bad]).unwrap_err();
        assert!(
            matches!(err, digest::DigestError::BlockTransaction { index: 1, .. }),
            "{what}: {err}"
        );
    }
}
