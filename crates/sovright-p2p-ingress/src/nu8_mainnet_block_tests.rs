//! The mainnet NU8 activation block (height 3,685,000) through the parsers,
//! the compact and skeleton builders, and the authenticated relay into the
//! sidecar. The submitblock gateway test is in `submitblock_rpc.rs`. The NU8 counterpart of the real-block tests in `block.rs` and
//! `nu7_transport_tests`. Fixture provenance: `tests/fixtures/NU8.md`.
use sha2::{Digest, Sha256};
use sovright_relay::{
    CompactBlock, CompactBlockReconstructor, EquihashPowValidator, PowResult, PowValidator,
    ReconstructionResult, RelayPayload, TargetCheck, ZCASH_FULL_HEADER_SIZE,
    header_meets_stated_target, parse_block_body, reassemble_raw_block,
};
use sovright_relay_sidecar::mempool_sync::wtxid_from_display_hex;
use sovright_relay_sidecar::submit::{SubmissionOutcome, SubmitBlockMode, handle_relay_raw_block};
use zcash_equihash_validator::Target;
use zcash_protocol::consensus::BranchId;

use super::ForwardMode;
use super::nu7_fixture::tx_cache;
use crate::block::{
    compact_block_from_parsed, compact_block_from_parsed_with_tx_cache,
    compact_block_from_raw_block, skeleton_compact_block_from_parsed,
};
use crate::tx_cache::TxCache;
use crate::wtxid::{TX_READER_BRANCH_HINT, wtxid_from_tx_bytes};

/// NU8 consensus branch ID, as every versioned transaction in the block carries it.
const NU8_BRANCH_ID: u32 = 0x42e1_3092;

pub(super) struct Nu8Block {
    pub(super) raw: Vec<u8>,
    metadata: serde_json::Value,
}

impl Nu8Block {
    pub(super) fn load() -> Self {
        let raw =
            hex::decode(include_str!("../tests/fixtures/mainnet_nu8_3685000.hex").trim()).unwrap();
        let metadata: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/mainnet_nu8_3685000.json"))
                .unwrap();
        assert_eq!(hex::encode(Sha256::digest(&raw)), metadata["raw_sha256"]);
        assert_eq!(
            sovright_relay::consensus_block_hash_display(&raw[..ZCASH_FULL_HEADER_SIZE]),
            metadata["hash"]
        );
        Self { raw, metadata }
    }

    fn header(&self) -> &[u8] {
        &self.raw[..ZCASH_FULL_HEADER_SIZE]
    }

    /// A 32-byte field of the metadata, turned from display order into
    /// internal order.
    fn internal(&self, field: &str) -> [u8; 32] {
        let mut bytes: [u8; 32] = hex::decode(self.metadata[field].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        bytes.reverse();
        bytes
    }

    pub(super) fn transactions(&self) -> Vec<Vec<u8>> {
        parse_block_body(self.raw.clone())
            .unwrap()
            .transactions()
            .map(<[u8]>::to_vec)
            .collect()
    }
}

#[test]
fn the_activation_block_carries_real_proof_of_work() {
    let block = Nu8Block::load();
    assert_eq!(
        EquihashPowValidator.validate(block.header()),
        PowResult::Valid
    );
    assert_eq!(
        header_meets_stated_target(block.header(), &Target::mainnet_pow_limit()),
        TargetCheck::Met
    );
}

#[test]
fn every_transaction_is_versioned_for_nu8_and_the_coinbase_is_v7() {
    let block = Nu8Block::load();
    let transactions = block.transactions();
    assert_eq!(
        transactions.len(),
        block.metadata["transactions"].as_array().unwrap().len()
    );
    for (index, tx) in transactions.iter().enumerate() {
        let header = u32::from_le_bytes(tx[0..4].try_into().unwrap());
        assert!(header >> 31 == 1, "tx {index} is not overwintered");
        let version = header & 0x7fff_ffff;
        assert!(version >= 5, "tx {index} is v{version}");
        if index == 0 {
            assert_eq!(version, 7, "the coinbase");
        }
        assert_eq!(
            u32::from_le_bytes(tx[8..12].try_into().unwrap()),
            NU8_BRANCH_ID,
            "tx {index}"
        );
    }
}

#[test]
fn txids_match_the_node_and_rebuild_the_header_merkle_root() {
    let block = Nu8Block::load();
    let transactions = block.transactions();
    let txids: Vec<[u8; 32]> = transactions
        .iter()
        .map(|tx| sovright_relay::txid_from_tx_bytes(tx))
        .collect();
    for (txid, expected) in txids
        .iter()
        .zip(block.metadata["transactions"].as_array().unwrap())
    {
        assert_eq!(
            sovright_relay::merkle::display_hex(txid),
            expected["txid"].as_str().unwrap()
        );
    }
    let root = sovright_relay::merkle::merkle_root(&txids).unwrap();
    assert_eq!(root, block.internal("merkleroot"));
    assert_eq!(
        sovright_relay::merkle::header_merkle_root(block.header()),
        Some(root)
    );
    assert!(sovright_relay::merkle::transactions_match_merkle_root(
        block.header(),
        &transactions
    ));
}

#[test]
fn wtxids_match_the_node_whatever_the_branch_hint() {
    let block = Nu8Block::load();
    let expected = block.metadata["transactions"].as_array().unwrap();
    for (index, (tx, expected)) in block.transactions().iter().zip(expected).enumerate() {
        assert_eq!(
            tx.len() as u64,
            expected["size"].as_u64().unwrap(),
            "tx {index}"
        );
        assert_eq!(
            u64::from(u32::from_le_bytes(tx[0..4].try_into().unwrap()) & 0x7fff_ffff),
            expected["version"].as_u64().unwrap(),
            "tx {index}"
        );
        let wtxid = wtxid_from_tx_bytes(tx, TX_READER_BRANCH_HINT)
            .unwrap_or_else(|| panic!("tx {index} unreadable"));
        let oracle = wtxid_from_display_hex(
            expected["txid"].as_str().unwrap(),
            expected["authdigest"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(wtxid, oracle, "tx {index}");
        // The branch ID inside the transaction, not the hint, must decide.
        assert_eq!(
            wtxid_from_tx_bytes(tx, BranchId::Nu6_3),
            Some(wtxid),
            "tx {index}"
        );
    }
}

/// The raw-block reader of the submitblock gateway finds the same transaction
/// boundaries as the relay's block parser, including a v7 transaction followed
/// by a v6 one.
#[test]
fn the_gateway_raw_block_reader_finds_every_transaction_boundary() {
    let block = Nu8Block::load();
    let compact = compact_block_from_raw_block(&block.raw).unwrap();
    let transactions: Vec<Vec<u8>> = compact
        .prefilled_txs
        .iter()
        .map(|tx| tx.tx_data.clone())
        .collect();
    assert_eq!(transactions, block.transactions());
}

fn assert_exact_reconstruction(compact: &CompactBlock, receiver: &TxCache, raw: &[u8]) {
    let mut reconstructor = CompactBlockReconstructor::new(receiver);
    reconstructor.prepare(
        &sovright_relay::zcash_block_hash(&compact.header),
        compact.nonce,
    );
    match reconstructor.reconstruct(compact) {
        ReconstructionResult::Complete { transactions } => {
            let mut rebuilt = compact.header.clone();
            crate::wire::encode_compact_size(transactions.len() as u64, &mut rebuilt);
            for tx in transactions {
                rebuilt.extend(tx);
            }
            assert_eq!(rebuilt, raw);
        }
        other => panic!("NU8 reconstruction failed: {other:?}"),
    }
}

#[test]
fn full_compact_skeleton_and_cached_compact_rebuild_the_exact_block() {
    let block = Nu8Block::load();
    let parsed = parse_block_body(block.raw.clone()).unwrap();
    let non_coinbase = parsed.transactions().len() - 1;

    let full = compact_block_from_parsed(&parsed).unwrap();
    assert_exact_reconstruction(&full, &tx_cache(), &block.raw);

    let skeleton = skeleton_compact_block_from_parsed(&parsed, &tx_cache()).unwrap();
    assert_eq!(skeleton.prefilled_txs.len(), 1);
    assert_eq!(skeleton.short_ids.len(), non_coinbase);

    // Without the transactions the receiver reports every short ID unresolved.
    let receiver = tx_cache();
    let mut missing = CompactBlockReconstructor::new(&receiver);
    missing.prepare(
        &sovright_relay::zcash_block_hash(&skeleton.header),
        skeleton.nonce,
    );
    assert!(matches!(
        missing.reconstruct(&skeleton),
        ReconstructionResult::Incomplete { unresolved_short_ids, .. }
            if unresolved_short_ids.len() == non_coinbase
    ));

    for tx in parsed.transactions().skip(1) {
        receiver.insert(
            wtxid_from_tx_bytes(tx, TX_READER_BRANCH_HINT).unwrap(),
            tx.to_vec(),
        );
    }
    assert_exact_reconstruction(&skeleton, &receiver, &block.raw);
    let cached = compact_block_from_parsed_with_tx_cache(&parsed, &receiver).unwrap();
    assert_eq!(cached.short_ids.len(), non_coinbase);
    assert_exact_reconstruction(&cached, &receiver, &block.raw);
}

struct NeverSubmit;
impl sovright_relay_sidecar::submit::SubmitBlock for NeverSubmit {
    fn submit_block<'a>(&'a self, _: &'a str) -> sovright_relay_sidecar::submit::SubmitFuture<'a> {
        panic!("dry-run qualification must not submit")
    }
}

/// The loopback relay sends with 10+3 FEC shards. A block of this size does
/// not fit one compact relay object there, so the bridge sends raw segments,
/// as it does for the pre-NU8 mainnet fixture of similar size.
#[tokio::test]
async fn the_activation_block_crosses_authenticated_udp_to_a_sidecar_candidate() {
    use super::nu7_transport_tests::{BridgeMode, LoopbackRelay};
    let block = Nu8Block::load();
    let mut relay = LoopbackRelay::start(BridgeMode {
        compact_from_tx_cache: false,
        skeleton_first: false,
    })
    .await;
    let forwarded = relay.bridge.forward_block(&block.raw, None).await.unwrap();
    assert_eq!(forwarded.mode, ForwardMode::RawBlockSegments);
    let mut segments = Vec::new();
    let mut reassembled = None;
    let finished = relay
        .receive(|payload| {
            if let RelayPayload::RawBlockSegment(segment) = payload {
                segments.push(segment);
                reassembled = reassemble_raw_block(&segments).ok();
            }
            reassembled.is_some()
        })
        .await;
    relay.stop().await;
    assert!(finished, "relay delivery timed out");
    let reassembled = reassembled.unwrap();
    assert_eq!(reassembled, block.raw);
    let result = handle_relay_raw_block(&NeverSubmit, &reassembled, None, SubmitBlockMode::DryRun)
        .await
        .unwrap();
    let SubmissionOutcome::DryRun(candidate) = result else {
        panic!("unexpected submission outcome")
    };
    assert_eq!(hex::decode(candidate.block_hex).unwrap(), block.raw);
    assert_eq!(
        candidate.consensus_block_hash,
        block.metadata["hash"].as_str().unwrap()
    );
}
