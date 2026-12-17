//! The mainnet NU8 activation block through the sidecar's short-ID submission
//! path, with one of its v7 transactions as the short ID. The NU8 counterpart
//! of `nu7_relay_path_tests`. Isolated qualification only; no production code
//! is changed.
//!
//! The body of a short-ID block is checked in `sovright_relay`'s reconstructor.
//! All-prefilled compact blocks and raw segments reach the same rule by their own
//! paths, so nothing here makes a claim about them. "Submitted" means the
//! counting submitter was called; no node accepts anything in these tests.
//!
//! There are no FEC tests here: this block's all-prefilled compact block does
//! not fit one 10+3 group (each shard would exceed the payload limit), so the
//! bridge sends it as raw segments. 10+3 recovery is covered with the NU7 block.
use sha2::{Digest, Sha256};
use sovright_relay::{BlockBodyError, parse_block_body, txid_from_tx_bytes};
use sovright_relay_sidecar::submit::{
    RelayBlockError, SubmissionOutcome, SubmitBlock, SubmitBlockMode, SubmitFuture,
    handle_relay_compact_block_with_mempool,
};

use super::nu7_fixture::{Nu7Fixture, tx_cache};
use super::nu8_mainnet_block_tests::Nu8Block;
use crate::block::compact_block_from_parsed_with_tx_cache;
use crate::wtxid::{TX_READER_BRANCH_HINT, wtxid_from_tx_bytes};

/// Block position of the v7 transaction that travels as the short ID: the
/// first non-coinbase v7, which spends from Ironwood to a post-quantum output.
const SHORT_ID_SLOT: usize = 2;

/// Records every block it is asked to submit. It is not a node.
#[derive(Default)]
struct CountingSubmit {
    submitted: std::sync::Mutex<Vec<String>>,
}

impl CountingSubmit {
    fn submitted(&self) -> Vec<String> {
        self.submitted.lock().unwrap().clone()
    }
}

impl SubmitBlock for CountingSubmit {
    fn submit_block<'a>(&'a self, block_hex: &'a str) -> SubmitFuture<'a> {
        self.submitted.lock().unwrap().push(block_hex.to_owned());
        Box::pin(async move { Ok(None) })
    }
}

fn v7_transaction() -> Vec<u8> {
    let tx = Nu8Block::load().transactions()[SHORT_ID_SLOT].clone();
    assert_eq!(&tx[..4], &[0x07, 0x00, 0x00, 0x80]);
    tx
}

fn v7_wtxid() -> sovright_relay::WtxId {
    wtxid_from_tx_bytes(&v7_transaction(), TX_READER_BRANCH_HINT).unwrap()
}

fn txid_display(tx: &[u8]) -> String {
    sovright_relay::merkle::display_hex(&txid_from_tx_bytes(tx))
}

/// The NU8 block in cached compact form (the v7 transaction as a short ID,
/// everything else prefilled) through the sidecar's short-ID handler in live
/// mode. `entry`, if any, sits in the receiver's cache under the v7
/// transaction's wtxid, the way a mis-keyed tx-feed record would.
async fn submit_short_id_block(
    entry: Option<Vec<u8>>,
) -> (Result<SubmissionOutcome, RelayBlockError>, Vec<String>) {
    let block = Nu8Block::load();
    let origin = tx_cache();
    origin.insert(v7_wtxid(), v7_transaction());
    let parsed = parse_block_body(block.raw.clone()).unwrap();
    let compact = compact_block_from_parsed_with_tx_cache(&parsed, &origin).unwrap();
    assert_eq!(
        compact.short_ids.len(),
        1,
        "the v7 transaction must travel as a short ID"
    );

    let receiver = tx_cache();
    if let Some(bytes) = entry {
        receiver.insert(v7_wtxid(), bytes);
    }
    let submitter = CountingSubmit::default();
    let outcome = handle_relay_compact_block_with_mempool(
        &submitter,
        &compact,
        SubmitBlockMode::Live,
        &receiver,
    )
    .await;
    (outcome, submitter.submitted())
}

fn assert_body_rejected(
    outcome: Result<SubmissionOutcome, RelayBlockError>,
    submitted: &[String],
    expected: BlockBodyError,
) {
    match outcome {
        Err(RelayBlockError::InvalidBlockBody(error)) => assert_eq!(error, expected),
        other => panic!("expected {expected:?}, got {other:?}"),
    }
    assert!(
        submitted.is_empty(),
        "a rejected block reached submit_block"
    );
}

#[tokio::test]
async fn nu8_short_id_block_with_the_right_v7_transaction_is_submitted_once() {
    let (outcome, submitted) = submit_short_id_block(Some(v7_transaction())).await;

    assert!(
        matches!(outcome, Ok(SubmissionOutcome::Submitted { .. })),
        "{outcome:?}"
    );
    assert_eq!(submitted, vec![hex::encode(Nu8Block::load().raw)]);
}

/// Missing data prepares a getblocktxn request; the sidecar does not send it
/// from this path, and nothing is submitted.
#[tokio::test]
async fn nu8_short_id_block_without_the_v7_transaction_prepares_a_request() {
    let (outcome, submitted) = submit_short_id_block(None).await;

    match outcome {
        Ok(SubmissionOutcome::NeedsTransactions {
            request,
            missing_indexes,
            ..
        }) => {
            assert_eq!(request.indexes, vec![SHORT_ID_SLOT as u16]);
            assert_eq!(missing_indexes, 1);
        }
        other => panic!("expected NeedsTransactions, got {other:?}"),
    }
    assert!(submitted.is_empty());
}

/// Truncated bytes cannot be parsed. The txid helper would fall back to sha256d
/// of them, but the reader refuses them first, so the reason names the slot.
#[tokio::test]
async fn nu8_truncated_v7_transaction_is_refused_by_the_reader() {
    let truncated = v7_transaction()[..4096].to_vec();
    assert_eq!(wtxid_from_tx_bytes(&truncated, TX_READER_BRANCH_HINT), None);
    let sha256d: [u8; 32] = Sha256::digest(Sha256::digest(&truncated)).into();
    assert_eq!(txid_from_tx_bytes(&truncated), sha256d);

    let (outcome, submitted) = submit_short_id_block(Some(truncated)).await;
    assert_body_rejected(
        outcome,
        &submitted,
        BlockBodyError::Transaction {
            index: SHORT_ID_SLOT,
        },
    );
}

/// Byte 210 lies in the first Ironwood action's `cmx` (bytes 199..=230), which
/// is effecting data: the transaction still parses, but its txid changes.
#[tokio::test]
async fn nu8_v7_effecting_data_change_fails_the_merkle_check() {
    let original = v7_transaction();
    let mut changed = original.clone();
    changed[210] ^= 0x01;
    assert!(wtxid_from_tx_bytes(&changed, TX_READER_BRANCH_HINT).is_some());
    assert_ne!(txid_display(&changed), txid_display(&original));

    let (outcome, submitted) = submit_short_id_block(Some(changed)).await;
    assert_body_rejected(outcome, &submitted, BlockBodyError::MerkleMismatch);
}

/// The block's next v7 transaction (slot 3), under slot 2's key. The rebuilt
/// body then holds that transaction twice, so the duplicate check rejects it
/// at slot 3 before the Merkle check runs.
#[tokio::test]
async fn nu8_the_next_v7_transaction_under_the_key_repeats_its_txid() {
    let other = Nu8Block::load().transactions()[SHORT_ID_SLOT + 1].clone();
    assert_eq!(&other[..4], &[0x07, 0x00, 0x00, 0x80]);
    assert_ne!(other, v7_transaction());

    let (outcome, submitted) = submit_short_id_block(Some(other)).await;
    assert_body_rejected(
        outcome,
        &submitted,
        BlockBodyError::DuplicateTxid {
            index: SHORT_ID_SLOT + 1,
        },
    );
}

/// A real NU7 v5 transaction: rejected as a different transaction, not for
/// its pre-NU8 branch.
#[tokio::test]
async fn nu8_nu7_v5_transaction_under_the_v7_key_fails_the_merkle_check() {
    let v5 = Nu7Fixture::load().v5_transaction();
    assert_eq!(&v5[..4], &[0x05, 0x00, 0x00, 0x80]);
    assert_eq!(
        u32::from_le_bytes(v5[8..12].try_into().unwrap()),
        0x7719_0ad9
    );

    let (outcome, submitted) = submit_short_id_block(Some(v5)).await;
    assert_body_rejected(outcome, &submitted, BlockBodyError::MerkleMismatch);
}

/// Documents that `known_gap_nu7_auth_only_change_passes_the_body_check` holds
/// for v7 too; it is not a guarantee to preserve. The Ironwood proof (bytes
/// 1785..=9048) is authorizing data (ZIP 248): changing one of its bytes keeps
/// the txid, so the body check passes and the altered block is submitted.
/// Whichever layer gains authorization or block-commitment verification, this
/// expectation is re-evaluated then.
#[tokio::test]
async fn known_gap_nu8_proof_only_change_passes_the_body_check() {
    let original = v7_transaction();
    let mut altered = original.clone();
    altered[5000] ^= 0x01;
    assert_eq!(txid_display(&altered), txid_display(&original));
    let altered_wtxid = wtxid_from_tx_bytes(&altered, TX_READER_BRANCH_HINT)
        .expect("the altered transaction still parses");
    assert_ne!(altered_wtxid, v7_wtxid(), "the auth digest changed");

    let (outcome, submitted) = submit_short_id_block(Some(altered)).await;

    assert!(
        matches!(outcome, Ok(SubmissionOutcome::Submitted { .. })),
        "{outcome:?}"
    );
    assert_eq!(submitted.len(), 1);
    let raw = Nu8Block::load().raw;
    let sent = hex::decode(&submitted[0]).unwrap();
    assert_eq!(sent.len(), raw.len());
    let differing = sent
        .iter()
        .zip(&raw)
        .filter(|(sent, raw)| sent != raw)
        .count();
    assert_eq!(differing, 1, "only the altered proof byte differs");
}
