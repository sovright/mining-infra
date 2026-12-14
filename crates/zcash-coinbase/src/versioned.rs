//! Transactions of version 5 and later (ZIP 225 v5, ZIP 230 v6, ZIP 248 v7),
//! read and written with `zcash_primitives`.
//!
//! Version 4 keeps the byte-level path in [`crate::tx_parse`]. From v5 the
//! transparent bundle no longer starts right after the version group id, the
//! txid is a BLAKE2b digest rather than double SHA-256, and each transaction
//! commits to its authorizing data. From v7 (NU8) a coinbase has no coinbase
//! input at all: its height and miner data live in a separate coinbase bundle.
//! Byte surgery on these formats is easy to get wrong, so everything here goes
//! through the upstream parser and serializer.

use std::io::Cursor;

use sha2::{Digest, Sha256};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::Script;
use zcash_transparent::bundle::{self as transparent_bundle, Authorized};

use crate::tx_parse::{ParseError, TxIn, TxOut};

/// Branch id handed to `Transaction::read`. For v5 and later the reader takes
/// the consensus branch id from the transaction bytes, so this never changes a
/// txid or auth digest computed here; Nu8 is simply the newest known branch.
pub const READER_HINT: BranchId = BranchId::Nu8;

/// The authorizing data commitment ZIP 244 uses for transactions before v5.
pub const PRE_V5_AUTH_DIGEST: [u8; 32] = [0xff; 32];

/// The transaction version: the low 31 bits of the first four bytes.
pub fn tx_version(raw: &[u8]) -> Result<u32, ParseError> {
    let header = raw.get(..4).ok_or(ParseError::TooShort {
        need: 4,
        have: raw.len(),
    })?;
    Ok(u32::from_le_bytes([header[0], header[1], header[2], header[3]]) & 0x7fff_ffff)
}

/// True for the versions this module reads: 5, 6 and 7.
pub fn is_versioned(version: u32) -> bool {
    matches!(version, 5..=7)
}

/// True when `raw` starts with an overwintered v5, v6 or v7 header, the
/// transactions this module reads. Anything else stays on the v4 path.
pub fn is_versioned_tx(raw: &[u8]) -> bool {
    raw.get(..4).is_some_and(|h| {
        let header = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        header >> 31 == 1 && is_versioned(header & 0x7fff_ffff)
    })
}

/// Reads a whole v5, v6 or v7 transaction. Trailing bytes are an error.
pub fn read(raw: &[u8]) -> Result<Transaction, ParseError> {
    if !is_versioned_tx(raw) {
        return Err(ParseError::UnsupportedVersion(tx_version(raw)?));
    }
    let mut cursor = Cursor::new(raw);
    let tx = Transaction::read(&mut cursor, READER_HINT)
        .map_err(|e| ParseError::Malformed(e.to_string()))?;
    if cursor.position() as usize != raw.len() {
        return Err(ParseError::Malformed(format!(
            "{} trailing bytes after the transaction",
            raw.len() - cursor.position() as usize
        )));
    }
    Ok(tx)
}

fn sha256d(raw: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(Sha256::digest(raw)));
    out
}

/// The txid a block's merkle tree commits to, in internal byte order.
///
/// Overwintered v5, v6 and v7 use their BLAKE2b txid and must parse; anything
/// else is the double SHA-256 of its bytes.
pub fn txid(raw: &[u8]) -> Result<[u8; 32], ParseError> {
    if is_versioned_tx(raw) {
        Ok(*read(raw)?.txid().as_ref())
    } else {
        Ok(sha256d(raw))
    }
}

/// The authorizing data commitment of a v5, v6 or v7 transaction, the leaf
/// `hashAuthDataRoot` takes for it (ZIP 244, ZIP 248).
pub fn auth_digest(raw: &[u8]) -> Result<[u8; 32], ParseError> {
    let tx = read(raw)?;
    let digest = tx
        .auth_commitment(&())
        .map_err(|e| ParseError::Malformed(format!("auth commitment: {e:?}")))?;
    digest
        .as_bytes()
        .try_into()
        .map_err(|_| ParseError::Malformed("auth commitment is not 32 bytes".into()))
}

fn script_bytes(script: &Script) -> Vec<u8> {
    script.0.0.clone()
}

/// What [`crate::tx_parse::ParsedTx`] needs from a v5, v6 or v7 transaction.
pub(crate) struct TransparentParts {
    pub version_group_id: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
    pub expiry_height: u32,
}

/// The legacy transparent inputs and outputs of a v5, v6 or v7 transaction,
/// with its version group id, lock time and expiry height, in the shape
/// [`crate::tx_parse::parse_transaction`] returns. A v7 coinbase has no inputs.
/// Post-quantum outputs carry no script and are left out.
pub(crate) fn parsed_parts(raw: &[u8]) -> Result<TransparentParts, ParseError> {
    let tx = read(raw)?;
    let (inputs, outputs) = match tx.transparent_bundle() {
        Some(bundle) => (
            bundle
                .vin()
                .iter()
                .map(|input| TxIn {
                    prevout_hash: *input.prevout().hash(),
                    prevout_index: input.prevout().n(),
                    script_sig: script_bytes(input.script_sig()),
                    sequence: input.sequence(),
                })
                .collect(),
            bundle
                .vout()
                .iter()
                .map(|output| TxOut {
                    value: output.value().into_u64(),
                    script_pubkey: script_bytes(output.script_pubkey()),
                })
                .collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    Ok(TransparentParts {
        version_group_id: tx.version().version_group_id(),
        inputs,
        outputs,
        lock_time: tx.lock_time(),
        expiry_height: u32::from(tx.expiry_height()),
    })
}

/// Re-serializes a v5, v6 or v7 transaction with its legacy transparent outputs
/// replaced by `outputs`. Inputs, post-quantum outputs and every other bundle
/// are kept.
///
/// The total value of the legacy outputs must not change: from v7 the value
/// pool deltas are part of the transaction, and a different total no longer
/// balances, which the serializer refuses.
pub fn with_transparent_outputs(raw: &[u8], outputs: &[TxOut]) -> Result<Vec<u8>, ParseError> {
    let tx = read(raw)?;
    // A shielded bundle's binding signature signs the ZIP 244 / ZIP 248 sighash,
    // which commits to the transparent outputs. Rewriting them would keep a
    // signature that no longer verifies, and the block would be invalid. Such a
    // coinbase may also pay its miner reward inside the shielded bundle, so the
    // legacy outputs would not be the reward to take.
    let shielded: Vec<&str> = [
        ("Sapling", tx.sapling_bundle().is_some()),
        ("Orchard", tx.orchard_bundle().is_some()),
        ("Ironwood", tx.ironwood_bundle().is_some()),
        ("uninterpreted", !tx.uninterpreted_bundles().is_empty()),
    ]
    .into_iter()
    .filter_map(|(name, present)| present.then_some(name))
    .collect();
    if !shielded.is_empty() {
        return Err(ParseError::Malformed(format!(
            "refusing to rewrite the outputs of a coinbase with a {} bundle: its binding \
             signature commits to them, and it may pay its miner reward outside a legacy \
             transparent output",
            shielded.join(", ")
        )));
    }
    let old_total = tx
        .transparent_bundle()
        .map(|bundle| {
            bundle
                .vout()
                .iter()
                .map(|o| o.value().into_u64())
                .sum::<u64>()
        })
        .unwrap_or(0);
    let new_total = outputs.iter().map(|o| o.value).sum::<u64>();
    if old_total != new_total {
        return Err(ParseError::Malformed(format!(
            "replacement outputs total {new_total} zat, the original {old_total} zat"
        )));
    }

    let mut vout = Vec::with_capacity(outputs.len());
    for output in outputs {
        let value = Zatoshis::from_u64(output.value)
            .map_err(|_| ParseError::Malformed(format!("output value {}", output.value)))?;
        let mut script = Script::default();
        script.0.0 = output.script_pubkey.clone();
        vout.push(transparent_bundle::TxOut::new(value, script));
    }

    let data = tx.into_data();
    let rebuilt = data.map_bundles::<zcash_primitives::transaction::Authorized>(
        |bundle| {
            let (vin, pq_vin, pq_vout, authorization) = match bundle {
                Some(bundle) => (
                    bundle.vin().to_vec(),
                    bundle.pq_inputs().to_vec(),
                    bundle.pq_outputs().to_vec(),
                    *bundle.authorization(),
                ),
                None => (Vec::new(), Vec::new(), Vec::new(), Authorized),
            };
            if vin.is_empty() && vout.is_empty() && pq_vin.is_empty() && pq_vout.is_empty() {
                None
            } else {
                Some(transparent_bundle::Bundle::from_parts(
                    vin,
                    vout,
                    pq_vin,
                    pq_vout,
                    authorization,
                ))
            }
        },
        |sapling| sapling,
        |orchard| orchard,
    );
    let rebuilt = rebuilt
        .freeze()
        .map_err(|e| ParseError::Malformed(format!("rebuilt transaction: {e}")))?;
    let mut bytes = Vec::with_capacity(raw.len());
    rebuilt
        .write(&mut bytes)
        .map_err(|e| ParseError::Malformed(format!("serialize: {e}")))?;
    Ok(bytes)
}

/// The leaf a transaction adds to `hashAuthDataRoot` (ZIP 244): its
/// authorizing data commitment from v5 on, and `[0xFF; 32]` before v5.
pub fn auth_data_leaf(raw: &[u8]) -> Result<[u8; 32], ParseError> {
    if is_versioned_tx(raw) {
        auth_digest(raw)
    } else {
        Ok(PRE_V5_AUTH_DIGEST)
    }
}

/// `hashAuthDataRoot` over the leaves of a block's transactions in block order
/// (ZIP 244): a BLAKE2b-256 Merkle tree personalized `ZcashAuthDatHash`, padded
/// to a power of two with all-zero leaves.
pub fn auth_data_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut layer = leaves.to_vec();
    layer.resize(leaves.len().next_power_of_two(), [0u8; 32]);
    while layer.len() > 1 {
        layer = layer
            .chunks(2)
            .map(|pair| {
                let hash = blake2b_simd::Params::new()
                    .hash_length(32)
                    .personal(crate::auth_digest::AUTH_DATA_HASH_PERSONALIZATION)
                    .to_state()
                    .update(&pair[0])
                    .update(&pair[1])
                    .finalize();
                let mut node = [0u8; 32];
                node.copy_from_slice(hash.as_bytes());
                node
            })
            .collect();
    }
    layer[0]
}

/// `hashAuthDataRoot` for a block whose only transaction is `coinbase`.
pub fn coinbase_only_auth_data_root(coinbase: &[u8]) -> Result<[u8; 32], ParseError> {
    Ok(auth_data_root(&[auth_data_leaf(coinbase)?]))
}

/// The `hashAuthDataRoot` leaves of `transactions`, in order. A transaction
/// that cannot be read fails with its index.
pub fn auth_data_leaves<T: AsRef<[u8]>>(transactions: &[T]) -> Result<Vec<[u8; 32]>, ParseError> {
    transactions
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            auth_data_leaf(raw.as_ref()).map_err(|e| {
                ParseError::Malformed(format!("block transaction {index} auth data: {e}"))
            })
        })
        .collect()
}

/// `hashAuthDataRoot` for a block of `coinbase` followed by the transactions
/// whose leaves are `tx_leaves`, in block order (the order the Merkle root uses).
pub fn block_auth_data_root(
    coinbase: &[u8],
    tx_leaves: &[[u8; 32]],
) -> Result<[u8; 32], ParseError> {
    let mut leaves = Vec::with_capacity(tx_leaves.len() + 1);
    leaves.push(auth_data_leaf(coinbase)?);
    leaves.extend_from_slice(tx_leaves);
    Ok(auth_data_root(&leaves))
}
