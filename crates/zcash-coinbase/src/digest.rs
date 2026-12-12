//! Transaction IDs and auth digests, from zcash_primitives.
//!
//! v5 and v6 txids are ZIP 244 BLAKE2b digests and v7 (NU8) txids are ZIP 248
//! digests, none of them SHA256d, and a coinbase
//! auth digest covers its real shielded authorization (mainnet coinbases carry
//! funding-stream outputs; NU7 coinbases can carry Ironwood actions). Both are
//! taken from `zcash_primitives` rather than recomputed here.

use std::io::Cursor;

use sha2::{Digest, Sha256};
use thiserror::Error;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

use crate::auth_digest::compute_auth_data_root;

/// Passed to `Transaction::read`. Only v4 and earlier use it (for the Sapling
/// sighash); v5 and later read their branch from their own bytes. NU8 is the
/// newest branch the pinned reader knows, the same hint `sovright-relay` uses.
const READER_BRANCH_HINT: BranchId = BranchId::Nu8;

#[derive(Error, Debug)]
pub enum DigestError {
    #[error("transaction too short to carry a version")]
    TooShort,
    #[error("transaction does not parse: {0}")]
    Parse(String),
    #[error("{bytes} bytes follow the transaction")]
    TrailingBytes { bytes: usize },
    #[error("v{version} transactions have no ZIP 244 auth digest, and are invalid after NU7")]
    NoAuthDigest { version: u32 },
    /// `zcash_primitives` could not compute the authorizing data commitment.
    /// `Transaction::read` refuses the v7 bundles that cause this, so it is not
    /// expected for a transaction that parsed.
    #[error("authorizing data commitment: {0}")]
    AuthCommitment(String),
    #[error(
        "coinbase consensus branch {coinbase:#010x} does not match the template's {template:#010x}"
    )]
    BranchMismatch { coinbase: u32, template: u32 },
    /// A non-coinbase transaction of the block, counted from 0 after the coinbase.
    #[error("block transaction {index}: {source}")]
    BlockTransaction {
        index: usize,
        #[source]
        source: Box<DigestError>,
    },
}

/// What a v4 or earlier transaction contributes to a block's auth data root
/// (ZIP 244: "32 bytes of 0xFF ... in place of the authorizing data commitment").
pub const PRE_V5_AUTH_DIGEST_PLACEHOLDER: [u8; 32] = [0xFF; 32];

fn version(raw: &[u8]) -> Result<u32, DigestError> {
    let header: [u8; 4] = raw
        .get(..4)
        .ok_or(DigestError::TooShort)?
        .try_into()
        .expect("four bytes");
    Ok(u32::from_le_bytes(header) & 0x7fff_ffff)
}

/// Read exactly one transaction, refusing trailing bytes.
fn read_exact(raw: &[u8]) -> Result<Transaction, DigestError> {
    let mut cursor = Cursor::new(raw);
    let tx = Transaction::read(&mut cursor, READER_BRANCH_HINT)
        .map_err(|e| DigestError::Parse(e.to_string()))?;
    let trailing = raw.len() - cursor.position() as usize;
    if trailing != 0 {
        return Err(DigestError::TrailingBytes { bytes: trailing });
    }
    Ok(tx)
}

fn auth_commitment(tx: &Transaction) -> Result<[u8; 32], DigestError> {
    let commitment = tx
        .auth_commitment(&())
        .map_err(|e| DigestError::AuthCommitment(format!("{e:?}")))?;
    Ok(commitment
        .as_bytes()
        .try_into()
        .expect("ZIP 244 and ZIP 248 auth digests are 32 bytes"))
}

/// Internal-order txid: SHA256d for v4 and earlier, ZIP 244 for v5 and v6,
/// ZIP 248 for v7.
///
/// v4 and earlier stay SHA256d of the bytes, which is their txid by definition,
/// so a v4 transaction does not have to be fully parseable to get one.
pub fn txid(raw: &[u8]) -> Result<[u8; 32], DigestError> {
    if version(raw)? < 5 {
        return Ok(Sha256::digest(Sha256::digest(raw)).into());
    }
    Ok(*read_exact(raw)?.txid().as_ref())
}

/// Internal-order auth digest of a v5 or later transaction (ZIP 244 for v5 and
/// v6, ZIP 248 for v7).
pub fn auth_digest(raw: &[u8]) -> Result<[u8; 32], DigestError> {
    let version = version(raw)?;
    if version < 5 {
        return Err(DigestError::NoAuthDigest { version });
    }
    auth_commitment(&read_exact(raw)?)
}

/// The auth data root of a block whose only transaction is `coinbase`.
///
/// This is [`block_auth_data_root`] with no other transactions. It is the
/// block's root only when the block has no other transactions.
pub fn coinbase_only_auth_data_root(
    coinbase: &[u8],
    template_branch_id: u32,
) -> Result<[u8; 32], DigestError> {
    block_auth_data_root(coinbase, template_branch_id, &[])
}

/// The leaf a block transaction contributes to the block's auth data root: its
/// auth digest (ZIP 244 for v5 and v6, ZIP 248 for v7), or
/// [`PRE_V5_AUTH_DIGEST_PLACEHOLDER`] for v4 and earlier.
///
/// The transaction is read whole from `raw`, the bytes the block carries; a
/// transaction that does not parse, or has trailing bytes, is refused.
pub fn block_auth_digest(raw: &[u8]) -> Result<[u8; 32], DigestError> {
    let version = version(raw)?;
    let tx = read_exact(raw)?;
    if version < 5 {
        return Ok(PRE_V5_AUTH_DIGEST_PLACEHOLDER);
    }
    auth_commitment(&tx)
}

/// [`block_auth_digest`] of each transaction, in order. The first that fails is
/// reported with its index; none is skipped.
pub fn block_auth_digests<T: AsRef<[u8]>>(
    transactions: &[T],
) -> Result<Vec<[u8; 32]>, DigestError> {
    transactions
        .iter()
        .enumerate()
        .map(|(index, tx)| {
            block_auth_digest(tx.as_ref()).map_err(|source| DigestError::BlockTransaction {
                index,
                source: Box::new(source),
            })
        })
        .collect()
}

/// The auth data root of a block made of `coinbase` followed by transactions
/// whose [`block_auth_digest`]s are `tx_auth_digests`, in block order.
///
/// The coinbase must carry the template's consensus branch: a coinbase built
/// for another network upgrade commits to the wrong branch and Zebra rejects
/// the block.
pub fn block_auth_data_root(
    coinbase: &[u8],
    template_branch_id: u32,
    tx_auth_digests: &[[u8; 32]],
) -> Result<[u8; 32], DigestError> {
    let version = version(coinbase)?;
    if version < 5 {
        return Err(DigestError::NoAuthDigest { version });
    }
    let tx = read_exact(coinbase)?;
    let branch = u32::from(tx.consensus_branch_id());
    if branch != template_branch_id {
        return Err(DigestError::BranchMismatch {
            coinbase: branch,
            template: template_branch_id,
        });
    }
    let mut leaves = Vec::with_capacity(1 + tx_auth_digests.len());
    leaves.push(auth_commitment(&tx)?);
    leaves.extend_from_slice(tx_auth_digests);
    Ok(compute_auth_data_root(&leaves))
}
