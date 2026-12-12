//! Pool-side coinbase construction.
//!
//! Injects a pool tag into the coinbase scriptSig.
//!
//! Only input 0's scriptSig bytes are replaced; every other byte of the
//! transaction, including any shielded bundles, is copied unchanged. That keeps
//! one code path for v4, v5 and v6, whose field orders differ.
//!
//! A v7 (ZIP 248, NU8) coinbase has no inputs. Its height is a field of the
//! coinbase bundle and its miner-chosen bytes are the bundle's `coinbaseData`, so
//! the tag replaces `coinbaseData`, as it replaces everything after the height
//! push for v4-v6. Because each v7 bundle carries its own length, the edit goes
//! through the `zcash_primitives` byte layer: the coinbase bundle is rebuilt with
//! the new data, and every other bundle, value pool delta and header field is
//! written back from the bytes that were read.

use crate::digest;
use crate::tx_parse::{self, push_compact_size};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum BuilderError {
    #[error("parse error: {0}")]
    Parse(#[from] tx_parse::ParseError),
    #[error("tagged coinbase has no valid txid: {0}")]
    Digest(#[from] digest::DigestError),
    #[error("coinbase has no inputs")]
    NoInputs,
    #[error("coinbase scriptSig too large after tag injection: {0} bytes")]
    ScriptSigTooLarge(usize),
    #[error("coinbase scriptSig is empty (missing height push)")]
    EmptyScriptSig,
    #[error("coinbase scriptSig too short: need {expected} bytes for height push, got {actual}")]
    ScriptSigTooShort { expected: usize, actual: usize },
    #[error("v7 transaction has no coinbase bundle")]
    NotV7Coinbase,
    #[error("v7 coinbaseData too large after tag injection: {0} bytes (at most {max})", max = MAX_COINBASE_DATA_LEN)]
    CoinbaseDataTooLarge(usize),
    #[error("v7 coinbase could not be rewritten: {0}")]
    V7Rewrite(String),
    /// The coinbase has something that, in Zakura's template order, can put the
    /// miner reward outside the first legacy output. It names what was found;
    /// that does not prove where the reward is.
    #[error(
        "this v7 coinbase may pay its miner reward outside a legacy transparent output ({0}), \
         and which output a pool should take there is not decided"
    )]
    V7RewardNotLegacy(&'static str),
    #[error(
        "a v7 output rewrite must keep the legacy output total: {before} zatoshis before, {after} after"
    )]
    V7OutputValueChanged { before: i128, after: i128 },
}

/// The largest `coinbaseData` ZIP 248 allows.
pub use zcash_primitives::transaction::zip248::MAX_COINBASE_DATA_LEN;

#[derive(Debug, Clone)]
pub struct BuiltCoinbase {
    pub tx_bytes: Vec<u8>,
    pub txid: [u8; 32],
}

/// Build a coinbase transaction with a pool tag injected into the scriptSig.
///
/// The pool tag is appended after the height push in input 0's scriptSig.
/// The resulting scriptSig must be <= 100 bytes (consensus limit).
pub fn build_coinbase(raw_coinbase: &[u8], pool_tag: &[u8]) -> Result<BuiltCoinbase, BuilderError> {
    let parsed = tx_parse::parse_transaction(raw_coinbase)?;

    if let Some(v7) = &parsed.v7 {
        if v7.coinbase.is_none() {
            return Err(BuilderError::NotV7Coinbase);
        }
        let tx_bytes = replace_v7_coinbase_data(raw_coinbase, pool_tag)?;
        let txid = digest::txid(&tx_bytes)?;
        return Ok(BuiltCoinbase { tx_bytes, txid });
    }

    if parsed.inputs.is_empty() {
        return Err(BuilderError::NoInputs);
    }

    // Extract the height push from the original scriptSig.
    // The first byte is the push length, followed by that many bytes of height data.
    let original_script = &parsed.inputs[0].script_sig;
    if original_script.is_empty() {
        return Err(BuilderError::EmptyScriptSig);
    }
    let height_push_len = original_script[0] as usize;
    let needed = 1 + height_push_len;
    if original_script.len() < needed {
        return Err(BuilderError::ScriptSigTooShort {
            expected: needed,
            actual: original_script.len(),
        });
    }
    let height_bytes = &original_script[..needed];

    // Build new scriptSig: height_bytes + pool_tag
    let mut new_script = Vec::with_capacity(height_bytes.len() + pool_tag.len());
    new_script.extend_from_slice(height_bytes);
    new_script.extend_from_slice(pool_tag);

    if new_script.len() > 100 {
        return Err(BuilderError::ScriptSigTooLarge(new_script.len()));
    }

    let (script_start, script_end) = parsed
        .input0_script_span
        .expect("a parsed input 0 has a scriptSig span");
    let raw = &parsed.raw;
    let mut tx_bytes = Vec::with_capacity(raw.len() + pool_tag.len());
    tx_bytes.extend_from_slice(&raw[..script_start]);
    push_compact_size(&mut tx_bytes, new_script.len() as u64);
    tx_bytes.extend_from_slice(&new_script);
    tx_bytes.extend_from_slice(&raw[script_end..]);

    let txid = digest::txid(&tx_bytes)?;

    Ok(BuiltCoinbase { tx_bytes, txid })
}

/// Returns `raw`, a v7 coinbase, with its `coinbaseData` replaced by `data`.
///
/// The coinbase bundle keeps its height, subsidy, lockbox deposits and miner
/// signals. Every other part of the transaction is written back as read.
fn replace_v7_coinbase_data(raw: &[u8], data: &[u8]) -> Result<Vec<u8>, BuilderError> {
    use zcash_primitives::transaction::bytes::{
        CoinbaseBundleBytes, TransactionBodyBytes, TransactionBytes, V7EffectBundleBytes,
        V7TransactionBodyBytes,
    };

    if data.len() > MAX_COINBASE_DATA_LEN {
        return Err(BuilderError::CoinbaseDataTooLarge(data.len()));
    }
    let rewrite = |e: std::io::Error| BuilderError::V7Rewrite(e.to_string());

    let mut cursor = std::io::Cursor::new(raw);
    let tx = TransactionBytes::read(&mut cursor).map_err(rewrite)?;
    if cursor.position() as usize != raw.len() {
        return Err(BuilderError::V7Rewrite(
            "bytes follow the transaction".into(),
        ));
    }
    let branch = tx
        .raw_consensus_branch_id()
        .ok_or_else(|| BuilderError::V7Rewrite("no consensus branch id".into()))?;
    let expiry = tx.expiry_height();
    let TransactionBodyBytes::V7(body) = tx.body() else {
        return Err(BuilderError::V7Rewrite("not a v7 body".into()));
    };

    let mut replaced = false;
    let effects = body
        .effect_bundles()
        .iter()
        .map(|bundle| match bundle {
            V7EffectBundleBytes::Coinbase(coinbase) => {
                replaced = true;
                CoinbaseBundleBytes::from_parts(
                    coinbase.block_height(),
                    coinbase.block_subsidy(),
                    coinbase.lockbox_deposits().to_vec(),
                    data.to_vec(),
                    coinbase.miner_signals().cloned(),
                )
                .map(V7EffectBundleBytes::Coinbase)
            }
            other => Ok(other.clone()),
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(rewrite)?;
    if !replaced {
        return Err(BuilderError::NotV7Coinbase);
    }
    let body = V7TransactionBodyBytes::from_parts(
        body.value_pool_deltas().to_vec(),
        effects,
        body.auth_bundles().to_vec(),
    )
    .map_err(rewrite)?;

    let mut out = Vec::with_capacity(raw.len() + data.len());
    TransactionBytes::from_v7_parts(branch, expiry, body)
        .map_err(rewrite)?
        .write(&mut out)
        .map_err(rewrite)?;
    Ok(out)
}

/// A v7 coinbase that passed the checks in [`read_legacy_reward_v7_coinbase`],
/// as read.
struct LegacyRewardV7Coinbase {
    branch: u32,
    expiry: zcash_protocol::consensus::BlockHeight,
    value_pool_deltas: Vec<zcash_primitives::transaction::bytes::ValuePoolDeltaBytes>,
    effect_bundles: Vec<zcash_primitives::transaction::bytes::V7EffectBundleBytes>,
    auth_bundles: Vec<zcash_primitives::transaction::bytes::V7AuthBundleBytes>,
    /// Where the transparent entry, with at least one legacy output, is in
    /// `effect_bundles`.
    transparent: usize,
}

/// Read a v7 coinbase and refuse the ones whose first legacy output may not be
/// the miner reward.
///
/// That the first legacy output is the reward is an assumption, taken from how
/// Zakura's `getblocktemplate` (`new_coinbase` in `zakura-rpc`) builds a
/// coinbase: it adds the reward first, to an Ironwood output, a post-quantum
/// output or a legacy output, then the funding streams, then the zero-value
/// BPv1 `BP` and miner mesh `MR` outputs. Consensus does not fix this order,
/// and these checks do not prove it: another node, or a later Zakura, could
/// write a different one.
///
/// The checks only exclude the coinbases where, in that order, something else
/// would come first. A coinbase with a post-quantum output or a shielded or
/// uninterpreted bundle may pay its reward there, and its first legacy output
/// can then be a funding stream or a commitment. Which output a pool should
/// take in that case is not decided here, so such a coinbase is refused rather
/// than guessed at.
fn read_legacy_reward_v7_coinbase(raw: &[u8]) -> Result<LegacyRewardV7Coinbase, BuilderError> {
    use zcash_primitives::transaction::bytes::{
        TransactionBodyBytes, TransactionBytes, V7EffectBundleBytes,
    };

    let rewrite = |e: std::io::Error| BuilderError::V7Rewrite(e.to_string());
    let mut cursor = std::io::Cursor::new(raw);
    let tx = TransactionBytes::read(&mut cursor).map_err(rewrite)?;
    if cursor.position() as usize != raw.len() {
        return Err(BuilderError::V7Rewrite(
            "bytes follow the transaction".into(),
        ));
    }
    let branch = tx
        .raw_consensus_branch_id()
        .ok_or_else(|| BuilderError::V7Rewrite("no consensus branch id".into()))?;
    let expiry = tx.expiry_height();
    let TransactionBodyBytes::V7(body) = tx.body() else {
        return Err(BuilderError::V7Rewrite("not a v7 body".into()));
    };
    let bundles = body.effect_bundles();
    if !bundles
        .iter()
        .any(|bundle| matches!(bundle, V7EffectBundleBytes::Coinbase(_)))
    {
        return Err(BuilderError::NotV7Coinbase);
    }

    let mut transparent = None;
    for (index, bundle) in bundles.iter().enumerate() {
        match bundle {
            V7EffectBundleBytes::Coinbase(_) => {}
            V7EffectBundleBytes::Transparent(effects) => {
                if !effects.pq_outputs().is_empty() {
                    return Err(BuilderError::V7RewardNotLegacy(
                        "it has post-quantum outputs",
                    ));
                }
                if !effects.outputs().is_empty() {
                    transparent = Some(index);
                }
            }
            V7EffectBundleBytes::Sapling(_) => {
                return Err(BuilderError::V7RewardNotLegacy("it has a Sapling bundle"));
            }
            V7EffectBundleBytes::Orchard(_) => {
                return Err(BuilderError::V7RewardNotLegacy("it has an Orchard bundle"));
            }
            V7EffectBundleBytes::Ironwood(_) => {
                return Err(BuilderError::V7RewardNotLegacy("it has an Ironwood bundle"));
            }
            V7EffectBundleBytes::Opaque(_) => {
                return Err(BuilderError::V7RewardNotLegacy(
                    "it has a bundle this reader does not interpret",
                ));
            }
        }
    }
    let transparent = transparent.ok_or(BuilderError::V7RewardNotLegacy(
        "it has no legacy transparent output",
    ))?;

    Ok(LegacyRewardV7Coinbase {
        branch,
        expiry,
        value_pool_deltas: body.value_pool_deltas().to_vec(),
        effect_bundles: bundles.to_vec(),
        auth_bundles: body.auth_bundles().to_vec(),
        transparent,
    })
}

/// The legacy transparent outputs `(value, scriptPubKey)` of a v7 coinbase
/// that passes the checks in `read_legacy_reward_v7_coinbase`, in order.
/// The first of them is taken as the miner reward on the assumption that
/// function describes.
///
/// Refused as [`replace_v7_coinbase_outputs`] refuses.
pub fn v7_coinbase_legacy_outputs(raw: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, BuilderError> {
    use zcash_primitives::transaction::bytes::V7EffectBundleBytes;

    let read = read_legacy_reward_v7_coinbase(raw)?;
    let V7EffectBundleBytes::Transparent(effects) = &read.effect_bundles[read.transparent] else {
        unreachable!("the index names the transparent entry");
    };
    effects
        .outputs()
        .iter()
        .map(|output| {
            let value = u64::try_from(output.value().to_i64())
                .map_err(|_| BuilderError::V7Rewrite("a negative output value".into()))?;
            Ok((value, output.script_pubkey().as_bytes().to_vec()))
        })
        .collect()
}

/// Replace the legacy transparent outputs of a v7 (ZIP 248) coinbase that
/// passes the checks in `read_legacy_reward_v7_coinbase`. Which output is
/// the reward is the caller's assumption, described there; this function
/// does not check it.
///
/// Only the legacy output list changes. Their total must stay the same: the
/// value pool deltas, the coinbase bundle and every other entry are written
/// back as read, so a rewrite that changed the total would leave the
/// transaction unbalanced, and it is refused instead. The txid changes with the
/// outputs and is not computed here.
pub fn replace_v7_coinbase_outputs(
    raw: &[u8],
    outputs: &[(u64, Vec<u8>)],
) -> Result<Vec<u8>, BuilderError> {
    use zcash_primitives::transaction::bytes::{
        TransactionBytes, TransparentEffectsBytes, TransparentOutputBytes,
        TransparentOutputValueBytes, TransparentScriptBytes, V7EffectBundleBytes,
        V7TransactionBodyBytes,
    };

    let rewrite = |e: std::io::Error| BuilderError::V7Rewrite(e.to_string());
    let mut read = read_legacy_reward_v7_coinbase(raw)?;
    let V7EffectBundleBytes::Transparent(effects) = &read.effect_bundles[read.transparent] else {
        unreachable!("the index names the transparent entry");
    };

    let before: i128 = effects
        .outputs()
        .iter()
        .map(|output| i128::from(output.value().to_i64()))
        .sum();
    let after: i128 = outputs.iter().map(|(value, _)| i128::from(*value)).sum();
    if before != after {
        return Err(BuilderError::V7OutputValueChanged { before, after });
    }
    let new_outputs = outputs
        .iter()
        .map(|(value, script)| {
            let value = i64::try_from(*value)
                .map_err(|_| BuilderError::V7Rewrite("an output value past i64".into()))?;
            Ok(TransparentOutputBytes::from_parts(
                TransparentOutputValueBytes::from_i64(value),
                TransparentScriptBytes::from_bytes(script.clone()),
            ))
        })
        .collect::<Result<Vec<_>, BuilderError>>()?;
    let effects = TransparentEffectsBytes::from_parts(
        effects.inputs().to_vec(),
        new_outputs,
        effects.pq_inputs().to_vec(),
        effects.pq_outputs().to_vec(),
        effects.lock_time(),
    );
    read.effect_bundles[read.transparent] = V7EffectBundleBytes::Transparent(effects);

    let body = V7TransactionBodyBytes::from_parts(
        read.value_pool_deltas,
        read.effect_bundles,
        read.auth_bundles,
    )
    .map_err(rewrite)?;
    let mut out = Vec::with_capacity(raw.len());
    TransactionBytes::from_v7_parts(read.branch, read.expiry, body)
        .map_err(rewrite)?
        .write(&mut out)
        .map_err(rewrite)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx_parse;

    #[test]
    fn inject_tag_into_coinbase_scriptsig() {
        let original = tx_parse::minimal_v4_coinbase();
        let result = build_coinbase(&original, b"/Sovright/").unwrap();
        assert!(
            result
                .tx_bytes
                .windows(b"/Sovright/".len())
                .any(|w| w == b"/Sovright/")
        );
    }

    #[test]
    fn built_coinbase_has_valid_txid() {
        let original = tx_parse::minimal_v4_coinbase();
        let result = build_coinbase(&original, b"/Sovright/").unwrap();
        let expected = digest::txid(&result.tx_bytes).unwrap();
        assert_eq!(result.txid, expected);
    }

    #[test]
    fn reserialize_preserves_trailing_data() {
        let original = tx_parse::minimal_v4_coinbase();
        let parsed_original = tx_parse::parse_transaction(&original).unwrap();
        let result = build_coinbase(&original, b"/Test/").unwrap();
        let parsed_result = tx_parse::parse_transaction(&result.tx_bytes).unwrap();
        // Output values should be preserved
        assert_eq!(
            parsed_original.outputs[0].value,
            parsed_result.outputs[0].value
        );
    }

    #[test]
    fn script_sig_too_large_returns_error() {
        let original = tx_parse::minimal_v4_coinbase();
        let big_tag = vec![0x42u8; 100]; // height push + 100 bytes > 100
        let result = build_coinbase(&original, &big_tag);
        assert!(matches!(result, Err(BuilderError::ScriptSigTooLarge(_))));
    }
}
