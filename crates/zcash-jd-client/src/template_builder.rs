//! Template builder for JD Client
//!
//! Constructs custom block templates using the Template Provider
//! and adds the pool's required coinbase output.

use crate::error::{JdClientError, Result};
use sha2::{Digest, Sha256};
use zcash_coinbase::digest;
use zcash_coinbase::tx_parse::parse_transaction;
use zcash_template_provider::calculate_block_commitments_hash;
use zcash_template_provider::types::{BlockTemplate, Hash256};

struct TxOut {
    value: u64,
    script: Vec<u8>,
}

type CoinbaseOutputs = (Vec<u8>, u64, Vec<TxOut>, Vec<u8>);

/// Template builder that adds pool coinbase requirements
pub struct TemplateBuilder {
    /// Pool's required coinbase output script
    pool_coinbase_output: Vec<u8>,
    /// Maximum additional coinbase size allowed
    max_additional_size: u32,
    /// Optional miner payout address
    miner_payout_address: Option<String>,
}

impl TemplateBuilder {
    /// Create a new template builder
    pub fn new(
        pool_coinbase_output: Vec<u8>,
        max_additional_size: u32,
        miner_payout_address: Option<String>,
    ) -> Self {
        Self {
            pool_coinbase_output,
            max_additional_size,
            miner_payout_address,
        }
    }

    /// Build a custom coinbase transaction from a template
    ///
    /// For Phase 4 MVP, we use the template's coinbase directly.
    /// In production, we'd construct a proper coinbase with:
    /// 1. Pool's required output (for payout)
    /// 2. Miner's optional output
    /// 3. Funding stream outputs (handled by Zebra)
    pub fn build_coinbase(&self, template: &BlockTemplate) -> Result<Vec<u8>> {
        // Validate size
        let additional_size = self.pool_coinbase_output.len() as u32;
        if additional_size > self.max_additional_size {
            return Err(JdClientError::Protocol(format!(
                "Pool output too large: {} > {}",
                additional_size, self.max_additional_size
            )));
        }

        if self.pool_coinbase_output.is_empty() {
            return Ok(template.coinbase.clone());
        }

        if contains_script(&template.coinbase, &self.pool_coinbase_output) {
            return Ok(template.coinbase.clone());
        }

        let version = parse_transaction(&template.coinbase)
            .map_err(|e| JdClientError::Protocol(format!("invalid coinbase transaction: {}", e)))?
            .version;
        if version == 7 {
            return self.build_v7_coinbase(&template.coinbase);
        }

        let (prefix, _, outputs, suffix) = parse_coinbase_outputs(&template.coinbase)?;
        let outputs = self.pay_pool(outputs)?;

        let mut rebuilt =
            Vec::with_capacity(template.coinbase.len() + self.pool_coinbase_output.len());
        rebuilt.extend_from_slice(&prefix);
        write_compact_size(outputs.len() as u64, &mut rebuilt);
        for output in outputs {
            rebuilt.extend_from_slice(&output.value.to_le_bytes());
            write_compact_size(output.script.len() as u64, &mut rebuilt);
            rebuilt.extend_from_slice(&output.script);
        }
        rebuilt.extend_from_slice(&suffix);

        Ok(rebuilt)
    }

    /// Put the pool's script on the first output and, with a miner payout
    /// address, move one zatoshi of it to the miner's script. The total value
    /// stays the same.
    fn pay_pool(&self, mut outputs: Vec<TxOut>) -> Result<Vec<TxOut>> {
        if outputs.is_empty() {
            return Err(JdClientError::Protocol(
                "Template coinbase has no outputs".to_string(),
            ));
        }

        outputs[0].script = self.pool_coinbase_output.clone();

        if let Some(address) = &self.miner_payout_address {
            let miner_script = parse_script_hex(address)?;
            if !outputs.iter().any(|out| out.script == miner_script) {
                if outputs[0].value == 0 {
                    return Err(JdClientError::Protocol(
                        "Coinbase output value is zero; cannot split miner payout".to_string(),
                    ));
                }
                outputs[0].value -= 1;
                outputs.push(TxOut {
                    value: 1,
                    script: miner_script,
                });
            }
        }
        Ok(outputs)
    }

    /// The pool output in a v7 (NU8) coinbase. Its outputs sit in a
    /// length-prefixed transparent bundle, so they are rewritten through
    /// `zcash_coinbase` rather than spliced.
    ///
    /// The pool script goes on the first legacy output, taken as the miner
    /// reward because Zakura's `getblocktemplate` writes the reward first. A
    /// coinbase where, in that order, the reward may be elsewhere (a
    /// post-quantum output or a shielded bundle) is refused; see
    /// [`zcash_coinbase::builder::replace_v7_coinbase_outputs`].
    fn build_v7_coinbase(&self, coinbase: &[u8]) -> Result<Vec<u8>> {
        let refused = |e: zcash_coinbase::builder::BuilderError| {
            JdClientError::Protocol(format!(
                "cannot put the pool output in this v7 coinbase: {}",
                e
            ))
        };
        let outputs = zcash_coinbase::builder::v7_coinbase_legacy_outputs(coinbase)
            .map_err(refused)?
            .into_iter()
            .map(|(value, script)| TxOut { value, script })
            .collect();
        let outputs = self
            .pay_pool(outputs)?
            .into_iter()
            .map(|out| (out.value, out.script))
            .collect::<Vec<_>>();
        zcash_coinbase::builder::replace_v7_coinbase_outputs(coinbase, &outputs).map_err(refused)
    }

    /// Calculate merkle root for a modified coinbase
    ///
    /// For MVP, we use the template's merkle root directly
    /// since we're not modifying the coinbase.
    pub fn calculate_merkle_root(
        &self,
        template: &BlockTemplate,
        coinbase: &[u8],
    ) -> Result<[u8; 32]> {
        if coinbase == template.coinbase {
            return Ok(template.header.merkle_root.0);
        }

        let mut txids = Vec::with_capacity(1 + template.transactions.len());
        txids.push(digest::txid(coinbase).map_err(|e| {
            JdClientError::Protocol(format!(
                "invalid coinbase transaction for merkle root: {}",
                e
            ))
        })?);
        for tx in &template.transactions {
            let hash = Hash256::from_hex(&tx.hash)
                .map_err(|e| JdClientError::Protocol(format!("invalid tx hash: {}", e)))?;
            txids.push(hash.0);
        }

        Ok(merkle_root_from_txids(&txids))
    }

    /// Recompute the block commitments hash for a Coinbase-Only declaration.
    pub fn block_commitments(&self, template: &BlockTemplate, coinbase: &[u8]) -> Result<[u8; 32]> {
        let auth_data_root =
            digest::coinbase_only_auth_data_root(coinbase, template.consensus_branch_id).map_err(
                |e| {
                    JdClientError::Protocol(format!(
                        "invalid coinbase transaction for block commitments: {}",
                        e
                    ))
                },
            )?;
        Ok(
            calculate_block_commitments_hash(
                &template.chain_history_root,
                &Hash256(auth_data_root),
            )
            .0,
        )
    }

    /// Return the template's copied block commitments hash.
    pub fn template_block_commitments(&self, template: &BlockTemplate) -> [u8; 32] {
        template.header.hash_block_commitments.0
    }

    /// Update pool coinbase output (when receiving new token)
    pub fn set_pool_output(&mut self, output: Vec<u8>, max_size: u32) {
        self.pool_coinbase_output = output;
        self.max_additional_size = max_size;
    }

    /// Get the current pool coinbase output
    pub fn pool_coinbase_output(&self) -> &[u8] {
        &self.pool_coinbase_output
    }

    /// Get the maximum additional size allowed
    pub fn max_additional_size(&self) -> u32 {
        self.max_additional_size
    }

    /// Get the miner payout address if set
    pub fn miner_payout_address(&self) -> Option<&str> {
        self.miner_payout_address.as_deref()
    }
}

fn contains_script(coinbase: &[u8], script: &[u8]) -> bool {
    if script.is_empty() {
        return true;
    }
    coinbase.windows(script.len()).any(|w| w == script)
}

fn parse_script_hex(address: &str) -> Result<Vec<u8>> {
    if let Some(hex_script) = address.strip_prefix("hex:") {
        hex::decode(hex_script)
            .map_err(|e| JdClientError::Protocol(format!("invalid script hex: {}", e)))
    } else {
        Err(JdClientError::Protocol(
            "miner payout address must be hex:<script>".to_string(),
        ))
    }
}

/// SHA256d, the hash of block Merkle tree nodes (not of v5+ transactions).
fn sha256d(data: &[u8]) -> [u8; 32] {
    let hash1 = Sha256::digest(data);
    let hash2 = Sha256::digest(hash1);
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&hash2);
    txid
}

fn merkle_root_from_txids(txids: &[[u8; 32]]) -> [u8; 32] {
    if txids.is_empty() {
        return [0u8; 32];
    }

    let mut layer: Vec<[u8; 32]> = txids.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        let mut i = 0;
        while i < layer.len() {
            let left = layer[i];
            let right = if i + 1 < layer.len() {
                layer[i + 1]
            } else {
                left
            };
            let mut data = [0u8; 64];
            data[..32].copy_from_slice(&left);
            data[32..].copy_from_slice(&right);
            next.push(sha256d(&data));
            i += 2;
        }
        layer = next;
    }
    layer[0]
}

fn write_compact_size(value: u64, out: &mut Vec<u8>) {
    zcash_pool_common::write_compact_size(value, out);
}

/// Split a coinbase around its outputs: bytes before the output count, the
/// outputs, and every byte after them. The shared parser handles the v4 and
/// v5/v6 field orders, so the prefix and suffix are correct for either.
fn parse_coinbase_outputs(tx: &[u8]) -> Result<CoinbaseOutputs> {
    let parsed = parse_transaction(tx)
        .map_err(|e| JdClientError::Protocol(format!("invalid coinbase transaction: {}", e)))?;
    // A v7 (NU8) coinbase keeps its outputs in a length-prefixed transparent
    // bundle, so the v4-v6 splice below does not apply to it.
    // `TemplateBuilder::build_coinbase` takes v7 through `build_v7_coinbase`
    // instead; this refusal keeps the splice from ever touching one.
    let (start, end) = parsed.outputs_span.ok_or_else(|| {
        JdClientError::Protocol(format!(
            "rewriting the outputs of a v{} coinbase is not supported",
            parsed.version
        ))
    })?;
    let outputs = parsed
        .outputs
        .into_iter()
        .map(|out| TxOut {
            value: out.value,
            script: out.script_pubkey,
        })
        .collect::<Vec<_>>();
    Ok((
        tx[..start].to_vec(),
        outputs.len() as u64,
        outputs,
        tx[end..].to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_coinbase::digest;
    use zcash_coinbase::fixtures::{
        NU7_BRANCH_ID, TESTNET_4465026_COINBASE_AUTHDIGEST_DISPLAY, internal_from_display,
        testnet_nu7_coinbase,
    };
    use zcash_coinbase::tx_parse::parse_transaction;
    use zcash_template_provider::calculate_block_commitments_hash;
    use zcash_template_provider::types::{BlockTemplate, EquihashHeader};

    /// Long enough not to occur by chance inside the fixture coinbase, which
    /// would make `build_coinbase` return it unchanged.
    const POOL_SCRIPT: &[u8] = &[0x76, 0xa9, 0x14, 0x5a, 0x5a, 0x5a, 0x5a, 0x88, 0xac];

    /// A template whose coinbase is the real NU7 activation-block coinbase: a
    /// v6 transaction with an Ironwood action.
    fn nu7_template() -> BlockTemplate {
        BlockTemplate {
            template_id: 1,
            height: 4_465_026,
            header: EquihashHeader {
                version: 5,
                prev_hash: Hash256([0xaa; 32]),
                merkle_root: Hash256([0xbb; 32]),
                hash_block_commitments: Hash256([0xcc; 32]),
                time: 1_700_000_000,
                bits: 0x1d00ffff,
                nonce: [0; 32],
            },
            target: Hash256([0xff; 32]),
            transactions: vec![],
            coinbase: testnet_nu7_coinbase(),
            chain_history_root: Hash256([0x42; 32]),
            consensus_branch_id: NU7_BRANCH_ID,
            total_fees: 0,
        }
    }

    #[test]
    fn test_template_builder_creation() {
        let builder = TemplateBuilder::new(
            vec![0x76, 0xa9], // P2PKH prefix
            256,
            None,
        );

        assert_eq!(builder.max_additional_size(), 256);
        assert_eq!(builder.pool_coinbase_output(), &[0x76, 0xa9]);
        assert!(builder.miner_payout_address().is_none());
    }

    #[test]
    fn test_template_builder_with_miner_address() {
        let builder =
            TemplateBuilder::new(vec![0x76, 0xa9], 256, Some("t1exampleaddress".to_string()));

        assert_eq!(builder.miner_payout_address(), Some("t1exampleaddress"));
    }

    #[test]
    fn test_set_pool_output() {
        let mut builder = TemplateBuilder::new(vec![], 0, None);

        builder.set_pool_output(vec![0x01, 0x02, 0x03], 512);

        assert_eq!(builder.pool_coinbase_output(), &[0x01, 0x02, 0x03]);
        assert_eq!(builder.max_additional_size(), 512);
    }

    #[test]
    fn block_commitments_of_a_shielded_nu7_coinbase_use_the_node_auth_digest() {
        let template = nu7_template();
        let builder = TemplateBuilder::new(vec![], 256, None);
        // Zebra and Zakura reported this auth digest; with one leaf it is the
        // auth data root.
        let auth_root = internal_from_display(TESTNET_4465026_COINBASE_AUTHDIGEST_DISPLAY);
        let expected =
            calculate_block_commitments_hash(&template.chain_history_root, &Hash256(auth_root)).0;
        assert_eq!(
            builder
                .block_commitments(&template, &template.coinbase)
                .unwrap(),
            expected
        );
    }

    #[test]
    fn block_commitments_refuse_a_coinbase_for_another_branch() {
        let mut template = nu7_template();
        template.consensus_branch_id = 0x4dec_4df0; // NU6.1
        let builder = TemplateBuilder::new(vec![], 256, None);
        let err = builder
            .block_commitments(&template, &template.coinbase)
            .unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn rewriting_a_v6_coinbase_output_keeps_it_a_valid_transaction() {
        let template = nu7_template();
        let pool_script = POOL_SCRIPT.to_vec();
        let builder = TemplateBuilder::new(pool_script.clone(), 256, None);
        let rebuilt = builder.build_coinbase(&template).unwrap();
        assert_ne!(rebuilt, template.coinbase);

        let before = parse_transaction(&template.coinbase).unwrap();
        let after = parse_transaction(&rebuilt).unwrap();
        assert_eq!(after.outputs[0].script_pubkey, pool_script);
        assert_eq!(after.outputs[0].value, before.outputs[0].value);
        assert_eq!(after.outputs.len(), before.outputs.len());

        // Bytes outside the outputs are unchanged, including the shielded bundles.
        let (o0, o1) = before.outputs_span.expect("v6 has an output span");
        let (n0, n1) = after.outputs_span.expect("v6 has an output span");
        assert_eq!(rebuilt[..n0], template.coinbase[..o0]);
        assert_eq!(rebuilt[n1..], template.coinbase[o1..]);

        // zcash_primitives reads the whole result.
        digest::txid(&rebuilt).expect("rebuilt coinbase is a readable transaction");
    }

    #[test]
    fn merkle_root_of_a_coinbase_only_v6_block_is_its_zip244_txid() {
        let template = nu7_template();
        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let rebuilt = builder.build_coinbase(&template).unwrap();
        assert_ne!(rebuilt, template.coinbase);
        assert_eq!(
            builder.calculate_merkle_root(&template, &rebuilt).unwrap(),
            digest::txid(&rebuilt).unwrap()
        );
    }

    #[test]
    fn rewriting_an_output_changes_the_txid_but_not_the_auth_digest() {
        // ZIP 244 commits to outputs in the txid and to scriptSigs, proofs and
        // signatures in the auth digest, so the declared block commitments of a
        // rewritten coinbase equal the template coinbase's.
        let template = nu7_template();
        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let rebuilt = builder.build_coinbase(&template).unwrap();
        assert_ne!(
            digest::txid(&rebuilt).unwrap(),
            digest::txid(&template.coinbase).unwrap()
        );
        assert_eq!(
            builder.block_commitments(&template, &rebuilt).unwrap(),
            builder
                .block_commitments(&template, &template.coinbase)
                .unwrap()
        );
    }

    /// Names of two Zakura v7 (NU8) vectors kept in `sovright-relay`: a coinbase
    /// whose only effects are its legacy outputs and the coinbase bundle, and a
    /// coinbase that pays its miner through a PQ output.
    const LEGACY_REWARD_V7_COINBASE: &str =
        "deltas: transparent, coinbase; effects: transparent, coinbase; auth: none";
    const PQ_REWARD_V7_COINBASE: &str = "coinbase paying one PQ output";

    /// A template whose coinbase is the PQ-reward vector.
    fn v7_template() -> BlockTemplate {
        v7_template_of(PQ_REWARD_V7_COINBASE)
    }

    /// A template whose coinbase is the Zakura v7 vector `bundles` names.
    fn v7_template_of(bundles: &str) -> BlockTemplate {
        let listed: serde_json::Value = serde_json::from_str(include_str!(
            "../../sovright-relay/tests/fixtures/zakura_v7_vectors.json"
        ))
        .unwrap();
        let coinbase = listed["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["bundles"] == bundles)
            .map(|v| hex::decode(v["tx"].as_str().unwrap()).unwrap())
            .unwrap();
        let mut template = nu7_template();
        template.consensus_branch_id = parse_transaction(&coinbase)
            .unwrap()
            .consensus_branch_id
            .unwrap();
        template.coinbase = coinbase;
        template
    }

    #[test]
    fn a_v7_coinbase_paying_its_miner_through_a_post_quantum_output_is_refused() {
        let template = v7_template();
        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let err = builder.build_coinbase(&template).unwrap_err();
        assert!(
            err.to_string().contains(
                "cannot put the pool output in this v7 coinbase: this v7 coinbase may pay its \
                 miner reward outside a legacy transparent output (it has post-quantum outputs)"
            ),
            "{err}"
        );
    }

    #[test]
    fn a_v7_coinbase_with_a_shielded_bundle_is_refused_though_it_has_legacy_outputs() {
        let template = v7_template_of(
            "deltas: transparent, coinbase, Ironwood, fee; effects: transparent, coinbase, Ironwood; auth: Ironwood",
        );
        assert!(
            !parse_transaction(&template.coinbase)
                .unwrap()
                .outputs
                .is_empty()
        );
        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let err = builder.build_coinbase(&template).unwrap_err();
        assert!(
            err.to_string().contains("(it has an Ironwood bundle)"),
            "{err}"
        );
    }

    #[test]
    fn a_v7_coinbase_paying_its_miner_in_a_legacy_output_pays_the_pool_there() {
        let template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        let before = parse_transaction(&template.coinbase).unwrap();
        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let coinbase = builder.build_coinbase(&template).unwrap();

        let after = parse_transaction(&coinbase).unwrap();
        assert_eq!(after.outputs.len(), before.outputs.len());
        assert_eq!(after.outputs[0].script_pubkey, POOL_SCRIPT);
        assert_eq!(after.outputs[0].value, before.outputs[0].value);
        for (a, b) in after.outputs.iter().zip(&before.outputs).skip(1) {
            assert_eq!((a.value, &a.script_pubkey), (b.value, &b.script_pubkey));
        }
        let (a, b) = (after.v7.unwrap(), before.v7.unwrap());
        let (a, b) = (a.coinbase.unwrap(), b.coinbase.unwrap());
        assert_eq!(
            (a.block_height, a.coinbase_data),
            (b.block_height, b.coinbase_data)
        );

        // What the JD server checks of a Coinbase-Only declaration.
        zcash_jd_server::validation::TemplateValidator::new(
            zcash_jd_server::validation::ValidationLevel::Minimal,
            POOL_SCRIPT.to_vec(),
            before.outputs[0].value,
        )
        .validate_coinbase(&coinbase)
        .unwrap();
        // What the client puts in the header: the Merkle root from the new
        // txid, the block commitments from the new auth digest.
        assert_eq!(
            builder.calculate_merkle_root(&template, &coinbase).unwrap(),
            digest::txid(&coinbase).unwrap()
        );
        assert_ne!(
            builder.calculate_merkle_root(&template, &coinbase).unwrap(),
            digest::txid(&template.coinbase).unwrap()
        );
        assert_eq!(
            builder.block_commitments(&template, &coinbase).unwrap(),
            calculate_block_commitments_hash(
                &template.chain_history_root,
                &Hash256(zcash_coinbase::auth_digest::compute_auth_data_root(&[
                    digest::auth_digest(&coinbase).unwrap()
                ])),
            )
            .0
        );
    }

    #[test]
    fn a_miner_payout_in_a_v7_coinbase_takes_one_zatoshi_from_the_pool_output() {
        let template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        let before = parse_transaction(&template.coinbase).unwrap();
        let miner_script = vec![0x51, 0x52];
        let builder = TemplateBuilder::new(
            POOL_SCRIPT.to_vec(),
            256,
            Some(format!("hex:{}", hex::encode(&miner_script))),
        );
        let coinbase = builder.build_coinbase(&template).unwrap();

        let after = parse_transaction(&coinbase).unwrap();
        assert_eq!(after.outputs.len(), before.outputs.len() + 1);
        assert_eq!(after.outputs[0].value, before.outputs[0].value - 1);
        let last = after.outputs.last().unwrap();
        assert_eq!((last.value, &last.script_pubkey), (1, &miner_script));
        let total = |outputs: &[zcash_coinbase::tx_parse::TxOut]| -> u64 {
            outputs.iter().map(|o| o.value).sum()
        };
        assert_eq!(total(&after.outputs), total(&before.outputs));
    }

    #[test]
    fn only_the_reward_script_changes_beside_funding_streams_and_commitments() {
        // The legacy-reward vector has a single output, so its reward is split
        // here into the reward and two funding streams (P2SH, P2PKH), and a
        // BPv1 `BP` and a miner mesh `MR` output are added, in the order
        // Zakura's getblocktemplate writes them. The total is unchanged.
        let mut template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        let vector_outputs =
            zcash_coinbase::builder::v7_coinbase_legacy_outputs(&template.coinbase).unwrap();
        assert_eq!(vector_outputs.len(), 1);
        let (total, reward_script) = vector_outputs[0].clone();
        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend_from_slice(&[0x33; 20]);
        p2sh.push(0x87);
        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend_from_slice(&[0x44; 20]);
        p2pkh.extend_from_slice(&[0x88, 0xac]);
        let mut bp = vec![0x6a, 0x23, b'B', b'P', 0x01];
        bp.extend_from_slice(&[0xc0; 32]);
        let mut mr = vec![0x6a, 0x17, b'M', b'R', 0x01];
        mr.extend_from_slice(&[0x55; 20]);
        let declared = vec![
            (total - 3_000, reward_script),
            (2_000, p2sh),
            (1_000, p2pkh),
            (0, bp),
            (0, mr),
        ];
        template.coinbase =
            zcash_coinbase::builder::replace_v7_coinbase_outputs(&template.coinbase, &declared)
                .unwrap();

        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let coinbase = builder.build_coinbase(&template).unwrap();

        let after = zcash_coinbase::builder::v7_coinbase_legacy_outputs(&coinbase).unwrap();
        assert_eq!(after.len(), declared.len());
        assert_eq!(after[0], (total - 3_000, POOL_SCRIPT.to_vec()));
        // Every other output, value and script, in the same place.
        assert_eq!(after[1..], declared[1..]);
        // Only the outputs moved: the rest is what the template had.
        let before = parse_transaction(&template.coinbase).unwrap();
        let after_tx = parse_transaction(&coinbase).unwrap();
        assert_eq!(after_tx.expiry_height, before.expiry_height);
        assert_eq!(after_tx.consensus_branch_id, before.consensus_branch_id);
        let (a, b) = (
            after_tx.v7.unwrap().coinbase.unwrap(),
            before.v7.unwrap().coinbase.unwrap(),
        );
        assert_eq!(
            (a.block_height, a.coinbase_data),
            (b.block_height, b.coinbase_data)
        );
    }

    #[test]
    fn a_miner_split_beside_funding_streams_and_commitments_moves_exactly_one_zatoshi() {
        // The same coinbase as above: reward, two funding streams, `BP`, `MR`.
        let mut template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        let (total, reward_script) =
            zcash_coinbase::builder::v7_coinbase_legacy_outputs(&template.coinbase).unwrap()[0]
                .clone();
        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend_from_slice(&[0x33; 20]);
        p2sh.push(0x87);
        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend_from_slice(&[0x44; 20]);
        p2pkh.extend_from_slice(&[0x88, 0xac]);
        let mut bp = vec![0x6a, 0x23, b'B', b'P', 0x01];
        bp.extend_from_slice(&[0xc0; 32]);
        let mut mr = vec![0x6a, 0x17, b'M', b'R', 0x01];
        mr.extend_from_slice(&[0x55; 20]);
        let reward = total - 3_000;
        let declared = vec![
            (reward, reward_script),
            (2_000, p2sh),
            (1_000, p2pkh),
            (0, bp),
            (0, mr),
        ];
        template.coinbase =
            zcash_coinbase::builder::replace_v7_coinbase_outputs(&template.coinbase, &declared)
                .unwrap();

        let miner_script = vec![0x51, 0x52];
        let builder = TemplateBuilder::new(
            POOL_SCRIPT.to_vec(),
            256,
            Some(format!("hex:{}", hex::encode(&miner_script))),
        );
        let coinbase = builder.build_coinbase(&template).unwrap();
        let after = zcash_coinbase::builder::v7_coinbase_legacy_outputs(&coinbase).unwrap();

        assert_eq!(after.len(), declared.len() + 1);
        // The pool output loses exactly one zatoshi.
        assert_eq!(after[0], (reward - 1, POOL_SCRIPT.to_vec()));
        // Funding streams, `BP` and `MR`: same values, scripts and places.
        assert_eq!(after[1..declared.len()], declared[1..]);
        // The miner output gets exactly that zatoshi, after every other output.
        assert_eq!(after[declared.len()], (1, miner_script));
        // The total does not change.
        let sum = |outputs: &[(u64, Vec<u8>)]| -> u64 { outputs.iter().map(|o| o.0).sum() };
        assert_eq!(sum(&after), sum(&declared));
        assert_eq!(sum(&after), total);
    }

    #[test]
    fn zero_value_commitment_outputs_of_a_v7_coinbase_keep_their_bytes_and_place() {
        // A BPv1 commitment output as Zakura's getblocktemplate adds it: zero
        // value, `OP_RETURN PUSH_35 "BP" 01 || C`. The vector has none, so one is
        // added here with the same rewrite, which keeps the total.
        let mut template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        let mut bp = vec![0x6a, 0x23, b'B', b'P', 0x01];
        bp.extend_from_slice(&[0xc0; 32]);
        let mut outputs =
            zcash_coinbase::builder::v7_coinbase_legacy_outputs(&template.coinbase).unwrap();
        outputs.push((0, bp.clone()));
        template.coinbase =
            zcash_coinbase::builder::replace_v7_coinbase_outputs(&template.coinbase, &outputs)
                .unwrap();
        let before = parse_transaction(&template.coinbase).unwrap();

        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let coinbase = builder.build_coinbase(&template).unwrap();
        let after = parse_transaction(&coinbase).unwrap();
        assert_eq!(after.outputs[0].script_pubkey, POOL_SCRIPT);
        let place = before.outputs.len() - 1;
        assert_eq!(after.outputs[place].script_pubkey, bp);
        assert_eq!(after.outputs[place].value, 0);
    }

    #[test]
    fn a_v7_template_coinbase_without_a_pool_output_is_declared_unchanged() {
        let template = v7_template();
        let builder = TemplateBuilder::new(vec![], 256, None);
        let coinbase = builder.build_coinbase(&template).unwrap();
        assert_eq!(coinbase, template.coinbase);
        // Block commitments of a v7 coinbase come from its ZIP 248 auth digest.
        let auth_digest = digest::auth_digest(&coinbase).unwrap();
        assert_eq!(
            builder.block_commitments(&template, &coinbase).unwrap(),
            calculate_block_commitments_hash(
                &template.chain_history_root,
                &Hash256(zcash_coinbase::auth_digest::compute_auth_data_root(&[
                    auth_digest
                ])),
            )
            .0
        );
    }
}
