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
    ///
    /// The auth data root covers `coinbase` followed by the template's
    /// transactions, in template order: the transactions the Merkle root covers
    /// ([`Self::calculate_merkle_root`]) and the block carries. Each
    /// transaction's auth digest is computed from its `data`, the bytes put in
    /// the block. A transaction whose data does not decode or parse fails the
    /// declaration.
    pub fn block_commitments(&self, template: &BlockTemplate, coinbase: &[u8]) -> Result<[u8; 32]> {
        let transactions = template
            .transactions
            .iter()
            .enumerate()
            .map(|(index, tx)| {
                hex::decode(&tx.data).map_err(|e| {
                    JdClientError::Protocol(format!(
                        "template transaction {index} has invalid data for block commitments: {e}"
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let tx_auth_digests = digest::block_auth_digests(&transactions).map_err(|e| {
            JdClientError::Protocol(format!("template transaction for block commitments: {e}"))
        })?;
        let auth_data_root =
            digest::block_auth_data_root(coinbase, template.consensus_branch_id, &tx_auth_digests)
                .map_err(|e| {
                    JdClientError::Protocol(format!(
                        "invalid coinbase transaction for block commitments: {}",
                        e
                    ))
                })?;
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

    /// A real pre-v5 (Sapling v4) transaction, as `sovright-p2p-ingress` keeps it.
    const V4_TX_HEX: &str = "0400008085202f89018f642996df1e93a6d79ae5baae3493f423ca6c82e99f3e8d9524fa78bcf16167000000006b483045022100b65e37229707d9cd483940d2ab8bdc0b74b12dda66d02dbdf36fd383b9602a5102204be7fd7a39a4a42dff071a5a2bc51b492d33f0bc394bc87861e1bcaaf2bac93b01210248e78bdc18f1a83110c12e4008b764026961b168fe8d5a8d947efe6af83cc88effffffff01f0f27018020000001976a914a284d0511d0e520d36f444a36c10bf54b4b017cd88ac00000000d7450400000000000000000000000100ca9a3b0000000000000000000000001331a3059e66aa6ca97a62f56ea234207568566f6971b3722ae0dd82c00399692aacb5fb12ac580ac26624a8cf0a904cd6f4bfea55625205cb58f06b1c197423280deac74eea97598c4314d899a4fd85311e046257d2d4c297f1406cf709d92a8607f7698d45fe9f41dea3a0571c5da5cfa78e18ebf580c36179d9d6e6320a348f146c407adab4cb310392a5f5b5ab283b78343ba91abc7c4bfe23a3dbaf8037c676e595a26574b1813bc2bf2d2e911f6f3abb0ba6bcac7a2901fbdce65fb07b5636017ef14dff44cdeea730477294f2f8619bd3d5e6be4898bf8d39c0e0eae5a36864625206b9a8f9940bf16650def7926eb0db43b7d7615e4774cf109482f2e807fee6c0c884e8314c67c5d85f4c229cdeab1e964cf0c1adcb47cebfc7c067a0f3c806814a285edbb624f4710629098944ac75e7c9cbc56bd0a029e1110eac60cb4077ebf108fe3e67cd061391e5d6916d5f41c02b8914c12cf605db7d959226e2e8ff71263b9af4c59b0f4db315b74ca2b0b7d25213d5293954c3e51172370fb6c35abe9ce36ef253e3a72e19dac9bd7362c44992974215c82cb90c99488dbde11963e857cea6b81b8eaae34b7cf5a97d6b60d49fdfa20f5f3c120ef382ca2469604fb0c6842c6d4fae9661665b5cbc612cef132f88fb7da393f356e3ad13fc3557980a7734231453e44079042fb432f55e751484d5d6d30fbc4f999013d5d4f2fb62f7144e8dcd2ae59546cc4379ad9f1859ef80dec66b1a9b0b7fd2c47bd38302d29c31990329a895876ed1d84db757856e75ce9a1dc7c7472bc218fb8d7c7d028bb02f10efe7fe6a8c9ce034fea66b909c8d4126251c7d6e54f4cfc778cd4f0e0bad1096176f2dd45c45cbe15e118f90ff2545f832f23698f2c9531b52655a4c0c8953559928eedfc756c365cf929b8447dcdc7d823849e02ff68b6278d7542ce0f1070bb1ad913c1a353625f5d35b14cfec84a633d7fe25256dcffe92f9a6f0fe00caaaa5b39cc2ab06768a42a5b40083cea01c96b3e68d0f6a587eaf2da6fdadc82527f186a60471ce98e27d2b11efc47998f3030a7a2e5d0b0a7eb80f6bd0e4b9c8367c6c522d9415f8caec7b0a7318d53dce391cf7e7389c9a74aa6a4c217c288519af81ba2122ca0c5840cc02cf1bcf150cd3df33c0acfd0053e668b926561b924098d97aaab57ee1113df966a422ef9b014617bceef05fb6468e330e2dece3f375e98ef03e5b18a953e2301fccec86200ae432c9c12c30775437f3629714a9fabeb53289402b7fd386cef2b1146723a89d0f81651e00caea2f3ac9eefefb868d85ed2354f530fe38fe3a3a6aab47d42dc21329e3ad1b9d06c0c8d6537456f54ad0453f444175d87ef5cdd1694662e0a1e6e3632ed7a8e76bc7b1b5a418f086d340815ec398f092e97869f5e201c22c87918f766a3532eb9a4fc9acf196cbc2d0285119a4216d2581cd2d91bcdce868c468f6f34cf49e3a56ce249a2fd8cf36b01b0f77de722bbce267e3e5521688e65222235c91c263d80e28297e929d885b7b9c1a1654b2d0b87577c9a1c725f54415dc5f52dde0695f9f6dcb4b6ee3e3ea702904c11ff92f55534c7ef98ce793d74756a45d4e320a425e982d5b372d6a8d41fb86ba5164816832a481825c8c6ad7270969859e55d2367535060f99857065170466bdb70cb93ab2f9c0e293a0a919843bbf34c2fe61b0c3e32aa7078e83d4c1929e1e1d86141cdeb18920910975db3a7626820599630c423ade233d5d60685524e8d8032b861b4aad2002a8fd17c9282b825f02d353e291379ced00ebaa3c03e01d9c59f405099d1c3432bad06358d6b1942f0baf710998d10a22d155b0fe849952893126949ff92de3a4c2eeafdf688435e325d81c2ce008cf6c76030d4d46342ac3372c73986560c4ec35a6f649ef02c11936b7039bc6f5d09438dbe476251b5964b68f02eedff7a9e0ed3e3090965a22f2c552ce3b2b474fd2fc06b50927830a05a303faffd68482d7b78538432540dd3261ab759b6582129a7f18d801c54319ca52a3c6a3db635044d625e24038ad4277f8d5bf016035165f21b070e8169d657d6ed1fa7f8ed09b4e1d9ca2e51a24da55e43b3fca9859b2408c26aacbad749ebe882c31e7205e638bb7e2bfc8a3f1c02c0ca7bb9daaab7fcbf845d8002c3de79924dcaadc24bdc0082f4a6b61876f3192a881f59a682d273685d4795c9bd7cccf49de34443a9f9cb35bbf254c50611b7c1324b11094667b6b608c39d1252cebcc4877ceea76e19b842b67f626743fab297776cc9cf79e90e8fce1001790c2e7d5c958647cca5d3397d20afcf29ba44f62a7c62e908d848d81a79fadbb370aba93b03e41d4bc49e299d6d33faf869f36371414ce646fc2ca6dcff55a6e0639d50caeb114c418c626b86715436481d1928d55a756a603e7110c3afe963c2b29a478f9d4397b885a67b093a345796219c111b7e94db390aa4bb76b66a534e5e2679b27db5f95fd09a36b05";

    /// `hashBlockCommitments` for the history root `[0x42; 32]` and the auth
    /// digests (Zakura's, from the v7 vector fixture) of the legacy-reward v7
    /// coinbase followed by the five non-coinbase v7 vectors, in fixture order.
    /// From `notes/jd-auth-root-oracle.py` (ZIP 244, zero padding), not from
    /// this crate.
    const SIX_TX_BLOCK_COMMITMENTS: &str =
        "f0264b7959fd6f99a993a929496b7e6c44236984724e8209c176852e7bec0a25";
    /// The same, for the coinbase, the v4 transaction (placeholder `[0xFF; 32]`)
    /// and the v7 Sapling vector.
    const THREE_TX_BLOCK_COMMITMENTS: &str =
        "9bb722134ec647f3ebaed0d70d47809f89bd54c2a2f8fe4d6f545dd8232d7285";

    /// The template transaction of `raw`, with its display-order hash.
    fn template_transaction(raw: &[u8]) -> zcash_template_provider::types::TemplateTransaction {
        let mut display = digest::txid(raw).unwrap();
        display.reverse();
        zcash_template_provider::types::TemplateTransaction {
            data: hex::encode(raw),
            hash: hex::encode(display),
            fee: 0,
            depends: vec![],
        }
    }

    /// The non-coinbase Zakura v7 vectors, in fixture order.
    fn non_coinbase_v7_transactions() -> Vec<Vec<u8>> {
        let listed: serde_json::Value = serde_json::from_str(include_str!(
            "../../sovright-relay/tests/fixtures/zakura_v7_vectors.json"
        ))
        .unwrap();
        listed["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| !v["bundles"].as_str().unwrap().contains("coinbase"))
            .map(|v| hex::decode(v["tx"].as_str().unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn coinbase_only_block_commitments_cover_every_template_transaction() {
        let mut template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        template.transactions = non_coinbase_v7_transactions()
            .iter()
            .map(|tx| template_transaction(tx))
            .collect();
        assert_eq!(template.transactions.len(), 5);
        let builder = TemplateBuilder::new(vec![], 256, None);
        assert_eq!(
            hex::encode(
                builder
                    .block_commitments(&template, &template.coinbase)
                    .unwrap()
            ),
            SIX_TX_BLOCK_COMMITMENTS
        );
    }

    #[test]
    fn coinbase_only_block_commitments_use_the_placeholder_for_a_v4_transaction() {
        let mut template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        let sapling = non_coinbase_v7_transactions().remove(2);
        template.transactions = vec![
            template_transaction(&hex::decode(V4_TX_HEX).unwrap()),
            template_transaction(&sapling),
        ];
        let builder = TemplateBuilder::new(vec![], 256, None);
        assert_eq!(
            hex::encode(
                builder
                    .block_commitments(&template, &template.coinbase)
                    .unwrap()
            ),
            THREE_TX_BLOCK_COMMITMENTS
        );
    }

    #[test]
    fn both_modes_declare_the_node_commitments_for_a_template_with_transactions() {
        // The template carries the commitments the node would compute for it.
        let mut template = v7_template_of(LEGACY_REWARD_V7_COINBASE);
        template.transactions = non_coinbase_v7_transactions()
            .iter()
            .map(|tx| template_transaction(tx))
            .collect();
        template.header.hash_block_commitments = Hash256(
            hex::decode(SIX_TX_BLOCK_COMMITMENTS)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let builder = TemplateBuilder::new(POOL_SCRIPT.to_vec(), 256, None);
        let coinbase = builder.build_coinbase(&template).unwrap();
        assert_ne!(coinbase, template.coinbase);
        // Coinbase-Only recomputes them from the declared coinbase and the
        // template transactions; Full-Template copies the template's value.
        assert_eq!(
            builder.block_commitments(&template, &coinbase).unwrap(),
            builder.template_block_commitments(&template)
        );
        // The Merkle root covers the same transactions, in the same order.
        let mut txids = vec![digest::txid(&coinbase).unwrap()];
        txids.extend(
            non_coinbase_v7_transactions()
                .iter()
                .map(|tx| digest::txid(tx).unwrap()),
        );
        assert_eq!(
            builder.calculate_merkle_root(&template, &coinbase).unwrap(),
            merkle_root_from_txids(&txids)
        );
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
