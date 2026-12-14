//! Template builder for JD Client
//!
//! Constructs custom block templates using the Template Provider
//! and adds the pool's required coinbase output.

use crate::error::{JdClientError, Result};
use sha2::{Digest, Sha256};
use zcash_coinbase::tx_parse::{self, parse_transaction};
use zcash_coinbase::versioned;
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

        if versioned::is_versioned_tx(&template.coinbase) {
            return self.build_versioned_coinbase(&template.coinbase);
        }

        let (prefix, mut vout_count, mut outputs, suffix) =
            parse_coinbase_outputs(&template.coinbase)?;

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
                vout_count += 1;
            }
        }

        let mut rebuilt =
            Vec::with_capacity(template.coinbase.len() + self.pool_coinbase_output.len());
        rebuilt.extend_from_slice(&prefix);
        write_compact_size(vout_count, &mut rebuilt);
        for output in outputs {
            rebuilt.extend_from_slice(&output.value.to_le_bytes());
            write_compact_size(output.script.len() as u64, &mut rebuilt);
            rebuilt.extend_from_slice(&output.script);
        }
        rebuilt.extend_from_slice(&suffix);

        Ok(rebuilt)
    }

    /// Replace the pool and miner outputs of a v5, v6 or v7 template coinbase.
    ///
    /// Same rules as the v4 path: the first transparent output pays the pool,
    /// and an optional miner output takes 1 zatoshi from it. The transaction is
    /// rewritten with `zcash_primitives`, so the shielded parts and, from v7,
    /// the coinbase bundle stay exactly as the template had them.
    fn build_versioned_coinbase(&self, coinbase: &[u8]) -> Result<Vec<u8>> {
        let parsed = parse_transaction(coinbase)
            .map_err(|e| JdClientError::Protocol(format!("invalid template coinbase: {}", e)))?;
        let mut outputs = parsed.outputs;
        if outputs.is_empty() {
            return Err(JdClientError::Protocol(
                "Template coinbase has no outputs".to_string(),
            ));
        }

        outputs[0].script_pubkey = self.pool_coinbase_output.clone();

        if let Some(address) = &self.miner_payout_address {
            let miner_script = parse_script_hex(address)?;
            if !outputs.iter().any(|out| out.script_pubkey == miner_script) {
                if outputs[0].value == 0 {
                    return Err(JdClientError::Protocol(
                        "Coinbase output value is zero; cannot split miner payout".to_string(),
                    ));
                }
                outputs[0].value -= 1;
                outputs.push(tx_parse::TxOut {
                    value: 1,
                    script_pubkey: miner_script,
                });
            }
        }

        versioned::with_transparent_outputs(coinbase, &outputs)
            .map_err(|e| JdClientError::Protocol(format!("cannot rebuild coinbase: {}", e)))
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
        txids.push(versioned::txid(coinbase).map_err(|e| {
            JdClientError::Protocol(format!("invalid coinbase for merkle root: {}", e))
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
    /// The block a Coinbase-Only job submits carries the coinbase followed by
    /// every template transaction, in the order the Merkle root uses, so the
    /// auth data root covers all of them (ZIP 244). Each leaf is the
    /// transaction's ZIP 244 / ZIP 248 auth commitment from v5 on, and
    /// `[0xFF; 32]` for v4 and earlier.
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
        let tx_leaves = versioned::auth_data_leaves(&transactions).map_err(|e| {
            JdClientError::Protocol(format!("template transaction for block commitments: {e}"))
        })?;
        let auth_data_root =
            versioned::block_auth_data_root(coinbase, &tx_leaves).map_err(|e| {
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

fn compute_txid(data: &[u8]) -> [u8; 32] {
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
            next.push(compute_txid(&data));
            i += 2;
        }
        layer = next;
    }
    layer[0]
}

fn read_compact_size(data: &[u8], cursor: &mut usize) -> Result<u64> {
    zcash_pool_common::read_compact_size(data, cursor)
        .map_err(|e| JdClientError::Protocol(e.to_string()))
}

fn write_compact_size(value: u64, out: &mut Vec<u8>) {
    zcash_pool_common::write_compact_size(value, out);
}

fn parse_coinbase_outputs(tx: &[u8]) -> Result<CoinbaseOutputs> {
    let mut cursor = 0usize;
    if tx.len() < 4 {
        return Err(JdClientError::Protocol("coinbase too short".to_string()));
    }
    let version = u32::from_le_bytes([tx[0], tx[1], tx[2], tx[3]]);
    cursor += 4;
    if (version & 0x8000_0000) != 0 {
        if cursor + 4 > tx.len() {
            return Err(JdClientError::Protocol(
                "coinbase missing version group id".to_string(),
            ));
        }
        cursor += 4;
    }

    let vin_count = read_compact_size(tx, &mut cursor)?;
    for _ in 0..vin_count {
        if cursor + 36 > tx.len() {
            return Err(JdClientError::Protocol(
                "coinbase input out of bounds".to_string(),
            ));
        }
        cursor += 36;
        let script_len = read_compact_size(tx, &mut cursor)? as usize;
        if cursor + script_len + 4 > tx.len() {
            return Err(JdClientError::Protocol(
                "coinbase scriptSig out of bounds".to_string(),
            ));
        }
        cursor += script_len;
        cursor += 4;
    }

    let vout_count_offset = cursor;
    let vout_count = read_compact_size(tx, &mut cursor)?;

    // Cap pre-allocation to remaining data length to prevent OOM from malicious compact_size
    let max_outputs = (tx.len() - cursor) / 9; // minimum output is 8 (value) + 1 (script_len)
    let mut outputs = Vec::with_capacity((vout_count as usize).min(max_outputs));
    for _ in 0..vout_count {
        if cursor + 8 > tx.len() {
            return Err(JdClientError::Protocol(
                "coinbase output value out of bounds".to_string(),
            ));
        }
        let value = u64::from_le_bytes([
            tx[cursor],
            tx[cursor + 1],
            tx[cursor + 2],
            tx[cursor + 3],
            tx[cursor + 4],
            tx[cursor + 5],
            tx[cursor + 6],
            tx[cursor + 7],
        ]);
        cursor += 8;

        let script_len = read_compact_size(tx, &mut cursor)? as usize;
        if cursor + script_len > tx.len() {
            return Err(JdClientError::Protocol(
                "coinbase output script out of bounds".to_string(),
            ));
        }
        let script = tx[cursor..cursor + script_len].to_vec();
        cursor += script_len;
        outputs.push(TxOut { value, script });
    }

    let prefix = tx[..vout_count_offset].to_vec();
    let suffix = tx[cursor..].to_vec();
    Ok((prefix, vout_count, outputs, suffix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_template_provider::calculate_block_commitments_hash;
    use zcash_template_provider::types::{BlockTemplate, EquihashHeader};

    fn minimal_coinbase_with_script_sig(script_sig: &[u8]) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.extend_from_slice(&5u32.to_le_bytes());
        tx.push(1);
        tx.extend_from_slice(&[0u8; 32]);
        tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        write_compact_size(script_sig.len() as u64, &mut tx);
        tx.extend_from_slice(script_sig);
        tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        tx.push(1);
        tx.extend_from_slice(&50_0000_0000u64.to_le_bytes());
        tx.push(1);
        tx.push(0x51);
        tx.extend_from_slice(&0u32.to_le_bytes());
        tx
    }

    fn template_for_commitment_test(coinbase: Vec<u8>) -> BlockTemplate {
        BlockTemplate {
            template_id: 1,
            height: 2_000_000,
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
            coinbase,
            chain_history_root: Hash256([0x42; 32]),
            consensus_branch_id: 0xc8e7_1055,
            total_fees: 0,
        }
    }

    const V4_TX_HEX: &str = "0400008085202f89018f642996df1e93a6d79ae5baae3493f423ca6c82e99f3e8d9524fa78bcf16167000000006b483045022100b65e37229707d9cd483940d2ab8bdc0b74b12dda66d02dbdf36fd383b9602a5102204be7fd7a39a4a42dff071a5a2bc51b492d33f0bc394bc87861e1bcaaf2bac93b01210248e78bdc18f1a83110c12e4008b764026961b168fe8d5a8d947efe6af83cc88effffffff01f0f27018020000001976a914a284d0511d0e520d36f444a36c10bf54b4b017cd88ac00000000d7450400000000000000000000000100ca9a3b0000000000000000000000001331a3059e66aa6ca97a62f56ea234207568566f6971b3722ae0dd82c00399692aacb5fb12ac580ac26624a8cf0a904cd6f4bfea55625205cb58f06b1c197423280deac74eea97598c4314d899a4fd85311e046257d2d4c297f1406cf709d92a8607f7698d45fe9f41dea3a0571c5da5cfa78e18ebf580c36179d9d6e6320a348f146c407adab4cb310392a5f5b5ab283b78343ba91abc7c4bfe23a3dbaf8037c676e595a26574b1813bc2bf2d2e911f6f3abb0ba6bcac7a2901fbdce65fb07b5636017ef14dff44cdeea730477294f2f8619bd3d5e6be4898bf8d39c0e0eae5a36864625206b9a8f9940bf16650def7926eb0db43b7d7615e4774cf109482f2e807fee6c0c884e8314c67c5d85f4c229cdeab1e964cf0c1adcb47cebfc7c067a0f3c806814a285edbb624f4710629098944ac75e7c9cbc56bd0a029e1110eac60cb4077ebf108fe3e67cd061391e5d6916d5f41c02b8914c12cf605db7d959226e2e8ff71263b9af4c59b0f4db315b74ca2b0b7d25213d5293954c3e51172370fb6c35abe9ce36ef253e3a72e19dac9bd7362c44992974215c82cb90c99488dbde11963e857cea6b81b8eaae34b7cf5a97d6b60d49fdfa20f5f3c120ef382ca2469604fb0c6842c6d4fae9661665b5cbc612cef132f88fb7da393f356e3ad13fc3557980a7734231453e44079042fb432f55e751484d5d6d30fbc4f999013d5d4f2fb62f7144e8dcd2ae59546cc4379ad9f1859ef80dec66b1a9b0b7fd2c47bd38302d29c31990329a895876ed1d84db757856e75ce9a1dc7c7472bc218fb8d7c7d028bb02f10efe7fe6a8c9ce034fea66b909c8d4126251c7d6e54f4cfc778cd4f0e0bad1096176f2dd45c45cbe15e118f90ff2545f832f23698f2c9531b52655a4c0c8953559928eedfc756c365cf929b8447dcdc7d823849e02ff68b6278d7542ce0f1070bb1ad913c1a353625f5d35b14cfec84a633d7fe25256dcffe92f9a6f0fe00caaaa5b39cc2ab06768a42a5b40083cea01c96b3e68d0f6a587eaf2da6fdadc82527f186a60471ce98e27d2b11efc47998f3030a7a2e5d0b0a7eb80f6bd0e4b9c8367c6c522d9415f8caec7b0a7318d53dce391cf7e7389c9a74aa6a4c217c288519af81ba2122ca0c5840cc02cf1bcf150cd3df33c0acfd0053e668b926561b924098d97aaab57ee1113df966a422ef9b014617bceef05fb6468e330e2dece3f375e98ef03e5b18a953e2301fccec86200ae432c9c12c30775437f3629714a9fabeb53289402b7fd386cef2b1146723a89d0f81651e00caea2f3ac9eefefb868d85ed2354f530fe38fe3a3a6aab47d42dc21329e3ad1b9d06c0c8d6537456f54ad0453f444175d87ef5cdd1694662e0a1e6e3632ed7a8e76bc7b1b5a418f086d340815ec398f092e97869f5e201c22c87918f766a3532eb9a4fc9acf196cbc2d0285119a4216d2581cd2d91bcdce868c468f6f34cf49e3a56ce249a2fd8cf36b01b0f77de722bbce267e3e5521688e65222235c91c263d80e28297e929d885b7b9c1a1654b2d0b87577c9a1c725f54415dc5f52dde0695f9f6dcb4b6ee3e3ea702904c11ff92f55534c7ef98ce793d74756a45d4e320a425e982d5b372d6a8d41fb86ba5164816832a481825c8c6ad7270969859e55d2367535060f99857065170466bdb70cb93ab2f9c0e293a0a919843bbf34c2fe61b0c3e32aa7078e83d4c1929e1e1d86141cdeb18920910975db3a7626820599630c423ade233d5d60685524e8d8032b861b4aad2002a8fd17c9282b825f02d353e291379ced00ebaa3c03e01d9c59f405099d1c3432bad06358d6b1942f0baf710998d10a22d155b0fe849952893126949ff92de3a4c2eeafdf688435e325d81c2ce008cf6c76030d4d46342ac3372c73986560c4ec35a6f649ef02c11936b7039bc6f5d09438dbe476251b5964b68f02eedff7a9e0ed3e3090965a22f2c552ce3b2b474fd2fc06b50927830a05a303faffd68482d7b78538432540dd3261ab759b6582129a7f18d801c54319ca52a3c6a3db635044d625e24038ad4277f8d5bf016035165f21b070e8169d657d6ed1fa7f8ed09b4e1d9ca2e51a24da55e43b3fca9859b2408c26aacbad749ebe882c31e7205e638bb7e2bfc8a3f1c02c0ca7bb9daaab7fcbf845d8002c3de79924dcaadc24bdc0082f4a6b61876f3192a881f59a682d273685d4795c9bd7cccf49de34443a9f9cb35bbf254c50611b7c1324b11094667b6b608c39d1252cebcc4877ceea76e19b842b67f626743fab297776cc9cf79e90e8fce1001790c2e7d5c958647cca5d3397d20afcf29ba44f62a7c62e908d848d81a79fadbb370aba93b03e41d4bc49e299d6d33faf869f36371414ce646fc2ca6dcff55a6e0639d50caeb114c418c626b86715436481d1928d55a756a603e7110c3afe963c2b29a478f9d4397b885a67b093a345796219c111b7e94db390aa4bb76b66a534e5e2679b27db5f95fd09a36b05";

    /// Expected `hashBlockCommitments` from #152, computed with a separate
    /// Python implementation of ZIP 244 (checked against Zebra's
    /// getblocktemplate) and Zakura's v7 auth digests, for chain history root
    /// `[0x42; 32]`: the legacy-reward v7 coinbase followed by the five
    /// non-coinbase Zakura v7 vectors, and by a v4 transaction and the third of
    /// those vectors.
    const SIX_TX_BLOCK_COMMITMENTS: &str =
        "f0264b7959fd6f99a993a929496b7e6c44236984724e8209c176852e7bec0a25";
    const THREE_TX_BLOCK_COMMITMENTS: &str =
        "9bb722134ec647f3ebaed0d70d47809f89bd54c2a2f8fe4d6f545dd8232d7285";

    fn zakura_v7_vectors() -> Vec<serde_json::Value> {
        let listed: serde_json::Value = serde_json::from_str(include_str!(
            "../../sovright-relay/tests/fixtures/zakura_v7_vectors.json"
        ))
        .unwrap();
        listed["vectors"].as_array().unwrap().clone()
    }

    fn legacy_reward_v7_coinbase() -> Vec<u8> {
        zakura_v7_vectors()
            .iter()
            .find(|v| {
                v["bundles"]
                    == "deltas: transparent, coinbase; effects: transparent, coinbase; auth: none"
            })
            .map(|v| hex::decode(v["tx"].as_str().unwrap()).unwrap())
            .unwrap()
    }

    fn non_coinbase_v7_transactions() -> Vec<Vec<u8>> {
        zakura_v7_vectors()
            .iter()
            .filter(|v| !v["bundles"].as_str().unwrap().contains("coinbase"))
            .map(|v| hex::decode(v["tx"].as_str().unwrap()).unwrap())
            .collect()
    }

    fn template_transaction(raw: &[u8]) -> zcash_template_provider::types::TemplateTransaction {
        let mut display = if versioned::is_versioned_tx(raw) {
            versioned::txid(raw).unwrap()
        } else {
            let first: [u8; 32] = Sha256::digest(raw).into();
            Sha256::digest(first).into()
        };
        display.reverse();
        zcash_template_provider::types::TemplateTransaction {
            data: hex::encode(raw),
            hash: hex::encode(display),
            fee: 0,
            depends: vec![],
        }
    }

    #[test]
    fn coinbase_only_block_commitments_cover_every_template_transaction() {
        let mut template = template_for_commitment_test(legacy_reward_v7_coinbase());
        template.transactions = non_coinbase_v7_transactions()
            .iter()
            .map(|tx| template_transaction(tx))
            .collect();
        assert_eq!(template.transactions.len(), 5);
        let builder = TemplateBuilder::new(vec![], 256, None);
        assert_eq!(
            builder
                .block_commitments(&template, &template.coinbase)
                .unwrap(),
            literal(SIX_TX_BLOCK_COMMITMENTS)
        );
    }

    #[test]
    fn coinbase_only_block_commitments_use_the_placeholder_for_a_v4_transaction() {
        let mut template = template_for_commitment_test(legacy_reward_v7_coinbase());
        let third = non_coinbase_v7_transactions().remove(2);
        template.transactions = vec![
            template_transaction(&hex::decode(V4_TX_HEX).unwrap()),
            template_transaction(&third),
        ];
        let builder = TemplateBuilder::new(vec![], 256, None);
        assert_eq!(
            builder
                .block_commitments(&template, &template.coinbase)
                .unwrap(),
            literal(THREE_TX_BLOCK_COMMITMENTS)
        );
    }

    #[test]
    fn coinbase_only_block_commitments_refuse_an_unreadable_template_transaction() {
        let mut template = template_for_commitment_test(legacy_reward_v7_coinbase());
        let mut broken = template_transaction(&non_coinbase_v7_transactions()[0]);
        broken.data.truncate(broken.data.len() - 2);
        template.transactions = vec![broken];
        let builder = TemplateBuilder::new(vec![], 256, None);
        let err = builder
            .block_commitments(&template, &template.coinbase)
            .unwrap_err()
            .to_string();
        assert!(err.contains("block transaction 0"), "{err}");
    }

    fn expected_commitments_for_coinbase(template: &BlockTemplate, coinbase: &[u8]) -> [u8; 32] {
        let auth_root = versioned::coinbase_only_auth_data_root(coinbase).unwrap();
        calculate_block_commitments_hash(&template.chain_history_root, &Hash256(auth_root)).0
    }

    fn literal(hex_str: &str) -> [u8; 32] {
        hex::decode(hex_str).unwrap().try_into().unwrap()
    }

    /// Zebra v6.2.0's mainnet template (a v5 coinbase and no other
    /// transactions), shared with the template provider's tests.
    fn zebra_v5_template() -> BlockTemplate {
        let snapshot: serde_json::Value = serde_json::from_str(include_str!(
            "../../zcash-template-provider/tests/fixtures/zebra-6.2.0-getblocktemplate-mainnet_10.json"
        ))
        .unwrap();
        let coinbase = hex::decode(snapshot["coinbasetxn"]["data"].as_str().unwrap()).unwrap();
        let mut template = template_for_commitment_test(coinbase);
        // chainhistoryroot and merkleroot in internal order (Zebra prints them reversed).
        template.chain_history_root = Hash256(literal(
            "b5e0475805444c7faa715e13423ade144f20f3a35a9a10db5f1abd6ea60f4794",
        ));
        template.header.merkle_root = Hash256(literal(
            "8a3e898f9107c5686398af44e4227a546b8278950701ef1f4352ba6a7dc8d40d",
        ));
        template
    }

    /// Zakura's ZIP 248 test vector 4: a v7 coinbase with transparent outputs.
    fn zakura_v7_coinbase() -> Vec<u8> {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../sovright-relay/tests/fixtures/zakura_v7_vectors.json"
        ))
        .unwrap();
        hex::decode(vectors["vectors"][4]["tx"].as_str().unwrap()).unwrap()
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
    fn recomputes_coinbase_only_block_commitments_from_declared_coinbase() {
        let template = template_for_commitment_test(minimal_coinbase_with_script_sig(&[
            0x04, 0xff, 0xff, 0x10, 0x1d,
        ]));
        let builder = TemplateBuilder::new(vec![0x52], 256, None);
        let coinbase = builder.build_coinbase(&template).unwrap();

        let expected = expected_commitments_for_coinbase(&template, &coinbase);
        assert_ne!(expected, template.header.hash_block_commitments.0);
        assert_eq!(
            builder.block_commitments(&template, &coinbase).unwrap(),
            expected
        );
    }

    #[test]
    fn v5_template_commitments_match_zebra() {
        let template = zebra_v5_template();
        let builder = TemplateBuilder::new(vec![], 256, None);
        // Zebra's blockcommitmentshash, internal order.
        assert_eq!(
            builder
                .block_commitments(&template, &template.coinbase)
                .unwrap(),
            literal("cdccae3a6ab973239d896f1f241433aabfd8ea5485b7c4d5d0e34208f5f2e09f")
        );
    }

    #[test]
    fn v5_template_merkle_root_uses_the_v5_txid() {
        let template = zebra_v5_template();
        let builder = TemplateBuilder::new(vec![], 256, None);
        // Any coinbase other than the template's own is hashed; feed the same
        // bytes through a copy so the shortcut does not apply.
        let mut copy = template.clone();
        copy.header.merkle_root = Hash256([0; 32]);
        copy.coinbase = vec![0];
        assert_eq!(
            builder
                .calculate_merkle_root(&copy, &template.coinbase)
                .unwrap(),
            template.header.merkle_root.0
        );
    }

    #[test]
    fn v5_template_coinbase_takes_the_pool_and_miner_outputs() {
        let template = zebra_v5_template();
        let pool_script = vec![0x76, 0xa9, 0x14, 0xaa, 0xbb];
        let builder = TemplateBuilder::new(pool_script.clone(), 256, Some("hex:51".to_string()));
        let coinbase = builder.build_coinbase(&template).unwrap();

        let before = parse_transaction(&template.coinbase).unwrap();
        let after = parse_transaction(&coinbase).unwrap();
        assert_eq!(after.version, 5);
        assert_eq!(after.inputs.len(), before.inputs.len());
        assert_eq!(after.outputs[0].script_pubkey, pool_script);
        assert_eq!(after.outputs[0].value, before.outputs[0].value - 1);
        let miner = after.outputs.last().unwrap();
        assert_eq!((miner.value, miner.script_pubkey.clone()), (1, vec![0x51]));

        assert_ne!(
            builder.block_commitments(&template, &coinbase).unwrap(),
            builder.template_block_commitments(&template)
        );
        assert_eq!(
            builder.block_commitments(&template, &coinbase).unwrap(),
            expected_commitments_for_coinbase(&template, &coinbase)
        );
    }

    #[test]
    fn v7_coinbase_takes_the_pool_output_and_keeps_its_digests() {
        let template = template_for_commitment_test(zakura_v7_coinbase());
        let pool_script = vec![0x52, 0x53];
        let builder = TemplateBuilder::new(pool_script.clone(), 256, Some("hex:51".to_string()));
        let coinbase = builder.build_coinbase(&template).unwrap();

        let after = parse_transaction(&coinbase).unwrap();
        assert_eq!(after.version, 7);
        assert!(after.inputs.is_empty());
        assert_eq!(after.outputs[0].script_pubkey, pool_script);
        assert_eq!(after.outputs.last().unwrap().script_pubkey, vec![0x51]);

        // The leaf is the v7 auth commitment; only outputs changed, so it is
        // the template's.
        assert_eq!(
            versioned::auth_data_leaf(&coinbase).unwrap(),
            versioned::auth_data_leaf(&template.coinbase).unwrap()
        );
        assert_eq!(
            builder.block_commitments(&template, &coinbase).unwrap(),
            expected_commitments_for_coinbase(&template, &coinbase)
        );
        // The merkle leaf is the v7 txid, not a double SHA-256.
        assert_eq!(
            builder.calculate_merkle_root(&template, &coinbase).unwrap(),
            versioned::txid(&coinbase).unwrap()
        );
    }
}
