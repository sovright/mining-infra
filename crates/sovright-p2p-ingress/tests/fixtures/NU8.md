# NU8 activation fixture

`mainnet_nu8_3685000.hex` is the unmodified mainnet NU8 activation block
(height 3,685,000). It was taken from Blockchair's raw block API, which also
returns the node's `getblock` verbosity-2 fields. `mainnet_nu8_3685000.json`
freezes the block hash, raw-byte SHA-256, Merkle root, auth data root, chain
history root, block commitments, and each transaction's txid, auth digest,
version and size. The sizes come from the same API's raw transaction endpoint;
the six transactions concatenate to the block body. Block 3,685,001 names this
hash as its parent. A second explorer, zcashexplorer.app, shows the same hash,
size, Merkle root, nonce and txids in the same order.

The block bytes do not rest on the API alone. The tests check the header's
Equihash solution with the production validator, check that its hash meets
the target in its own nBits, and rebuild the header's Merkle root from the
transactions. The JD server test rebuilds `hashBlockCommitments` from the
coinbase, the other transactions' auth digests and the recorded chain history
root, and compares it with the header. The chain history root itself comes
only from the API. The txids and auth digests are one node's answers, not an
independent implementation.

The block holds a v7 coinbase, one v5 transparent transaction, three v7
transactions that each spend from an Ironwood bundle (two actions) to one
post-quantum transparent output (`pqvout`), and one v6 transaction that moves
one transparent input into an Ironwood bundle. Every transaction carries the
NU8 branch ID `0x42e13092`.

## Tests

`src/nu8_mainnet_block_tests.rs`:

- proof of work and target;
- versions and branch IDs;
- txids against the node and the header Merkle root;
- wtxids against the node's txid and auth digest, with the NU8 reader hint and
  a pre-NU7 hint;
- the submitblock gateway's raw-block reader finds the same six transaction
  boundaries as the block parser, including v7 followed by v6;
- exact block bytes from the all-prefilled compact block, the skeleton and the
  cached compact block; without the transactions every short ID is unresolved;
- authenticated loopback UDP into the sidecar in dry-run mode, which returns
  the exact block and its hash without submitting. The loopback relay uses
  10+3 FEC shards; a block of this size does not fit one compact relay object
  there, so it travels as raw segments, like the pre-NU8 mainnet fixture of
  similar size. The compact path over UDP is covered by the NU7 fixture only.

`src/submitblock_rpc.rs`: the block passes the submitblock gateway with the
production validator and reaches the mock relay and the mock Zebra once each.
Block 3,685,003 there holds only a v7 coinbase; this block adds v5, v6 and
non-coinbase v7 transactions.

`zcash-jd-server/src/server.rs`:

- Coinbase-Only `hashBlockCommitments` and auth data root for the block;
- the Coinbase-Only Merkle root for the block.

Nothing here submits to a node. The v7 coinbase is prefilled in every compact
block, so short-ID resolution covers the five non-coinbase transactions only.
