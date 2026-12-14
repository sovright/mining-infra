//! Interop test against `zakura-network`'s own block-sync server.
//!
//! The server is a `ZakuraTestNode` from the crate's test kit: the production
//! header-sync and block-sync reactors, anchored at the NU7 fixture block and
//! serving it from a block range source. Its `Status` and `GetBlocks` handling is
//! the code a Zakura v1.10 node runs, so this checks that our stream-6 client
//! reads a real node's tip announcement and gets the block from it. It still runs
//! on loopback, not against a live node.
#![cfg(all(feature = "zakura-native", feature = "test-support"))]

use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use serde_json::Value;
use sovright_zakura_native::{
    native::{NativeAdvert, NativeStats, TipClient, spawn_endpoint},
    test_support::block_from_bytes,
};
use tokio::{sync::mpsc, time::timeout};
use zakura_chain::{block, parameters::Network};
use zakura_network::{
    BoxError, PeerSource,
    zakura::{
        BlockRangeRead, BlockRangeReadResult, BlockRangeSource, FullStateFrontiers,
        testkit::ZakuraTestNode,
    },
};

const FIXTURE_HEX: &str =
    include_str!("../../sovright-p2p-ingress/tests/fixtures/testnet_nu7_4465026.hex");
const FIXTURE_META: &str =
    include_str!("../../sovright-p2p-ingress/tests/fixtures/testnet_nu7_4465026.json");

/// Upper bound for each step that waits on the network.
const STEP: Duration = Duration::from_secs(30);

/// Serves one block at one height, and nothing else.
#[derive(Debug)]
struct OneBlock {
    height: block::Height,
    bytes: Vec<u8>,
}

impl BlockRangeSource for OneBlock {
    fn read(
        &self,
        request: BlockRangeRead,
    ) -> Pin<Box<dyn Future<Output = Result<BlockRangeReadResult, BoxError>> + Send + 'static>>
    {
        let fits = request.count >= 1
            && request.start_height == self.height
            && self.bytes.len() <= request.max_body_bytes as usize;
        let blocks = if fits {
            vec![(self.height, self.bytes.clone())]
        } else {
            Vec::new()
        };
        Box::pin(async move {
            Ok(BlockRangeReadResult {
                blocks,
                lease: request.lease,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zakura_block_sync_node_announces_and_serves_its_tip() {
    let fixture = hex::decode(FIXTURE_HEX.trim()).expect("the fixture is hex");
    let meta: Value = serde_json::from_str(FIXTURE_META).expect("the fixture metadata is JSON");
    let block = block_from_bytes(&fixture).expect("the fixture is a valid serialized block");
    let height = block::Height(
        meta["height"]
            .as_u64()
            .and_then(|height| u32::try_from(height).ok())
            .expect("the fixture metadata has a height"),
    );
    let hash = block.hash();
    let network = Network::new_default_testnet();

    let node = ZakuraTestNode::builder(7)
        .handshake_network(network.clone())
        .header_sync_driver(
            network.clone(),
            (height, hash),
            FullStateFrontiers {
                finalized_height: height,
                verified_block_tip: height,
                verified_block_hash: hash,
            },
            None,
        )
        .block_range_source(Arc::new(OneBlock {
            height,
            bytes: fixture.clone(),
        }))
        .spawn()
        .await
        .expect("the Zakura test node starts");
    let node_addr = node.node_addr().await;
    let socket = node_addr
        .direct
        .iter()
        .find(|socket| socket.ip().is_loopback() && socket.port() != 0)
        .expect("the test node listens on loopback");
    let bootstrap = format!("{}@{socket}", node_addr.id);

    let stats = Arc::new(NativeStats::default());
    let (advert_tx, mut adverts) = mpsc::channel::<NativeAdvert>(8);
    let client = TipClient::new(advert_tx, Arc::clone(&stats));
    let identity = tempfile::tempdir().expect("a temporary identity directory");
    let listen: SocketAddr = "127.0.0.1:0".parse().expect("a valid loopback address");
    let ingress = spawn_endpoint(
        network,
        identity.path().into(),
        listen,
        &[bootstrap],
        Arc::new(client.clone()),
    )
    .expect("the ingress endpoint starts");

    // The node announces its tip when the block-sync session opens.
    let advert = timeout(STEP, adverts.recv())
        .await
        .expect("the node's tip announcement arrives in time")
        .expect("the advert channel stays open");
    assert_eq!(advert.hash, hash);
    assert_eq!(advert.height, height);
    assert!(matches!(advert.source, PeerSource::Zakura(_)));

    let fetched = timeout(STEP, client.fetch(&advert))
        .await
        .expect("the body arrives in time")
        .expect("the node serves its tip");
    assert_eq!(
        fetched, fixture,
        "the node sends the stored bytes unchanged"
    );

    // A height the node cannot serve is refused, and the session survives it.
    let below = NativeAdvert {
        hash: block::Hash([0x11; 32]),
        height: block::Height(height.0 - 1),
        source: advert.source.clone(),
    };
    let refused = timeout(STEP, client.fetch(&below))
        .await
        .expect("an unservable height is answered in time");
    assert!(refused.is_err(), "the node does not serve below its range");
    assert_eq!(client.sessions(), 1, "the session survives a refusal");

    ingress.shutdown().await;
    node.shutdown().await;
}
