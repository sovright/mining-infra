//! Loopback test over the real Zakura native protocol, below the bounded fetcher.
//!
//! Both ends run the published `zakura-network` transport on 127.0.0.1, with no
//! header sync and no chain database. The fake peer's stream-6 server is our own
//! code (`test_support`), so this test is no evidence of compatibility with stock
//! zakurad; `tests/interop.rs` checks against `zakura-network`'s own server.
#![cfg(all(feature = "zakura-native", feature = "test-support"))]

use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use serde_json::Value;
use sovright_zakura_native::{
    native::{NativeAdvert, NativeNetwork, NativeStats, TipClient, spawn_endpoint},
    test_support::{FakePeer, block_from_bytes, serve_block},
};
use tokio::{sync::mpsc, time::timeout};
use zakura_chain::{
    block::{self, Block},
    parameters::Network,
    serialization::ZcashDeserializeInto,
};
use zakura_network::PeerSource;

const FIXTURE_HEX: &str =
    include_str!("../../sovright-p2p-ingress/tests/fixtures/testnet_nu7_4465026.hex");
const FIXTURE_META: &str =
    include_str!("../../sovright-p2p-ingress/tests/fixtures/testnet_nu7_4465026.json");

/// Upper bound for each step that waits on the network.
const STEP: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_advert_and_fetch_preserve_the_nu7_fixture_bytes() {
    let fixture = hex::decode(FIXTURE_HEX.trim()).expect("the fixture is hex");
    let meta: Value = serde_json::from_str(FIXTURE_META).expect("the fixture metadata is JSON");
    let block = block_from_bytes(&fixture).expect("the fixture is a valid serialized block");
    assert_eq!(block.hash().to_string(), meta["hash"].as_str().unwrap());

    let peer = FakePeer::spawn(NativeNetwork::Testnet, serve_block(Arc::clone(&block)))
        .await
        .expect("the fake peer starts");
    let bootstrap = timeout(STEP, peer.bootstrap_addr())
        .await
        .expect("the fake peer reports its address in time")
        .expect("the fake peer listens on loopback");

    let stats = Arc::new(NativeStats::default());
    let (advert_tx, mut adverts) = mpsc::channel::<NativeAdvert>(8);
    let identity = tempfile::tempdir().expect("a temporary identity directory");
    let listen: SocketAddr = "127.0.0.1:0".parse().expect("a valid loopback address");
    let client = TipClient::new(advert_tx, Arc::clone(&stats));
    let ingress = spawn_endpoint(
        Network::new_default_testnet(),
        identity.path().into(),
        listen,
        &[bootstrap],
        Arc::new(client.clone()),
    )
    .expect("the ingress endpoint starts");

    // Stateless: neither end runs Zakura's block-sync reactor.
    assert!(ingress.block_sync().is_none());
    assert!(peer.endpoint().block_sync().is_none());

    peer.wait_for_session(STEP)
        .await
        .expect("the ingress opens a block-sync session in time");
    peer.advertise(block.hash())
        .await
        .expect("the fake peer announces the fixture as its tip");

    let advert = timeout(STEP, adverts.recv())
        .await
        .expect("the advertisement arrives in time")
        .expect("the advert channel stays open");
    assert_eq!(advert.hash, block.hash());
    assert_eq!(advert.height, block::Height(1));
    assert!(matches!(advert.source, PeerSource::Zakura(_)));
    assert_eq!(stats.adverts_received.load(Ordering::Relaxed), 1);

    let fetched = timeout(STEP, client.fetch(&advert))
        .await
        .expect("the body arrives in time")
        .expect("the fake peer serves the advertised block");
    let fetched_block: Block = fetched
        .zcash_deserialize_into()
        .expect("the fetched bytes are a valid serialized block");
    assert_eq!(fetched_block.hash(), advert.hash);
    assert_eq!(fetched, fixture, "the bytes sent equal the fixture");
    assert_eq!(peer.block_requests_received(), 1);
    assert_eq!(peer.adverts_received(), 0, "the ingress announces nothing");

    // Failure paths, bounded in time: a height the fake peer lacks, and a hash
    // that is not the block at a height it has.
    let unknown_height = NativeAdvert {
        hash: block::Hash([0x11; 32]),
        height: block::Height(2),
        source: advert.source.clone(),
    };
    let missing = timeout(STEP, client.fetch(&unknown_height))
        .await
        .expect("a missing block is answered in time");
    assert!(missing.is_err(), "an unknown height is not served");

    let wrong_hash = NativeAdvert {
        hash: block::Hash([0x11; 32]),
        ..advert.clone()
    };
    let wrong = timeout(STEP, client.fetch(&wrong_hash))
        .await
        .expect("another block is answered in time");
    assert!(wrong.is_err(), "a block with another hash is refused");

    // The session survives both, and serves the fixture again.
    let again = timeout(STEP, client.fetch(&advert))
        .await
        .expect("the body arrives in time")
        .expect("the session still serves the fixture");
    assert_eq!(again, fixture);

    // Close, bounded in time: the fake peer drops the ingress, and the ingress
    // supervisor sees its peer set change.
    let mut ingress_peers = ingress.supervisor().subscribe();
    ingress_peers.borrow_and_update();
    let supervisor = peer.endpoint().supervisor();
    for id in supervisor.registered_ids().await {
        assert!(supervisor.disconnect_peer(&id).await);
    }
    timeout(STEP, ingress_peers.changed())
        .await
        .expect("the ingress sees the close in time")
        .expect("the ingress supervisor outlives the test");
}
