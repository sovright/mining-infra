//! A fake Zakura native peer for tests.
//!
//! It runs the real `zakura-network` transport with a stream-6 service of ours: it
//! announces a tip only when told to, serves what `serve` returns, and has no chain
//! state. Passing a test against it says nothing about compatibility with stock
//! zakurad; the interop test runs `zakura-network`'s own block-sync node for that.

use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tempfile::TempDir;
use tokio::time::timeout;
use zakura_chain::{
    block::{self, Block},
    serialization::ZcashDeserializeInto,
};
use zakura_network::{
    BoxError,
    zakura::{
        BlockSyncMessage, BlockSyncStatus, FramedRecv, FramedSend, Peer, Service, SessionPolicy,
        Stream, ZAKURA_STREAM_BLOCK_SYNC, ZakuraConnId, ZakuraEndpoint, ZakuraPeerId,
    },
};

use crate::native::{BLOCK_SYNC_STREAMS, NativeNetwork, block_sync_session_policy, spawn_endpoint};

/// Chooses the block the fake peer returns for a requested hash.
pub type Serve = Arc<dyn Fn(&block::Hash) -> Option<Arc<Block>> + Send + Sync>;

/// Parses serialized block bytes.
pub fn block_from_bytes(bytes: &[u8]) -> Result<Arc<Block>, BoxError> {
    Ok(Arc::new(bytes.zcash_deserialize_into()?))
}

/// Serves `block` for its own hash and nothing else.
pub fn serve_block(block: Arc<Block>) -> Serve {
    Arc::new(move |hash| (*hash == block.hash()).then(|| Arc::clone(&block)))
}

/// Serves nothing: every request is answered as unavailable.
pub fn serve_nothing() -> Serve {
    Arc::new(|_| None)
}

/// Serves `block` for its own hash while `enabled` is set, and nothing else.
pub fn serve_block_when(block: Arc<Block>, enabled: Arc<AtomicBool>) -> Serve {
    Arc::new(move |hash| {
        (enabled.load(Ordering::SeqCst) && *hash == block.hash()).then(|| Arc::clone(&block))
    })
}

/// Serves `block` for any requested hash: a misbehaving peer.
pub fn serve_for_any_hash(block: Arc<Block>) -> Serve {
    Arc::new(move |_| Some(Arc::clone(&block)))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fake peer's stream-6 server.
struct TipServer {
    serve: Serve,
    /// The hash announced at each height. The last entry is the tip.
    tips: Mutex<BTreeMap<block::Height, block::Hash>>,
    sessions: Mutex<HashMap<ZakuraPeerId, (ZakuraConnId, FramedSend)>>,
    statuses: AtomicU64,
    block_requests: AtomicU64,
}

impl std::fmt::Debug for TipServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TipServer").finish_non_exhaustive()
    }
}

impl TipServer {
    fn status(&self) -> Option<BlockSyncStatus> {
        let tips = lock(&self.tips);
        let (height, hash) = tips.last_key_value()?;
        Some(BlockSyncStatus {
            servable_low: block::Height(1),
            servable_high: *height,
            tip_hash: *hash,
            ..BlockSyncStatus::default()
        })
    }

    async fn serve_session(self: Arc<Self>, mut recv: FramedRecv, send: FramedSend) {
        while let Some(frame) = recv.recv().await {
            let Ok(message) = BlockSyncMessage::decode_frame(frame) else {
                break;
            };
            let replies = match message {
                BlockSyncMessage::Status(_) => {
                    self.statuses.fetch_add(1, Ordering::Relaxed);
                    Vec::new()
                }
                BlockSyncMessage::GetBlocks {
                    start_height,
                    count,
                } => {
                    self.block_requests.fetch_add(1, Ordering::Relaxed);
                    let hash = lock(&self.tips).get(&start_height).copied();
                    match hash.and_then(|hash| (self.serve)(&hash)) {
                        Some(block) => vec![
                            BlockSyncMessage::Block(block),
                            BlockSyncMessage::BlocksDone {
                                start_height,
                                returned: 1,
                            },
                        ],
                        None => vec![BlockSyncMessage::RangeUnavailable {
                            start_height,
                            count,
                        }],
                    }
                }
                _ => Vec::new(),
            };
            for reply in replies {
                let Ok(frame) = reply.encode_frame() else {
                    return;
                };
                if send.send(frame).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Registers the server as a `Service` without giving the transport an `Arc`
/// cycle through it.
#[derive(Clone, Debug)]
struct TipServerService(Arc<TipServer>);

impl Service for TipServerService {
    fn name(&self) -> &'static str {
        "sovright-fake-tip-server"
    }

    fn streams(&self) -> &[Stream] {
        &BLOCK_SYNC_STREAMS
    }

    fn session_policy(&self) -> SessionPolicy {
        block_sync_session_policy()
    }

    fn owns_connection_for_peer(&self, peer: &ZakuraPeerId, conn_id: ZakuraConnId) -> bool {
        lock(&self.0.sessions)
            .get(peer)
            .is_some_and(|(owner, _)| *owner == conn_id)
    }

    fn add_peer(&self, mut peer: Peer) {
        let Some((recv, send)) = peer.take_stream(ZAKURA_STREAM_BLOCK_SYNC) else {
            return;
        };
        lock(&self.0.sessions).insert(peer.id.clone(), (peer.conn_id, send.clone()));
        let server = Arc::clone(&self.0);
        tokio::spawn(async move {
            if let Some(status) = server.status()
                && let Ok(frame) = BlockSyncMessage::Status(status).encode_frame()
            {
                let _ = send.send(frame).await;
            }
            server.serve_session(recv, send).await;
        });
    }

    fn remove_peer(&self, peer: &ZakuraPeerId, conn_id: ZakuraConnId) {
        let mut sessions = lock(&self.0.sessions);
        if sessions
            .get(peer)
            .is_some_and(|(owner, _)| *owner == conn_id)
        {
            sessions.remove(peer);
        }
    }
}

/// A fake native peer on 127.0.0.1 with no bootstrap peers.
pub struct FakePeer {
    endpoint: ZakuraEndpoint,
    server: Arc<TipServer>,
    _identity: TempDir,
}

impl FakePeer {
    /// Starts the fake peer.
    pub async fn spawn(network: NativeNetwork, serve: Serve) -> Result<Self, BoxError> {
        let identity = tempfile::tempdir()?;
        let listen: SocketAddr = "127.0.0.1:0".parse()?;
        let server = Arc::new(TipServer {
            serve,
            tips: Mutex::new(BTreeMap::new()),
            sessions: Mutex::new(HashMap::new()),
            statuses: AtomicU64::new(0),
            block_requests: AtomicU64::new(0),
        });
        let endpoint = spawn_endpoint(
            network.zakura(),
            identity.path().into(),
            listen,
            &[],
            Arc::new(TipServerService(Arc::clone(&server))),
        )?;
        Ok(Self {
            endpoint,
            server,
            _identity: identity,
        })
    }

    /// The `node_id@ip:port` a source uses to dial this peer.
    pub async fn bootstrap_addr(&self) -> Result<String, BoxError> {
        let addr = self.endpoint.node_addr().await;
        let socket = addr
            .direct
            .iter()
            .find(|socket| socket.ip().is_loopback() && socket.port() != 0)
            .ok_or("the fake peer has no loopback address")?;
        Ok(format!("{}@{socket}", addr.id))
    }

    /// Waits until some peer has connected.
    pub async fn wait_for_peer(&self, within: Duration) -> Result<(), BoxError> {
        let mut peers = self.endpoint.supervisor().subscribe();
        timeout(within, async {
            while peers.borrow_and_update().is_empty() {
                peers.changed().await?;
            }
            Ok::<_, BoxError>(())
        })
        .await
        .map_err(|_| "no peer connected in time")?
    }

    /// Waits until some peer has a block-sync session with this one, so a tip
    /// announced now reaches it.
    pub async fn wait_for_session(&self, within: Duration) -> Result<(), BoxError> {
        timeout(within, async {
            while lock(&self.server.sessions).is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "no block-sync session opened in time".into())
    }

    /// Announces `hash` as this peer's new tip, one height above the last one, to
    /// connected peers and to peers that connect later.
    pub async fn advertise(&self, hash: block::Hash) -> Result<(), BoxError> {
        {
            let mut tips = lock(&self.server.tips);
            let next = tips
                .last_key_value()
                .map_or(block::Height(1), |(height, _)| block::Height(height.0 + 1));
            tips.insert(next, hash);
        }
        let status = self.server.status().ok_or("no tip to announce")?;
        let frame = BlockSyncMessage::Status(status).encode_frame()?;
        let sessions: Vec<FramedSend> = lock(&self.server.sessions)
            .values()
            .map(|(_, send)| send.clone())
            .collect();
        for send in sessions {
            // A session that closed meanwhile no longer needs the tip.
            let _ = send.send(frame.clone()).await;
        }
        Ok(())
    }

    /// Tip announcements this peer received from its peers.
    pub fn adverts_received(&self) -> u64 {
        self.server.statuses.load(Ordering::Relaxed)
    }

    /// Block requests this peer received, retries included.
    pub fn block_requests_received(&self) -> u64 {
        self.server.block_requests.load(Ordering::Relaxed)
    }

    /// The underlying endpoint.
    pub fn endpoint(&self) -> &ZakuraEndpoint {
        &self.endpoint
    }
}
