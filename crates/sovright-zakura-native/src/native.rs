//! A stateless Zakura native peer: no header sync, no chain database and no
//! discovery.
//!
//! Zakura 1.9.2 removed legacy gossip, so native peers no longer advertise new
//! blocks by hash. A Zakura node now tells each block-sync peer (stream 6) the
//! highest block it can serve, in a `Status` message, when the session opens and
//! within about a second of each new tip. This endpoint runs only that stream, as
//! a client: every `Status` that raises a peer's servable tip, the first one on a
//! session included, is an advertisement of `tip_hash` at `servable_high`. The
//! body is then asked of that peer alone, with one `GetBlocks` for that height,
//! and must hash to `tip_hash`.
//!
//! The endpoint sends no `Status` of its own, so Zakura nodes never ask it for
//! blocks; a `GetBlocks` that comes anyway is answered `RangeUnavailable`.
//!
//! It dials only the configured peers. Any peer may still connect to it, and every
//! connected peer can advertise to it.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::{JoinError, JoinHandle, JoinSet},
    time::timeout,
};
use zakura_chain::{block, parameters::Network};
use zakura_network::{
    BoxError, Config, P2pStack, PeerSource,
    zakura::{
        BlockSyncMessage, BlockSyncStatus, Frame, FramedRecv, FramedSend, MAX_BS_MESSAGE_BYTES,
        MSG_BS_BLOCK, Peer, Service, ServiceRegistry, SessionOpening, SessionPolicy, Stream,
        StreamQueueDepths, ZAKURA_CAP_BLOCK_SYNC_REGULATED,
        ZAKURA_REGULATED_BLOCK_SYNC_STREAM_VERSION, ZAKURA_STREAM_BLOCK_SYNC, ZakuraConfig,
        ZakuraConnId, ZakuraEndpoint, ZakuraHandshakeConfig, ZakuraLocalLimits, ZakuraPeerId,
        ZakuraProtocolHandler, ZakuraSupervisorHandle, ZakuraTrace,
    },
};
use zakura_quic::{NodeAddr, NodeId, QuicEndpoint};

/// A block hash in internal byte order. Its `Display` gives the usual reversed hex.
pub use zakura_chain::block::Hash as BlockHash;

/// The stream-6 frame cap: the largest message plus the 8-byte frame header, as
/// Zakura declares it.
const BLOCK_SYNC_FRAME_BYTES: u32 = (MAX_BS_MESSAGE_BYTES + 8) as u32;

/// Frames either side of a stream-6 session may queue. A client has at most one
/// request open per peer, so a few slots are plenty.
const BLOCK_SYNC_QUEUE_DEPTH: usize = 8;

/// The stream-6 layout this endpoint registers: Zakura's kind, version and
/// capability, without Zakura's message table, which it keeps private. Frames are
/// still checked when they are decoded.
pub const BLOCK_SYNC_STREAMS: [Stream; 1] = [Stream {
    kind: ZAKURA_STREAM_BLOCK_SYNC,
    version: ZAKURA_REGULATED_BLOCK_SYNC_STREAM_VERSION,
    frame_cap: BLOCK_SYNC_FRAME_BYTES,
    capability: ZAKURA_CAP_BLOCK_SYNC_REGULATED,
    queue_depths: Some(StreamQueueDepths {
        inbound: BLOCK_SYNC_QUEUE_DEPTH,
        outbound: BLOCK_SYNC_QUEUE_DEPTH,
    }),
    ..Stream::PERSISTENT
}];

/// The session policy Zakura's own block-sync service uses: either side opens
/// the stream, and a session that ends may open again on the same connection.
pub fn block_sync_session_policy() -> SessionPolicy {
    SessionPolicy {
        opening: SessionOpening::EitherSide,
        reopen: true,
    }
}

/// A new tip announced by a native peer.
#[derive(Clone, Debug)]
pub struct NativeAdvert {
    /// The announced tip hash.
    pub hash: block::Hash,
    /// The announced tip height.
    pub height: block::Height,
    /// The peer that announced it.
    pub source: PeerSource,
}

/// Returns a config for a native-only node with `identity_dir` as its identity
/// directory. Only the network, the identity directory, the listen address and the
/// per-IP connection limit are read from it.
pub fn stateless_config(
    network: Network,
    identity_dir: PathBuf,
    listen_addr: SocketAddr,
) -> Config {
    let mut config = Config {
        network,
        p2p_stack: P2pStack::Zakura,
        identity_dir,
        ..Config::default()
    };
    config.zakura = ZakuraConfig {
        listen_addr: Some(listen_addr),
        bootstrap_peers: Vec::new(),
        ..config.zakura
    };
    config
}

/// Reads one bootstrap peer, `node_id@ip:port`: a node id in `zakura-quic`'s text
/// form, then a socket address.
pub fn parse_bootstrap_peer(entry: &str) -> Result<NodeAddr, BoxError> {
    let (node_id, address) = entry.split_once('@').ok_or("expected node_id@ip:port")?;
    let node_id = NodeId::from_str(node_id)
        .map_err(|error| format!("invalid node id {node_id:?}: {error:?}"))?;
    let address = address
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid address {address:?}: {error}"))?;
    Ok(NodeAddr::with_addrs(node_id, [address]))
}

/// Checks one bootstrap peer the way [`spawn_endpoint`] reads it.
pub fn check_bootstrap_peer(entry: &str) -> Result<(), BoxError> {
    parse_bootstrap_peer(entry).map(|_| ())
}

/// Starts a native endpoint that runs `service` and nothing else, and keeps a
/// dial to each of `bootstrap_peers`, redialed with backoff until shutdown.
///
/// This is `ZakuraEndpoint::new`'s endpoint without sync services: no header
/// sync, no block-sync reactor and no discovery. The node key lives in
/// `identity_dir`, which must not be a real node's.
pub fn spawn_endpoint(
    network: Network,
    identity_dir: PathBuf,
    listen_addr: SocketAddr,
    bootstrap_peers: &[String],
    service: Arc<dyn Service>,
) -> Result<ZakuraEndpoint, BoxError> {
    let dials = bootstrap_peers
        .iter()
        .map(|entry| parse_bootstrap_peer(entry))
        .collect::<Result<Vec<_>, _>>()?;
    let mut config = stateless_config(network.clone(), identity_dir, listen_addr);
    // Fails the start, rather than using a new key each time, when the identity
    // directory cannot be read or written.
    config.pin_stable_zakura_identity()?;
    let secret = config.zakura_secret_key()?;
    let limits = ZakuraLocalLimits::for_node(&config, &[]);
    let registry = Arc::new(ServiceRegistry::new(vec![service])?);
    let quic = QuicEndpoint::bind(
        secret,
        &limits.quic_bind_config(vec![listen_addr]),
        &limits.quic,
    )?;
    let supervisor = ZakuraSupervisorHandle::new(config.zakura.max_connections_per_ip());
    let handler = ZakuraProtocolHandler::new_with_registry_and_trace(
        supervisor,
        network.clone(),
        ZakuraHandshakeConfig::for_network(&network),
        limits,
        registry,
        ZakuraTrace::noop(),
    )
    .with_local_node_id(quic.local_id());
    quic.serve(handler.clone())?;
    let endpoint = ZakuraEndpoint::new(quic, handler);
    for addr in dials {
        // `ZakuraEndpoint::shutdown` stops these dials.
        drop(endpoint.spawn_native_dial(addr));
    }
    Ok(endpoint)
}

/// The one open block request on a session.
struct OpenRequest {
    height: block::Height,
    hash: block::Hash,
    reply: oneshot::Sender<Result<Vec<u8>, BoxError>>,
}

/// One admitted stream-6 session.
struct ClientSession {
    conn_id: ZakuraConnId,
    session_id: u64,
    send: FramedSend,
    /// The highest tip this session announced.
    tip: Option<block::Height>,
    /// The request still waiting for its block.
    request: Option<OpenRequest>,
    /// The height of an answered request whose end of range has not come yet.
    ending: Option<block::Height>,
}

impl ClientSession {
    fn is(&self, conn_id: ZakuraConnId, session_id: u64) -> bool {
        self.conn_id == conn_id && self.session_id == session_id
    }
}

/// What a stream-6 frame from a peer comes to.
#[derive(Debug)]
enum Inbound {
    /// Nothing more to do.
    Nothing,
    /// A new tip.
    Advert(NativeAdvert),
    /// Answer a request with `RangeUnavailable`.
    Refuse {
        start_height: block::Height,
        count: u32,
    },
    /// The peer broke the protocol: close its connection.
    Close(&'static str),
}

struct TipClientInner {
    adverts: mpsc::Sender<NativeAdvert>,
    stats: Arc<NativeStats>,
    sessions: Mutex<HashMap<ZakuraPeerId, ClientSession>>,
}

/// The stream-6 client: takes each peer's tip announcements and asks that peer
/// for those blocks.
#[derive(Clone)]
pub struct TipClient {
    inner: Arc<TipClientInner>,
}

impl std::fmt::Debug for TipClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TipClient")
            .field("sessions", &lock(&self.inner.sessions).len())
            .finish_non_exhaustive()
    }
}

impl TipClient {
    /// A client that queues new tips on `adverts` and counts them in `stats`.
    pub fn new(adverts: mpsc::Sender<NativeAdvert>, stats: Arc<NativeStats>) -> Self {
        Self {
            inner: Arc::new(TipClientInner {
                adverts,
                stats,
                sessions: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// The number of peers with an open block-sync session.
    pub fn sessions(&self) -> usize {
        lock(&self.inner.sessions).len()
    }

    /// Asks the peer that announced `advert` for that block and returns the bytes
    /// it sent, once they decode to a block that hashes to the announced hash.
    ///
    /// Each peer has at most one request open. A session that closes fails its
    /// open request.
    pub async fn fetch(&self, advert: &NativeAdvert) -> Result<Vec<u8>, BoxError> {
        let PeerSource::Zakura(peer) = &advert.source else {
            return Err("only a native peer can be asked for a block".into());
        };
        let (reply, answer) = oneshot::channel();
        let send = {
            let mut sessions = lock(&self.inner.sessions);
            let session = sessions
                .get_mut(peer)
                .ok_or("the peer has no block-sync session")?;
            if session.request.is_some() {
                return Err("the peer still has a block request open".into());
            }
            session.request = Some(OpenRequest {
                height: advert.height,
                hash: advert.hash,
                reply,
            });
            session.send.clone()
        };
        let frame = BlockSyncMessage::GetBlocks {
            start_height: advert.height,
            count: 1,
        }
        .encode_frame()?;
        if send.send(frame).await.is_err() {
            return Err("the block-sync session closed".into());
        }
        answer
            .await
            .map_err(|_| "the block-sync session closed before the block came")?
    }

    /// Queues `advert` for the fetcher and counts it, or drops and counts it when
    /// the queue is full.
    fn queue(&self, advert: NativeAdvert) {
        self.inner
            .stats
            .adverts_received
            .fetch_add(1, Ordering::Relaxed);
        if self.inner.adverts.try_send(advert).is_err() {
            self.inner
                .stats
                .adverts_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Works out what one frame from `peer`'s session comes to.
    fn on_frame(
        &self,
        peer: &ZakuraPeerId,
        conn_id: ZakuraConnId,
        session_id: u64,
        frame: Frame,
    ) -> Inbound {
        // A block's payload is its message type, then the block as serialized.
        let raw = (frame.message_type == u16::from(MSG_BS_BLOCK))
            .then(|| frame.payload.get(1..).map(<[u8]>::to_vec))
            .flatten();
        let Ok(message) = BlockSyncMessage::decode_frame(frame) else {
            return Inbound::Close("an undecodable block-sync frame");
        };
        let mut sessions = lock(&self.inner.sessions);
        let Some(session) = sessions
            .get_mut(peer)
            .filter(|session| session.is(conn_id, session_id))
        else {
            return Inbound::Nothing;
        };
        match message {
            BlockSyncMessage::Status(status) => new_tip(&mut session.tip, peer, &status),
            BlockSyncMessage::GetBlocks {
                start_height,
                count,
            } => Inbound::Refuse {
                start_height,
                count,
            },
            BlockSyncMessage::Block(block) => {
                let Some(request) = session.request.take() else {
                    return Inbound::Close("a block that was not requested");
                };
                session.ending = Some(request.height);
                let answer = match raw {
                    Some(raw) if block.hash() == request.hash => Ok(raw),
                    _ => Err(format!(
                        "the peer returned block {} at height {:?} for {}",
                        block.hash(),
                        request.height,
                        request.hash
                    )
                    .into()),
                };
                let _ = request.reply.send(answer);
                Inbound::Nothing
            }
            BlockSyncMessage::BlocksDone { start_height, .. }
            | BlockSyncMessage::RangeUnavailable { start_height, .. } => {
                if session.ending == Some(start_height) {
                    session.ending = None;
                    return Inbound::Nothing;
                }
                match session.request.take() {
                    Some(request) if request.height == start_height => {
                        let _ = request.reply.send(Err(format!(
                            "the peer did not return block {} at height {:?}",
                            request.hash, request.height
                        )
                        .into()));
                        Inbound::Nothing
                    }
                    _ => Inbound::Close("the end of a range that was not requested"),
                }
            }
        }
    }

    async fn run_session(
        self,
        peer: ZakuraPeerId,
        conn_id: ZakuraConnId,
        session_id: u64,
        mut recv: FramedRecv,
        send: FramedSend,
        close: impl Fn() + Send,
    ) {
        while let Some(frame) = recv.recv().await {
            match self.on_frame(&peer, conn_id, session_id, frame) {
                Inbound::Nothing => {}
                Inbound::Advert(advert) => self.queue(advert),
                Inbound::Refuse {
                    start_height,
                    count,
                } => {
                    let refusal = BlockSyncMessage::RangeUnavailable {
                        start_height,
                        count,
                    };
                    let Ok(frame) = refusal.encode_frame() else {
                        close();
                        break;
                    };
                    if send.send(frame).await.is_err() {
                        break;
                    }
                }
                Inbound::Close(reason) => {
                    tracing::warn!(?peer, reason, "closing a Zakura native connection");
                    close();
                    break;
                }
            }
        }
        self.end_session(&peer, conn_id, session_id);
    }

    /// Forgets `peer`'s session if it is still this one. Dropping the session
    /// fails its open request.
    fn end_session(&self, peer: &ZakuraPeerId, conn_id: ZakuraConnId, session_id: u64) {
        let mut sessions = lock(&self.inner.sessions);
        if sessions
            .get(peer)
            .is_some_and(|session| session.is(conn_id, session_id))
        {
            sessions.remove(peer);
        }
    }
}

/// Records a `Status` against `tip`, a session's highest announced tip: a tip
/// above every earlier one on the session is a new tip.
fn new_tip(
    tip: &mut Option<block::Height>,
    peer: &ZakuraPeerId,
    status: &BlockSyncStatus,
) -> Inbound {
    if tip.is_some_and(|tip| status.servable_high <= tip) {
        return Inbound::Nothing;
    }
    *tip = Some(status.servable_high);
    Inbound::Advert(NativeAdvert {
        hash: status.tip_hash,
        height: status.servable_high,
        source: PeerSource::Zakura(peer.clone()),
    })
}

impl Service for TipClient {
    fn name(&self) -> &'static str {
        "sovright-tip-client"
    }

    fn streams(&self) -> &[Stream] {
        &BLOCK_SYNC_STREAMS
    }

    fn session_policy(&self) -> SessionPolicy {
        block_sync_session_policy()
    }

    fn owns_connection_for_peer(&self, peer: &ZakuraPeerId, conn_id: ZakuraConnId) -> bool {
        lock(&self.inner.sessions)
            .get(peer)
            .is_some_and(|session| session.conn_id == conn_id)
    }

    fn add_peer(&self, mut peer: Peer) {
        let Some((session_id, version, recv, send)) =
            peer.take_versioned_stream_with_session_id(ZAKURA_STREAM_BLOCK_SYNC)
        else {
            return;
        };
        let connection = peer.cancel_token();
        if version != ZAKURA_REGULATED_BLOCK_SYNC_STREAM_VERSION {
            connection.cancel();
            return;
        }
        let id = peer.id.clone();
        let conn_id = peer.conn_id;
        // A session it replaces is dropped, which fails that session's request.
        lock(&self.inner.sessions).insert(
            id.clone(),
            ClientSession {
                conn_id,
                session_id,
                send: send.clone(),
                tip: None,
                request: None,
                ending: None,
            },
        );
        let client = self.clone();
        let session_ended = peer.service_cancel_token();
        tokio::spawn(async move {
            let close = {
                let connection = connection.clone();
                move || connection.cancel()
            };
            tokio::select! {
                () = session_ended.cancelled() => client.end_session(&id, conn_id, session_id),
                () = client.clone().run_session(id.clone(), conn_id, session_id, recv, send, close) => {}
            }
        });
    }

    fn remove_peer(&self, peer: &ZakuraPeerId, conn_id: ZakuraConnId) {
        let mut sessions = lock(&self.inner.sessions);
        if sessions
            .get(peer)
            .is_some_and(|session| session.conn_id == conn_id)
        {
            sessions.remove(peer);
        }
    }
}

/// Counts what the native source did.
#[derive(Debug, Default)]
pub struct NativeStats {
    /// Advertisements received from native peers.
    pub adverts_received: AtomicU64,
    /// Advertisements dropped because the queue was full.
    pub adverts_dropped: AtomicU64,
    /// Advertisements skipped because the same hash was being fetched or delivered.
    pub adverts_coalesced: AtomicU64,
    /// Advertisements skipped because the consumer reported the block delivered.
    pub adverts_delivered: AtomicU64,
    /// Advertisements skipped because their source already had a block in progress.
    pub adverts_source_busy: AtomicU64,
    /// Fetches that returned the advertised block within the size limit.
    pub fetches_ok: AtomicU64,
    /// Fetches that failed, timed out, returned another block, or returned a body
    /// over the size limit.
    pub fetches_failed: AtomicU64,
}

/// Bounds on the work the native source takes on.
#[derive(Clone, Copy, Debug)]
pub struct SourceLimits {
    /// Advertisements waiting for a fetch slot. Further ones are dropped.
    pub advert_queue: usize,
    /// Body requests running at once.
    pub max_concurrent_fetches: usize,
    /// Time allowed for one body request.
    pub fetch_timeout: Duration,
    /// The largest serialized body kept after a fetch. A larger one is dropped and
    /// counted as a failed fetch.
    pub max_body_bytes: usize,
}

impl SourceLimits {
    /// Bodies the source holds at once, counted from the start of their fetch until
    /// the consumer drops their [`Delivery`]: twice the fetch concurrency. That
    /// covers bodies being fetched, fetched bodies not yet taken from the channel,
    /// and the one the consumer is working on.
    pub fn body_slots(&self) -> usize {
        self.max_concurrent_fetches.saturating_mul(2)
    }
}

/// Says whether a block counts as delivered, by its advertised hash. An
/// advertisement of a delivered block is skipped. The consumer decides what
/// delivered means and keeps the record.
pub type DeliveredCheck = Arc<dyn Fn(&block::Hash) -> bool + Send + Sync>;

/// A check under which nothing counts as delivered.
pub fn nothing_delivered() -> DeliveredCheck {
    Arc::new(|_| false)
}

/// A block body fetched from a native peer.
#[derive(Debug)]
pub struct FetchedBlock {
    /// The advertised hash, which the body's own hash matched.
    pub hash: block::Hash,
    /// The peer that advertised the block. Another peer may have served it.
    pub source: PeerSource,
    /// The serialized block.
    pub bytes: Vec<u8>,
    /// This block's place in the source. Drop it once the block is dealt with.
    pub delivery: Delivery,
}

/// What a block in progress holds, from the decision to fetch it until it is dealt
/// with: its hash stays in flight, so a later advertisement of it is coalesced, and
/// its source counts as busy.
#[derive(Default)]
struct InProgress {
    hashes: HashSet<block::Hash>,
    sources: HashSet<PeerSource>,
}

/// Gives a block's in-progress entries back when dropped, however its fetch or its
/// delivery ends.
struct Reservation {
    in_progress: Arc<Mutex<InProgress>>,
    hash: block::Hash,
    source: PeerSource,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // This can run while unwinding, so a poisoned lock must not panic here.
        let mut in_progress = lock(&self.in_progress);
        in_progress.hashes.remove(&self.hash);
        in_progress.sources.remove(&self.source);
    }
}

/// A fetched block's place in the source: one body slot, its hash in flight and its
/// source busy.
///
/// Dropping it gives all three back, whether the consumer forwarded the block,
/// failed, was cancelled or panicked. A consumer that records the block as
/// delivered must do so before dropping this, so that no advertisement finds the
/// hash neither in flight nor delivered.
pub struct Delivery {
    reservation: Reservation,
    _slot: OwnedSemaphorePermit,
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("hash", &self.reservation.hash)
            .finish_non_exhaustive()
    }
}

/// Makes [`FetchedBlock`]s the way [`run_fetcher`] hands them over, without a
/// network, and shows whether their hashes are still in progress. For consumer
/// tests in other crates.
#[cfg(feature = "test-support")]
#[derive(Default)]
pub struct DeliveryProbe {
    in_progress: Arc<Mutex<InProgress>>,
}

#[cfg(feature = "test-support")]
impl DeliveryProbe {
    /// A probe with nothing in progress.
    pub fn new() -> Self {
        Self::default()
    }

    /// A fetched block for `hash`, holding its place as a real one would.
    pub fn fetched(&self, hash: block::Hash, bytes: Vec<u8>) -> FetchedBlock {
        let source = PeerSource::Zakura(
            zakura_network::zakura::ZakuraPeerId::new([0x5a; 32])
                .expect("32 bytes is a valid peer id"),
        );
        {
            let mut entries = lock(&self.in_progress);
            entries.hashes.insert(hash);
            entries.sources.insert(source.clone());
        }
        let slot = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("a new semaphore has a permit");
        FetchedBlock {
            hash,
            source: source.clone(),
            bytes,
            delivery: Delivery {
                reservation: Reservation {
                    in_progress: Arc::clone(&self.in_progress),
                    hash,
                    source,
                },
                _slot: slot,
            },
        }
    }

    /// Whether `hash` is still in progress: its delivery has not been dropped.
    pub fn in_progress(&self, hash: &block::Hash) -> bool {
        lock(&self.in_progress).hashes.contains(hash)
    }
}

/// Fetches advertised blocks and sends the bodies to `fetched`.
///
/// Each advertisement is decided under one lock, in this order:
/// - its hash is in progress (being fetched, queued or with the consumer): skipped
///   as coalesced;
/// - `delivered` says the consumer already has the block: skipped;
/// - its source already has a block in progress: skipped, so one peer holds at most
///   one body slot and one fetch at a time and its later advertisements wait on
///   nothing;
/// - otherwise it takes a body slot and then a fetch permit, waiting for them.
///
/// The fetch permit is held only while the request runs: the body then moves to
/// `fetched` with its [`Delivery`], which holds the body slot. At most
/// `limits.max_concurrent_fetches` fetches run at once, and at most
/// [`SourceLimits::body_slots`] bodies exist at once, so `fetched` needs no more
/// room than that and sending to it never waits for the consumer.
///
/// While every slot or permit is taken, this loop waits and the advertisement queue
/// fills; further advertisements are dropped at the queue. One peer cannot cause
/// that alone, but many peer identities can.
///
/// A failed fetch frees its hash and its source at once, so a later advertisement
/// fetches again. Returns when `adverts` closes; the fetches still running are then
/// aborted.
pub async fn run_fetcher<F, Fut>(
    mut adverts: mpsc::Receiver<NativeAdvert>,
    fetch: F,
    fetched: mpsc::Sender<FetchedBlock>,
    limits: SourceLimits,
    stats: Arc<NativeStats>,
    delivered: DeliveredCheck,
) where
    F: Fn(NativeAdvert) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<Vec<u8>, BoxError>> + Send + 'static,
{
    let fetch_permits = Arc::new(Semaphore::new(limits.max_concurrent_fetches));
    let body_slots = Arc::new(Semaphore::new(limits.body_slots()));
    let in_progress = Arc::new(Mutex::new(InProgress::default()));
    let mut fetches = JoinSet::new();

    while let Some(advert) = adverts.recv().await {
        while fetches.try_join_next().is_some() {}

        let reservation = {
            let mut entries = lock(&in_progress);
            if entries.hashes.contains(&advert.hash) {
                stats.adverts_coalesced.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Checked while the hash cannot leave the in-progress set, so a block
            // the consumer records and then releases is found one way or the other.
            if delivered(&advert.hash) {
                stats.adverts_delivered.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if entries.sources.contains(&advert.source) {
                stats.adverts_source_busy.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            entries.hashes.insert(advert.hash);
            entries.sources.insert(advert.source.clone());
            Reservation {
                in_progress: Arc::clone(&in_progress),
                hash: advert.hash,
                source: advert.source.clone(),
            }
        };
        let slot = Arc::clone(&body_slots)
            .acquire_owned()
            .await
            .expect("the body slots are never closed");
        let permit = Arc::clone(&fetch_permits)
            .acquire_owned()
            .await
            .expect("the fetch permits are never closed");

        let fetch = fetch.clone();
        let fetched = fetched.clone();
        let stats = Arc::clone(&stats);
        fetches.spawn(async move {
            let hash = advert.hash;
            let source = advert.source.clone();
            let outcome = timeout(limits.fetch_timeout, fetch(advert)).await;
            drop(permit);
            match outcome {
                Ok(Ok(bytes)) if bytes.len() > limits.max_body_bytes => {
                    stats.fetches_failed.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        %hash,
                        ?source,
                        bytes = bytes.len(),
                        max_body_bytes = limits.max_body_bytes,
                        "Zakura native block body over the size limit"
                    );
                }
                Ok(Ok(bytes)) => {
                    stats.fetches_ok.fetch_add(1, Ordering::Relaxed);
                    // Never waits: `fetched` has room for every body slot. If the
                    // consumer is gone, the block and its delivery drop here.
                    let _ = fetched
                        .send(FetchedBlock {
                            hash,
                            source,
                            bytes,
                            delivery: Delivery {
                                reservation,
                                _slot: slot,
                            },
                        })
                        .await;
                }
                Ok(Err(error)) => {
                    stats.fetches_failed.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(%hash, ?source, %error, "Zakura native block fetch failed");
                }
                Err(_) => {
                    stats.fetches_failed.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(%hash, ?source, "Zakura native block fetch timed out");
                }
            }
        });
    }
}

/// Nothing panics while holding these locks, but a poisoned one must not stop the
/// source either.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A spawned task whose end can be waited on, and that can still be stopped after
/// that wait was given up.
#[derive(Debug)]
pub struct SupervisedTask {
    handle: JoinHandle<()>,
    ended: bool,
}

impl SupervisedTask {
    /// Spawns `task`.
    pub fn spawn(task: impl Future<Output = ()> + Send + 'static) -> Self {
        Self {
            handle: tokio::spawn(task),
            ended: false,
        }
    }

    /// Resolves when the task ends: it returned, panicked, or was aborted. Resolves
    /// once; after that it never resolves again. Dropping the future leaves the task
    /// as it was.
    pub async fn ended(&mut self) -> Result<(), JoinError> {
        if self.ended {
            return std::future::pending().await;
        }
        let result = (&mut self.handle).await;
        self.ended = true;
        result
    }

    /// Aborts the task and waits for it, unless it already ended.
    pub async fn stop(&mut self) {
        if !self.ended {
            self.handle.abort();
            let _ = (&mut self.handle).await;
            self.ended = true;
        }
    }

    /// Aborts the task without waiting, as a test would see a crash.
    #[cfg(feature = "test-support")]
    pub fn abort(&self) {
        self.handle.abort();
    }
}

impl Drop for SupervisedTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// The Zcash network a native source joins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeNetwork {
    /// Mainnet.
    Mainnet,
    /// The default public testnet. The ingress daemon refuses it; the tests use it
    /// for the NU7 testnet fixture.
    Testnet,
}

impl NativeNetwork {
    pub(crate) fn zakura(self) -> Network {
        match self {
            Self::Mainnet => Network::Mainnet,
            Self::Testnet => Network::new_default_testnet(),
        }
    }
}

/// Settings for a native block source.
#[derive(Clone, Debug)]
pub struct NativeSourceConfig {
    /// The network to join.
    pub network: NativeNetwork,
    /// Holds the node key. Must not be a real node's
    /// identity directory.
    pub identity_dir: PathBuf,
    /// UDP address the endpoint binds.
    pub listen_addr: SocketAddr,
    /// Peers dialed and redialed, as `node_id@ip:port`. They are the only peers
    /// dialed, but any peer may connect; see the module docs.
    pub bootstrap_peers: Vec<String>,
    /// Queue, concurrency and size bounds.
    pub limits: SourceLimits,
}

/// A running native block source: a stateless endpoint plus its fetcher.
///
/// Dropping it only aborts the fetcher. `ZakuraEndpoint` has no `Drop`, so the
/// endpoint keeps its connections and dial loops until [`Self::shutdown`] or the
/// end of the runtime.
pub struct NativeSource {
    endpoint: ZakuraEndpoint,
    stats: Arc<NativeStats>,
    fetcher: SupervisedTask,
}

impl NativeSource {
    /// Starts the endpoint and the fetcher. Fetched bodies arrive on the returned
    /// receiver; `delivered` is the consumer's record of blocks it already has.
    pub async fn start(
        config: NativeSourceConfig,
        delivered: DeliveredCheck,
    ) -> Result<(Self, mpsc::Receiver<FetchedBlock>), BoxError> {
        let limits = config.limits;
        if limits.advert_queue == 0 || limits.max_concurrent_fetches == 0 {
            return Err("the advert queue and fetch concurrency must be at least 1".into());
        }
        if limits.max_body_bytes == 0 {
            return Err("the body size limit must be at least 1 byte".into());
        }
        let stats = Arc::new(NativeStats::default());
        let (advert_tx, advert_rx) = mpsc::channel(limits.advert_queue);
        let client = TipClient::new(advert_tx, Arc::clone(&stats));
        let endpoint = spawn_endpoint(
            config.network.zakura(),
            config.identity_dir,
            config.listen_addr,
            &config.bootstrap_peers,
            Arc::new(client.clone()),
        )?;

        let (fetched_tx, fetched_rx) = mpsc::channel(limits.body_slots());
        let fetcher = SupervisedTask::spawn(run_fetcher(
            advert_rx,
            move |advert: NativeAdvert| {
                let client = client.clone();
                async move { client.fetch(&advert).await }
            },
            fetched_tx,
            limits,
            Arc::clone(&stats),
            delivered,
        ));

        Ok((
            Self {
                endpoint,
                stats,
                fetcher,
            },
            fetched_rx,
        ))
    }

    /// The source's counters. They stay readable after [`Self::shutdown`].
    pub fn stats(&self) -> &Arc<NativeStats> {
        &self.stats
    }

    /// The underlying endpoint.
    pub fn endpoint(&self) -> &ZakuraEndpoint {
        &self.endpoint
    }

    /// Resolves when the fetcher ends before [`Self::shutdown`]. The source holds
    /// the advert queue's sender for as long as it runs, so any end is a crash.
    pub async fn fetcher_ended(&mut self) -> Result<(), JoinError> {
        self.fetcher.ended().await
    }

    /// Aborts the fetcher without waiting, as a test would see a crash.
    #[cfg(feature = "test-support")]
    pub fn abort_fetcher(&self) {
        self.fetcher.abort();
    }

    /// Stops fetching, then shuts the endpoint down.
    ///
    /// The fetcher is aborted and awaited, which aborts the fetches in flight, so no
    /// fetch starts afterwards. `ZakuraEndpoint::shutdown` then stops the dials,
    /// closes every native connection and stops accepting new ones. The detached
    /// per-session readers are not awaited: they end when their session closes.
    pub async fn shutdown(mut self) {
        self.fetcher.stop().await;
        self.endpoint.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use tokio::sync::Notify;
    use zakura_network::zakura::ZakuraPeerId;

    use super::*;

    const STEP: Duration = Duration::from_secs(5);

    fn limits(advert_queue: usize, max_concurrent_fetches: usize) -> SourceLimits {
        SourceLimits {
            advert_queue,
            max_concurrent_fetches,
            fetch_timeout: Duration::from_secs(5),
            max_body_bytes: 2_000_000,
        }
    }

    fn peer(byte: u8) -> PeerSource {
        PeerSource::Zakura(ZakuraPeerId::new([byte; 32]).expect("32 bytes is a valid peer id"))
    }

    fn advert(byte: u8) -> NativeAdvert {
        advert_from(byte, 9)
    }

    fn advert_from(byte: u8, source: u8) -> NativeAdvert {
        NativeAdvert {
            hash: block::Hash([byte; 32]),
            height: block::Height(u32::from(byte)),
            source: peer(source),
        }
    }

    async fn wait_for(counter: &AtomicU64, at_least: u64, what: &str) {
        timeout(STEP, async {
            while counter.load(Ordering::Relaxed) < at_least {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what} in time"));
    }

    async fn wait_for_calls(calls: &AtomicUsize, at_least: usize, what: &str) {
        timeout(STEP, async {
            while calls.load(Ordering::SeqCst) < at_least {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what} in time"));
    }

    /// Gives the fetcher time to act on what it was sent, for a check that it did
    /// not start something.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// A fetch that counts its calls and returns `bytes`.
    fn counting_fetch(
        calls: Arc<AtomicUsize>,
        bytes: Vec<u8>,
    ) -> impl Fn(NativeAdvert) -> std::future::Ready<Result<Vec<u8>, BoxError>> + Clone {
        move |_advert: NativeAdvert| {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(bytes.clone()))
        }
    }

    #[tokio::test]
    async fn a_full_advert_queue_drops_and_counts() {
        let stats = Arc::new(NativeStats::default());
        let (tx, mut rx) = mpsc::channel(1);
        let client = TipClient::new(tx, Arc::clone(&stats));

        for byte in 1..=3 {
            client.queue(advert(byte));
        }

        assert_eq!(stats.adverts_received.load(Ordering::Relaxed), 3);
        assert_eq!(stats.adverts_dropped.load(Ordering::Relaxed), 2);
        assert_eq!(
            rx.try_recv().expect("one advert was queued").hash,
            advert(1).hash
        );
        assert!(rx.try_recv().is_err());
    }

    fn status(height: u32, byte: u8) -> BlockSyncStatus {
        BlockSyncStatus {
            servable_low: block::Height(1),
            servable_high: block::Height(height),
            tip_hash: block::Hash([byte; 32]),
            ..BlockSyncStatus::default()
        }
    }

    /// A session's first `Status` is a tip, and so is each later one that raises
    /// it. A repeated, equal or lower tip is not.
    #[test]
    fn only_a_raised_tip_is_an_advert() {
        let id = ZakuraPeerId::new([4; 32]).expect("32 bytes is a valid peer id");
        let mut tip = None;
        let mut adverts = Vec::new();
        for (height, byte) in [(10, 1), (10, 1), (10, 2), (9, 3), (11, 4), (13, 5)] {
            match new_tip(&mut tip, &id, &status(height, byte)) {
                Inbound::Advert(advert) => adverts.push((advert.height.0, advert.hash.0[0])),
                Inbound::Nothing => {}
                other => panic!("a status came to {other:?}"),
            }
        }
        assert_eq!(adverts, [(10, 1), (11, 4), (13, 5)]);
        assert_eq!(tip, Some(block::Height(13)));
    }

    #[tokio::test]
    async fn a_peer_without_a_session_is_not_asked() {
        let (tx, _rx) = mpsc::channel(1);
        let client = TipClient::new(tx, Arc::new(NativeStats::default()));
        let error = client
            .fetch(&advert(1))
            .await
            .expect_err("no session to ask");
        assert!(
            error.to_string().contains("no block-sync session"),
            "{error}"
        );

        let legacy = NativeAdvert {
            source: PeerSource::LegacySocket("127.0.0.1:8233".parse().unwrap()),
            ..advert(1)
        };
        let error = client.fetch(&legacy).await.expect_err("not a native peer");
        assert!(error.to_string().contains("only a native peer"), "{error}");
    }

    /// An identity directory that cannot hold the node key fails the start,
    /// instead of giving the source a new key each time.
    #[tokio::test]
    async fn an_unusable_identity_directory_fails_the_start() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let not_a_dir = dir.path().join("file");
        std::fs::write(&not_a_dir, b"not a directory").expect("the file is written");
        let (tx, _rx) = mpsc::channel(1);
        let client = TipClient::new(tx, Arc::new(NativeStats::default()));
        let started = spawn_endpoint(
            Network::Mainnet,
            not_a_dir,
            "127.0.0.1:0".parse().unwrap(),
            &[],
            Arc::new(client),
        );
        assert!(started.is_err(), "the start fails");
    }

    #[tokio::test]
    async fn a_hash_in_flight_is_fetched_once() {
        let stats = Arc::new(NativeStats::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let (advert_tx, advert_rx) = mpsc::channel(4);
        let (fetched_tx, mut fetched_rx) = mpsc::channel(8);
        let fetch = {
            let calls = Arc::clone(&calls);
            let release = Arc::clone(&release);
            move |_advert: NativeAdvert| {
                let calls = Arc::clone(&calls);
                let release = Arc::clone(&release);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    release.notified().await;
                    Ok::<_, BoxError>(vec![1, 2, 3])
                }
            }
        };
        let fetcher = tokio::spawn(run_fetcher(
            advert_rx,
            fetch,
            fetched_tx,
            limits(4, 4),
            Arc::clone(&stats),
            nothing_delivered(),
        ));

        advert_tx.send(advert_from(1, 1)).await.unwrap();
        advert_tx.send(advert_from(1, 2)).await.unwrap();
        wait_for(
            &stats.adverts_coalesced,
            1,
            "the second advert is coalesced",
        )
        .await;
        release.notify_one();

        let fetched = timeout(STEP, fetched_rx.recv())
            .await
            .expect("the block is delivered in time")
            .expect("the fetched channel stays open");
        assert_eq!(fetched.bytes, vec![1, 2, 3]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        fetcher.abort();
    }

    #[tokio::test]
    async fn a_failed_fetch_does_not_block_a_later_advert_of_the_same_hash() {
        let stats = Arc::new(NativeStats::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let (advert_tx, advert_rx) = mpsc::channel(4);
        let (fetched_tx, mut fetched_rx) = mpsc::channel(4);
        let fetch = {
            let calls = Arc::clone(&calls);
            move |_advert: NativeAdvert| {
                let call = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if call == 0 {
                        Err::<Vec<u8>, BoxError>("the peer is missing the block".into())
                    } else {
                        Ok(vec![4, 5, 6])
                    }
                }
            }
        };
        let fetcher = tokio::spawn(run_fetcher(
            advert_rx,
            fetch,
            fetched_tx,
            limits(4, 1),
            Arc::clone(&stats),
            nothing_delivered(),
        ));

        advert_tx.send(advert(2)).await.unwrap();
        wait_for(&stats.fetches_failed, 1, "the first fetch fails").await;
        // The failed hash may still be leaving the in-progress set; resend until the
        // retry is accepted rather than coalesced.
        let fetched = timeout(STEP, async {
            loop {
                advert_tx.send(advert(2)).await.unwrap();
                if let Ok(Some(block)) =
                    timeout(Duration::from_millis(100), fetched_rx.recv()).await
                {
                    return block;
                }
            }
        })
        .await
        .expect("the retry succeeds in time");
        assert_eq!(fetched.bytes, vec![4, 5, 6]);
        assert_eq!(stats.fetches_failed.load(Ordering::Relaxed), 1);
        assert_eq!(stats.fetches_ok.load(Ordering::Relaxed), 1);
        fetcher.abort();
    }

    /// Review finding 2: a source whose fetch hangs holds one fetch and one body
    /// slot. Its further advertisements are skipped at once, even with the queue
    /// full of them, and another source's advertisement is fetched meanwhile.
    #[tokio::test]
    async fn a_busy_source_holds_one_fetch_and_does_not_hold_back_others() {
        let stats = Arc::new(NativeStats::default());
        let started = Arc::new(Mutex::new(Vec::new()));
        let (advert_tx, advert_rx) = mpsc::channel(8);
        let (fetched_tx, mut fetched_rx) = mpsc::channel(8);
        let fetch = {
            let started = Arc::clone(&started);
            move |advert: NativeAdvert| {
                lock(&started).push(advert.source.clone());
                let hangs = advert.source == peer(1);
                async move {
                    if hangs {
                        std::future::pending::<()>().await;
                    }
                    Ok::<_, BoxError>(vec![8])
                }
            }
        };
        let fetcher = tokio::spawn(run_fetcher(
            advert_rx,
            fetch,
            fetched_tx,
            limits(8, 2),
            Arc::clone(&stats),
            nothing_delivered(),
        ));

        advert_tx.send(advert_from(1, 1)).await.unwrap();
        for byte in 2..=8 {
            advert_tx.send(advert_from(byte, 1)).await.unwrap();
        }
        advert_tx.send(advert_from(20, 2)).await.unwrap();

        let other = timeout(STEP, fetched_rx.recv())
            .await
            .expect("the other source's block arrives in time")
            .expect("the fetched channel stays open");
        assert_eq!(other.source, peer(2));
        assert_eq!(stats.adverts_source_busy.load(Ordering::Relaxed), 7);
        assert_eq!(
            lock(&started)
                .iter()
                .filter(|source| **source == peer(1))
                .count(),
            1,
            "one fetch for the busy source"
        );
        fetcher.abort();
    }

    /// Review finding 4: a fetched body waiting for the consumer holds a body slot,
    /// not a fetch permit. With one permit and two slots, a second fetch runs while
    /// the first body waits; a third waits for a slot, and starts once the consumer
    /// drops a body.
    #[tokio::test]
    async fn a_slow_consumer_holds_body_slots_not_fetch_permits() {
        let stats = Arc::new(NativeStats::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let (advert_tx, advert_rx) = mpsc::channel(8);
        let limits = limits(8, 1);
        assert_eq!(limits.body_slots(), 2);
        let (fetched_tx, mut fetched_rx) = mpsc::channel(limits.body_slots());
        let fetcher = tokio::spawn(run_fetcher(
            advert_rx,
            counting_fetch(Arc::clone(&calls), vec![1]),
            fetched_tx,
            limits,
            Arc::clone(&stats),
            nothing_delivered(),
        ));

        for byte in 1..=3 {
            advert_tx.send(advert_from(byte, byte)).await.unwrap();
        }
        wait_for(&stats.fetches_ok, 2, "two fetches finish").await;
        settle().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the third waits for a slot"
        );

        let first = fetched_rx.recv().await.expect("a body is waiting");
        drop(first);
        wait_for_calls(&calls, 3, "the third fetch starts once a slot is free").await;
        fetcher.abort();
    }

    /// A body over the size limit is dropped as a failed fetch, and frees its hash.
    #[tokio::test]
    async fn an_oversized_body_is_dropped_as_a_failed_fetch() {
        let stats = Arc::new(NativeStats::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let (advert_tx, advert_rx) = mpsc::channel(4);
        let (fetched_tx, mut fetched_rx) = mpsc::channel(4);
        let limits = SourceLimits {
            max_body_bytes: 3,
            ..limits(4, 1)
        };
        let fetcher = tokio::spawn(run_fetcher(
            advert_rx,
            counting_fetch(Arc::clone(&calls), vec![0; 4]),
            fetched_tx,
            limits,
            Arc::clone(&stats),
            nothing_delivered(),
        ));

        advert_tx.send(advert(5)).await.unwrap();
        wait_for(&stats.fetches_failed, 1, "the oversized fetch fails").await;
        advert_tx.send(advert(5)).await.unwrap();
        wait_for(&stats.fetches_failed, 2, "the hash is fetched again").await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(stats.fetches_ok.load(Ordering::Relaxed), 0);
        assert!(fetched_rx.try_recv().is_err(), "no body was delivered");
        fetcher.abort();
    }

    /// The hash stays in progress until the consumer drops the delivery, so an
    /// advertisement meanwhile is coalesced. A consumer that records the block
    /// before dropping it leaves no gap: the next advertisement is skipped as
    /// delivered. Once the record no longer holds, the hash is fetched again.
    #[tokio::test]
    async fn a_hash_stays_in_progress_until_its_delivery_is_dropped() {
        let stats = Arc::new(NativeStats::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(AtomicBool::new(false));
        let delivered: DeliveredCheck = {
            let recorded = Arc::clone(&recorded);
            Arc::new(move |_| recorded.load(Ordering::SeqCst))
        };
        let (advert_tx, advert_rx) = mpsc::channel(4);
        let (fetched_tx, mut fetched_rx) = mpsc::channel(4);
        let fetcher = tokio::spawn(run_fetcher(
            advert_rx,
            counting_fetch(Arc::clone(&calls), vec![1]),
            fetched_tx,
            limits(4, 1),
            Arc::clone(&stats),
            delivered,
        ));

        advert_tx.send(advert_from(3, 1)).await.unwrap();
        let block = timeout(STEP, fetched_rx.recv()).await.unwrap().unwrap();
        advert_tx.send(advert_from(3, 2)).await.unwrap();
        wait_for(&stats.adverts_coalesced, 1, "coalesced while held").await;

        recorded.store(true, Ordering::SeqCst);
        drop(block);
        advert_tx.send(advert_from(3, 2)).await.unwrap();
        wait_for(&stats.adverts_delivered, 1, "skipped as delivered").await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        recorded.store(false, Ordering::SeqCst);
        advert_tx.send(advert_from(3, 2)).await.unwrap();
        wait_for_calls(&calls, 2, "fetched again once the record is gone").await;
        fetcher.abort();
    }

    /// A delivery dropped without a record, as after a failed or cancelled
    /// forward, frees the hash and the source: the next advertisement fetches.
    #[tokio::test]
    async fn a_delivery_dropped_without_a_record_frees_its_hash_and_source() {
        let stats = Arc::new(NativeStats::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let (advert_tx, advert_rx) = mpsc::channel(4);
        let (fetched_tx, mut fetched_rx) = mpsc::channel(4);
        let fetcher = tokio::spawn(run_fetcher(
            advert_rx,
            counting_fetch(Arc::clone(&calls), vec![1]),
            fetched_tx,
            limits(4, 1),
            Arc::clone(&stats),
            nothing_delivered(),
        ));

        advert_tx.send(advert_from(4, 1)).await.unwrap();
        let block = timeout(STEP, fetched_rx.recv()).await.unwrap().unwrap();
        drop(block);
        advert_tx.send(advert_from(4, 1)).await.unwrap();
        let again = timeout(STEP, fetched_rx.recv()).await.unwrap().unwrap();
        assert_eq!(again.hash, advert(4).hash);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(stats.adverts_source_busy.load(Ordering::Relaxed), 0);
        fetcher.abort();
    }

    #[tokio::test]
    async fn a_supervised_task_reports_a_panic_and_a_return() {
        let mut panics = SupervisedTask::spawn(async { panic!("forwarder broke") });
        let error = timeout(STEP, panics.ended())
            .await
            .expect("the end is reported in time")
            .expect_err("a panic is an error");
        assert!(error.is_panic());
        panics.stop().await;

        let mut returns = SupervisedTask::spawn(async {});
        timeout(STEP, returns.ended())
            .await
            .expect("the end is reported in time")
            .expect("a return is not an error");
        returns.stop().await;
    }

    /// Dropping the wait leaves the task running, and stopping it later works.
    #[tokio::test]
    async fn a_dropped_wait_leaves_the_task_to_stop() {
        let mut task = SupervisedTask::spawn(std::future::pending());
        assert!(
            timeout(Duration::from_millis(50), task.ended())
                .await
                .is_err()
        );
        timeout(STEP, task.stop())
            .await
            .expect("the task stops in time");
    }

    #[test]
    fn bootstrap_peers_are_checked_like_zakura_reads_them() {
        for entry in zakura_network::zakura::DEFAULT_ZAKURA_BOOTSTRAP_PEERS {
            check_bootstrap_peer(entry)
                .unwrap_or_else(|error| panic!("{entry} is a default peer: {error}"));
        }
        let id = zakura_network::zakura::DEFAULT_ZAKURA_BOOTSTRAP_PEERS[0]
            .split_once('@')
            .unwrap()
            .0;
        check_bootstrap_peer(&format!("{id}@127.0.0.1:8234")).unwrap();
        let refused = [
            String::new(),
            "@".to_string(),
            "127.0.0.1:8234".to_string(),
            "not-a-node@127.0.0.1:8234".to_string(),
            format!("{id}@"),
            format!("{id}@not-an-address"),
            format!("{id}@127.0.0.1"),
            format!("{id}@@127.0.0.1:8234"),
        ];
        for entry in &refused {
            assert!(
                check_bootstrap_peer(entry).is_err(),
                "{entry:?} must be refused"
            );
        }
    }
}
