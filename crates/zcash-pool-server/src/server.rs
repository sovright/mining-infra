//! Main pool server orchestration
//!
//! Coordinates template provider, sessions, job distribution, and share processing.
//!
//! ## Known Limitations (MVP)
//!
//! - **Vardiff state**: Per-channel vardiff state is owned by Session tasks. The server
//!   creates temporary Channel instances for job creation which don't preserve vardiff
//!   history. A production implementation would add a ChannelManager that maintains
//!   persistent channel state server-side.
//!
use crate::channel::Channel;
use crate::config::PoolConfig;
use crate::duplicate::{DuplicateDetector, InMemoryDuplicateDetector};
use crate::error::{PoolError, Result};
use crate::job::JobDistributor;
use crate::payout::{MinerId, PayoutTracker};
#[cfg(feature = "relay")]
use crate::relay::RelayHandle;
use crate::security::{ConnectionTracker, SequenceCheckResult, SequenceValidator, TimingJitter};
use crate::session::{ServerMessage, Session, SessionMessage, Transport};
use crate::share::ShareProcessor;
use hex;
use sovright_noise::{Keypair, NoiseResponder};
use sovright_telemetry::{LogFormat, PoolMetrics, init_logging, start_metrics_server};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::signal;
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc};
use tracing::{debug, error, info, warn};
use zcash_equihash_validator::{VardiffConfig, difficulty::difficulty_to_target};
use zcash_jd_server::{
    CurrentTemplateContext, JdServer, JdServerConfig, JdTransport, handle_jd_client_with_transport,
};
use zcash_mining_protocol::messages::SubmitEquihashShare;
use zcash_mining_protocol::messages::{NewEquihashJob, ShareResult};
use zcash_template_provider::types::BlockTemplate;
use zcash_template_provider::{
    SubmitBlockResult, SubmitMode, TemplateProvider, TemplateProviderConfig,
};

#[derive(Clone)]
struct ConnectionCtx {
    config: PoolConfig,
    job_distributor: Arc<RwLock<JobDistributor>>,
    sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<ServerMessage>>>>,
    channels: Arc<RwLock<HashMap<u32, Channel>>>,
    session_tx: mpsc::Sender<SessionMessage>,
    duplicate_detector: Arc<InMemoryDuplicateDetector>,
    metrics: Arc<PoolMetrics>,
    connection_tracker: Arc<ConnectionTracker>,
    sequence_validator: Arc<SequenceValidator>,
    connection_times: Arc<RwLock<HashMap<u32, (Instant, SocketAddr)>>>,
}

/// Main pool server
pub struct PoolServer {
    /// Server configuration
    config: PoolConfig,
    /// Template provider for fetching block templates
    template_provider: Arc<TemplateProvider>,
    /// Job distributor (creates jobs from templates)
    job_distributor: Arc<RwLock<JobDistributor>>,
    /// Share processor (validates shares)
    share_processor: Arc<ShareProcessor>,
    /// Duplicate share detector
    duplicate_detector: Arc<InMemoryDuplicateDetector>,
    /// PPS payout tracker (keyed by miner IP for payout accounting)
    payout_tracker: Arc<PayoutTracker>,
    /// Windowed difficulty tracker keyed by worker label, used solely to export
    /// the per-worker `hashrate_sol_s{worker}` gauge consistent with the
    /// `worker_shares_*` counters.
    worker_hashrate_tracker: Arc<PayoutTracker>,
    /// Active sessions (channel_id -> sender)
    sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<ServerMessage>>>>,
    /// Channel state (channel_id -> Channel)
    channels: Arc<RwLock<HashMap<u32, Channel>>>,
    /// Accepted worker identities (bounds Prometheus label cardinality).
    ///
    /// Process-lifetime by design: each accepted name creates `worker` label
    /// series in share/block counters that live until process restart. Hashrate
    /// gauges can expire, but a name is NEVER released — not on disconnect,
    /// not on slow-session drop. Releasing slots would let a client cycle 10k
    /// unique names, disconnect, and repeat to grow metric cardinality without
    /// bound. A reconnecting miner reusing its name does not consume a new slot.
    accepted_identities: Arc<RwLock<HashSet<String>>>,
    /// Channel for session messages
    session_tx: mpsc::Sender<SessionMessage>,
    /// Receiver for session messages
    session_rx: mpsc::Receiver<SessionMessage>,
    /// JD Server (embedded, optional)
    jd_server: Arc<JdServer>,
    /// JD Server listen address (None = disabled)
    jd_listen_addr: Option<SocketAddr>,
    /// Noise responder for encrypted connections (None = disabled)
    noise_responder: Option<Arc<NoiseResponder>>,
    /// Pool metrics
    metrics: Arc<PoolMetrics>,
    /// Relay for compact block propagation (optional, requires "relay" feature)
    #[cfg(feature = "relay")]
    relay: Option<Arc<RelayHandle>>,
    /// Sequence validator for replay protection
    sequence_validator: Arc<SequenceValidator>,
    /// Connection tracker for attack detection
    connection_tracker: Arc<ConnectionTracker>,
    /// Timing jitter for response timing attack mitigation
    timing_jitter: Arc<TimingJitter>,
    /// Track connection start times (channel_id -> (Instant, SocketAddr))
    connection_times: Arc<RwLock<HashMap<u32, (Instant, SocketAddr)>>>,
    /// Limits concurrent miner handshakes and sessions.
    miner_slots: Arc<Semaphore>,
    /// Limits concurrent JD handshakes and sessions.
    jd_slots: Arc<Semaphore>,
}

/// Cap on distinct accepted worker identities per process. Identities are
/// attacker-controlled Prometheus label values; both the label and this set
/// live until process restart, so the cap bounds metric cardinality against
/// a client cycling names across reconnects.
///
/// Reconciled with the JD token path: both protocols admit named workers under
/// the SAME bound (`zcash_pool_common::MAX_PERSISTED_WORKERS`) so neither can
/// grow the shared durable payout map past it.
const MAX_WORKER_IDENTITIES: usize = zcash_pool_common::MAX_PERSISTED_WORKERS;

#[derive(Debug, PartialEq)]
enum IdentityDecision {
    Accept,
    AlreadySet,
    CapReached,
    /// The declared identity uses the reserved ephemeral prefix and is refused;
    /// the channel stays unnamed (credited as an ephemeral `channel_<id>`).
    Reserved,
}

/// Pure policy: reserved-prefix refusal first (a miner must not be able to claim
/// the ephemeral namespace), then immutability, then the cardinality cap
/// (existing names don't count against it, since they already occupy a
/// process-lifetime slot).
fn apply_identity_policy(
    accepted: &mut HashSet<String>,
    current: &Option<String>,
    name: &str,
    cap: usize,
) -> IdentityDecision {
    if zcash_pool_common::is_ephemeral_miner_id(name) {
        return IdentityDecision::Reserved;
    }
    if current.is_some() {
        return IdentityDecision::AlreadySet;
    }
    if !accepted.contains(name) && accepted.len() >= cap {
        return IdentityDecision::CapReached;
    }
    IdentityDecision::Accept
}

/// Metrics label for a channel: declared identity, or `channel_N`.
fn resolve_worker_label(worker_identity: &Option<String>, channel_id: u32) -> String {
    worker_identity
        .clone()
        .unwrap_or_else(|| format!("channel_{channel_id}"))
}

/// Publish the current window's per-worker estimates.
fn publish_worker_hashrates(metrics: &PoolMetrics, tracker: &PayoutTracker) {
    metrics.set_worker_hashrates(&tracker.estimate_hashrate_per_miner());
}

impl PoolServer {
    /// Create a new pool server (fetches templates from a live Zebra RPC).
    pub fn new(config: PoolConfig) -> Result<Self> {
        // Build the Zebra-backed template provider, then delegate to the
        // shared constructor below.
        let tp_config = TemplateProviderConfig {
            zebra_url: config.zebra_url.clone(),
            submit_url: config.submit_zebra_url.clone(),
            poll_interval_ms: config.template_poll_ms,
        };
        let template_provider = TemplateProvider::new(tp_config)
            .map_err(|e| PoolError::TemplateProvider(e.to_string()))?;
        Self::with_template_provider(config, template_provider)
    }

    /// Create a pool server with a caller-supplied [`TemplateProvider`].
    ///
    /// Identical to [`PoolServer::new`] except the template provider is
    /// injected rather than constructed from `config.zebra_url`. This lets
    /// tests and bench tooling supply a mock provider (e.g. built via
    /// `TemplateProvider::with_rpc`) so the pool can run without a live Zebra
    /// RPC endpoint.
    pub fn with_template_provider(
        config: PoolConfig,
        template_provider: TemplateProvider,
    ) -> Result<Self> {
        // Validate configuration before proceeding
        config
            .validate()
            .map_err(|e| PoolError::Config(e.to_string()))?;
        let max_connections = config.max_connections;

        // Initialize logging based on config
        let log_format = if config.json_logging {
            LogFormat::Json
        } else {
            LogFormat::Pretty
        };
        init_logging(log_format, "info");

        // Create metrics
        let metrics = Arc::new(PoolMetrics::new());

        // Create relay if enabled (requires "relay" feature)
        #[cfg(feature = "relay")]
        let relay = if config.relay_enabled {
            match RelayHandle::new(&config) {
                Ok(relay) => {
                    info!("Relay initialized");
                    Some(Arc::new(relay))
                }
                Err(e) => {
                    warn!("Failed to create relay: {}. Continuing without relay.", e);
                    None
                }
            }
        } else {
            info!("Relay disabled");
            None
        };
        #[cfg(not(feature = "relay"))]
        if config.relay_enabled {
            warn!("Relay requested but 'relay' feature is not enabled. Ignoring.");
        }

        // Template provider is supplied by the caller (see `new` for the
        // Zebra-backed path).

        // Create session channel (buffered to handle bursts)
        let (session_tx, session_rx) = mpsc::channel(10000);

        // Create payout tracker (shared with JD server)
        let payout_tracker = Arc::new(if let Some(ref path) = config.payout_state_path {
            info!(path = %path.display(), "Payout state persistence enabled");
            PayoutTracker::with_persistence(Duration::from_secs(600), path.clone())
                .map_err(|e| PoolError::Config(format!("Failed to load payout state: {}", e)))?
        } else {
            warn!("Payout state persistence disabled");
            PayoutTracker::default()
        });
        // Separate tracker keyed by worker label for per-worker hashrate metrics.
        let worker_hashrate_tracker = Arc::new(PayoutTracker::default());

        // Create JD Server with shared payout tracker
        let jd_config = JdServerConfig {
            pool_payout_script: config.pool_payout_script.clone().unwrap_or_default(),
            noise_enabled: config.jd_noise_enabled,
            full_template_enabled: config.jd_full_template_enabled,
            full_template_validation: config.jd_full_template_validation,
            min_pool_payout: config.jd_min_pool_payout,
            share_target: difficulty_to_target(config.initial_difficulty).0,
            ..JdServerConfig::default()
        };
        let jd_server = Arc::new(JdServer::new(jd_config, Arc::clone(&payout_tracker)));

        let jd_listen_addr = config.jd_listen_addr;

        // Create Noise responder if enabled for miner or JD connections
        let noise_responder = if config.noise_enabled || config.jd_noise_enabled {
            let keypair = if let Some(ref key_path) = config.noise_private_key_path {
                // Load keypair from file
                let key_hex = std::fs::read_to_string(key_path).map_err(|e| {
                    PoolError::Config(format!("Failed to read noise key file: {}", e))
                })?;
                Keypair::from_private_hex(key_hex.trim())
                    .map_err(|e| PoolError::Config(format!("Invalid noise private key: {}", e)))?
            } else {
                // Generate a new keypair
                let kp = Keypair::generate();
                info!(
                    "Generated new Noise keypair. Public key: {}",
                    kp.public.to_hex()
                );
                info!(
                    "To persist this key, save the private key to a file and set noise_private_key_path"
                );
                kp
            };
            Some(Arc::new(NoiseResponder::new(keypair)))
        } else {
            // Warn about insecure plain mode if configured
            if config.warn_plain_mode {
                warn!("⚠️  SECURITY WARNING: Noise encryption is DISABLED");
                warn!("    Plain mode is vulnerable to StraTap, BiteCoin, and ISP Log attacks");
                warn!("    Enable noise_enabled=true for production deployments");
            }
            None
        };

        // Create security components
        let sequence_validator = Arc::new(SequenceValidator::new(
            config.sequence_max_gap,
            128, // Window size for tracking seen sequences
        ));

        let connection_tracker = Arc::new(ConnectionTracker::new(
            Duration::from_secs(config.short_lived_threshold_secs),
            Duration::from_secs(300), // 5 minute tracking window
            config.max_short_lived_per_window,
        ));

        let timing_jitter = Arc::new(TimingJitter::new(
            Duration::from_millis(config.timing_jitter_min_ms),
            Duration::from_millis(config.timing_jitter_max_ms),
        ));

        info!(
            "Security features: sequence_validation={}, connection_tracking={}, timing_jitter={}",
            config.sequence_validation_enabled,
            config.connection_tracking_enabled,
            config.timing_jitter_enabled
        );

        Ok(Self {
            config,
            template_provider: Arc::new(template_provider),
            job_distributor: Arc::new(RwLock::new(JobDistributor::new())),
            share_processor: Arc::new(ShareProcessor::new()),
            duplicate_detector: Arc::new(InMemoryDuplicateDetector::new()),
            payout_tracker,
            worker_hashrate_tracker,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            channels: Arc::new(RwLock::new(HashMap::new())),
            accepted_identities: Arc::new(RwLock::new(HashSet::new())),
            session_tx,
            session_rx,
            jd_server,
            jd_listen_addr,
            noise_responder,
            metrics,
            #[cfg(feature = "relay")]
            relay,
            sequence_validator,
            connection_tracker,
            timing_jitter,
            connection_times: Arc::new(RwLock::new(HashMap::new())),
            miner_slots: Arc::new(Semaphore::new(max_connections)),
            jd_slots: Arc::new(Semaphore::new(max_connections)),
        })
    }

    fn connection_ctx(&self) -> ConnectionCtx {
        ConnectionCtx {
            config: self.config.clone(),
            job_distributor: Arc::clone(&self.job_distributor),
            sessions: Arc::clone(&self.sessions),
            channels: Arc::clone(&self.channels),
            session_tx: self.session_tx.clone(),
            duplicate_detector: Arc::clone(&self.duplicate_detector),
            metrics: Arc::clone(&self.metrics),
            connection_tracker: Arc::clone(&self.connection_tracker),
            sequence_validator: Arc::clone(&self.sequence_validator),
            connection_times: Arc::clone(&self.connection_times),
        }
    }

    /// Run the pool server
    pub async fn run(mut self) -> Result<()> {
        // Start metrics server if configured
        if let Some(metrics_addr) = self.config.metrics_addr {
            let metrics = Arc::clone(&self.metrics);
            tokio::spawn(async move {
                start_metrics_server(metrics_addr, metrics).await;
            });
        }

        // Start control server if configured
        if let Some(control_addr) = self.config.control_addr
            && let Some(token) = self.config.control_auth_token.clone()
        {
            let tracker = Arc::clone(&self.payout_tracker);
            tokio::spawn(async move {
                crate::control::start_control_server(control_addr, token, tracker).await;
            });
        }

        // Bind to listen address
        let listener = TcpListener::bind(&self.config.listen_addr).await?;
        info!("Pool server listening on {}", self.config.listen_addr);

        // Optionally bind JD listener
        let jd_listener = if let Some(addr) = self.jd_listen_addr {
            let listener = TcpListener::bind(addr).await?;
            info!("JD Server listening on {}", addr);
            Some(listener)
        } else {
            info!("JD Server disabled (no jd_listen_addr configured)");
            None
        };

        // Subscribe to template updates
        let mut template_rx = self.template_provider.subscribe();

        // Spawn template provider task
        let tp = Arc::clone(&self.template_provider);
        tokio::spawn(async move {
            if let Err(e) = tp.run().await {
                error!(
                    "CRITICAL: Template provider terminated: {}. Pool will serve stale jobs until restarted.",
                    e
                );
            }
        });

        // Initialize and start relay if enabled
        #[cfg(feature = "relay")]
        if let Some(ref relay) = self.relay {
            if let Err(e) = relay.init().await {
                warn!(
                    "Failed to initialize relay: {}. Continuing without relay.",
                    e
                );
            } else {
                match relay.start().await {
                    Ok(mut block_receiver) => {
                        // Spawn a task to handle incoming compact blocks from the relay network
                        tokio::spawn(async move {
                            while let Some(block) = block_receiver.recv().await {
                                info!(
                                    tx_count = block.tx_count(),
                                    header_len = block.header.len(),
                                    "Received compact block from relay"
                                );
                                // NOTE(deferred): Compact block reconstruction is intentionally
                                // deferred for the internal-testnet milestone. The pool currently
                                // relies on Zebra's internal miner for block production, so relay
                                // blocks are logged but not processed. A full implementation would:
                                // 1. Reconstruct the full block from compact block + mempool
                                // 2. Submit it to Zebra via submitblock RPC
                                // 3. Update our template if it represents a new chain tip
                                // Tracked for the mainnet-ready milestone.
                            }
                            warn!("Relay block receiver closed");
                        });
                        info!("Relay started");
                    }
                    Err(e) => {
                        warn!("Relay start error: {}. Continuing without relay.", e);
                    }
                }
            }
        }

        // Spawn periodic stats logging and stale miner cleanup
        let payout_tracker = Arc::clone(&self.payout_tracker);
        let worker_hashrate_tracker = Arc::clone(&self.worker_hashrate_tracker);
        let sessions = Arc::clone(&self.sessions);
        let channels = Arc::clone(&self.channels);
        let metrics = Arc::clone(&self.metrics);
        let settlement_retention = self.config.payout_settlement_retention;
        let prune_archive_path = self.config.payout_archive_path.clone().or_else(|| {
            self.config
                .payout_state_path
                .as_ref()
                .map(|p| p.with_file_name("payout-archive.jsonl"))
        });
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;

                // Clean up stale miner entries (idle > 30 minutes)
                payout_tracker.cleanup_stale_miners(Duration::from_secs(1800));
                payout_tracker.rotate_window_if_needed();
                worker_hashrate_tracker.cleanup_stale_miners(Duration::from_secs(1800));
                worker_hashrate_tracker.rotate_window_if_needed();

                // Persist payout totals off the hot path. record_share only marks
                // the tracker dirty; this is where durable state is actually
                // written (no-op when nothing changed or persistence is off).
                if let Err(e) = payout_tracker.flush() {
                    error!("Failed to flush payout state: {}", e);
                }

                // Prune settled miners to keep state file compact.
                if let Some(ref archive_path) = prune_archive_path {
                    match payout_tracker.prune_settled_miners(settlement_retention, archive_path) {
                        Ok(n) if n > 0 => info!("pruned {} settled miners", n),
                        Ok(_) => {}
                        Err(e) => error!("prune_settled_miners failed: {}", e),
                    }
                }

                // Observability: surface durable-map size and the count of named
                // workers with unsettled credit. A persistently growing
                // `unsettled` is the settlement-leak signal — durable rows whose
                // identity the payout engine never settles (e.g. a JD client_id
                // that no `stratum_auth` matches), which prune can never reclaim.
                let (durable_named, unsettled_named) = payout_tracker.durable_worker_summary();
                metrics.payout_durable_workers.set(durable_named as i64);
                metrics.payout_unsettled_workers.set(unsettled_named as i64);
                if unsettled_named > 0 {
                    debug!(
                        durable_named,
                        unsettled_named, "Durable payout workers with unsettled credit"
                    );
                }

                // Share-independent vardiff tick: lets overshooting channels
                // recover. record_share-driven retargeting stops the moment a
                // miner stops finding shares, which is exactly when difficulty
                // most needs to come down (zero-share branch cuts 50% per
                // interval). Collect adjustments under the lock, send after.
                let mut retargets = Vec::new();
                {
                    let mut channels = channels.write().await;
                    for (channel_id, channel) in channels.iter_mut() {
                        if channel.idle_retarget().is_some() {
                            retargets.push((*channel_id, channel.current_target()));
                        }
                    }
                }
                for (channel_id, target) in retargets {
                    if let Some(sender) = sessions.read().await.get(&channel_id) {
                        let _ = sender.send(ServerMessage::SetTarget { target }).await;
                    }
                }

                let session_count = sessions.read().await.len();
                let active_miners = payout_tracker.active_miner_count();
                let hashrate = payout_tracker.estimate_pool_hashrate();

                // Update metrics
                metrics.set_hashrate(hashrate);
                metrics.set_pool_aggregates(hashrate, active_miners as i64, session_count as i64);

                // Export per-worker hashrate (difficulty/elapsed over the window),
                // keyed by the same worker label as the share counters.
                publish_worker_hashrates(&metrics, &worker_hashrate_tracker);

                info!(
                    "Pool stats: {} connections, {} active miners, {:.2} H/s",
                    session_count, active_miners, hashrate
                );
            }
        });

        // Spawn periodic cleanup for connection tracker and sequence validator
        let cleanup_connection_tracker = Arc::clone(&self.connection_tracker);
        let cleanup_sequence_validator = Arc::clone(&self.sequence_validator);
        tokio::spawn(async move {
            // Run cleanup every 5 minutes
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            let max_age = Duration::from_secs(3600); // 1 hour
            loop {
                interval.tick().await;
                cleanup_connection_tracker.cleanup(max_age);
                cleanup_sequence_validator.cleanup_stale(max_age);
                debug!("Periodic cleanup completed for connection tracker and sequence validator");
            }
        });

        // Main event loop
        loop {
            tokio::select! {
                // Accept new miner connections
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok((stream, addr)) => {
                            info!("New connection from {}", addr);

                            let Ok(permit) = self.miner_slots.clone().try_acquire_owned() else {
                                warn!("Connection limit reached, rejecting {}", addr);
                                continue;
                            };

                            // Track connection in metrics
                            self.metrics.record_connection();

                            let ctx = self.connection_ctx();
                            let metrics = Arc::clone(&self.metrics);
                            let connection_tracker = Arc::clone(&self.connection_tracker);
                            let connection_tracking_enabled = self.config.connection_tracking_enabled;
                            let noise_enabled = self.config.noise_enabled;
                            let responder = self.noise_responder.clone();

                            tokio::spawn(async move {
                                if connection_tracking_enabled && connection_tracker.is_flagged(&addr) {
                                    warn!(
                                        "Connection from flagged address {}, allowing but monitoring",
                                        addr
                                    );
                                }

                                let transport = if noise_enabled {
                                    if let Some(responder) = responder {
                                        metrics.record_noise_handshake();
                                        match tokio::time::timeout(
                                            Duration::from_secs(10),
                                            responder.accept(stream),
                                        )
                                        .await
                                        {
                                            Err(_) => {
                                                metrics.record_noise_handshake_failed();
                                                metrics.record_disconnection();
                                                warn!("Noise handshake timed out for {}", addr);
                                                return;
                                            }
                                            Ok(Ok(noise_stream)) => {
                                                info!("Noise handshake successful for {}", addr);
                                                Transport::Noise(noise_stream)
                                            }
                                            Ok(Err(e)) => {
                                                metrics.record_noise_handshake_failed();
                                                metrics.record_disconnection();
                                                metrics.record_decryption_failure();
                                                warn!("Noise handshake failed for {}: {}", addr, e);

                                                if connection_tracking_enabled {
                                                    let connected_at = connection_tracker.on_connect(addr);
                                                    if connection_tracker.on_disconnect(addr, connected_at, true) {
                                                        metrics.inc_flagged_addresses();
                                                    }
                                                }
                                                return;
                                            }
                                        }
                                    } else {
                                        warn!(
                                            "Noise enabled but no responder available; falling back to plaintext"
                                        );
                                        Transport::Plain(stream)
                                    }
                                } else {
                                    Transport::Plain(stream)
                                };

                                if let Err(e) =
                                    Self::handle_new_connection(ctx, transport, addr, permit).await
                                {
                                    metrics.record_disconnection();
                                    error!("Error handling new connection: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            error!("Accept error: {}", e);
                        }
                    }
                }

                // Accept JD client connections (if JD server is enabled)
                jd_accept_result = async {
                    if let Some(ref listener) = jd_listener {
                        listener.accept().await
                    } else {
                        // If JD is disabled, this branch never completes
                        std::future::pending().await
                    }
                } => {
                    if let Ok((stream, addr)) = jd_accept_result {
                        info!("New JD client from {}", addr);
                        let Ok(permit) = self.jd_slots.clone().try_acquire_owned() else {
                            warn!("JD connection limit reached, rejecting {}", addr);
                            continue;
                        };
                        self.metrics.record_jd_connection();
                        let jd_server = Arc::clone(&self.jd_server);
                        let metrics = Arc::clone(&self.metrics);
                        let client_id = format!("jd_{}", addr);
                        let jd_noise_enabled = self.config.jd_noise_enabled;
                        let responder = self.noise_responder.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let transport = if jd_noise_enabled {
                                if let Some(responder) = responder {
                                    metrics.record_noise_handshake();
                                    match tokio::time::timeout(
                                        Duration::from_secs(10),
                                        responder.accept(stream),
                                    )
                                    .await
                                    {
                                        Ok(Ok(noise_stream)) => JdTransport::Noise(noise_stream),
                                        Ok(Err(e)) => {
                                            metrics.record_noise_handshake_failed();
                                            warn!("JD Noise handshake failed from {}: {}", addr, e);
                                            metrics.record_jd_disconnection();
                                            return;
                                        }
                                        Err(_) => {
                                            metrics.record_noise_handshake_failed();
                                            warn!("JD Noise handshake timed out from {}", addr);
                                            metrics.record_jd_disconnection();
                                            return;
                                        }
                                    }
                                } else {
                                    warn!("JD Noise enabled but no responder available; falling back to plaintext");
                                    JdTransport::Plain(stream)
                                }
                            } else {
                                JdTransport::Plain(stream)
                            };

                            if let Err(e) = handle_jd_client_with_transport(transport, jd_server, client_id).await {
                                warn!("JD client error: {}", e);
                            }
                            metrics.record_jd_disconnection();
                        });
                    }
                }

                // Handle template updates
                template_result = template_rx.recv() => {
                    match template_result {
                        Ok(template) => {
                            if let Err(e) = self.handle_new_template(template).await {
                                error!("Error handling template: {}", e);
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!("Missed {} template updates", n);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            error!("Template provider channel closed");
                            return Err(PoolError::TemplateProvider("channel closed".to_string()));
                        }
                    }
                }

                // Handle session messages
                Some(msg) = self.session_rx.recv() => {
                    if let Err(e) = self.handle_session_message(msg).await {
                        error!("Error handling session message: {}", e);
                    }
                }

                // Handle graceful shutdown
                _ = signal::ctrl_c() => {
                    info!("Shutdown signal received, closing connections gracefully...");

                    // Notify all sessions to shut down
                    let sessions = self.sessions.read().await;
                    let session_count = sessions.len();
                    for (channel_id, sender) in sessions.iter() {
                        if sender.send(ServerMessage::Shutdown).await.is_err() {
                            debug!("Session {} already closed", channel_id);
                        }
                    }
                    drop(sessions);

                    // Give sessions a moment to close gracefully
                    tokio::time::sleep(Duration::from_millis(500)).await;

                    // Flush durable payout state before exiting so the last
                    // window of credited shares is not lost on a clean shutdown.
                    if let Err(e) = self.payout_tracker.flush() {
                        error!("Failed to flush payout state on shutdown: {}", e);
                    }

                    info!("Graceful shutdown complete ({} sessions closed)", session_count);
                    return Ok(());
                }
            }
        }
    }

    /// Handle a new miner connection
    async fn handle_new_connection(
        ctx: ConnectionCtx,
        transport: Transport,
        addr: SocketAddr,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        // Track connection start time
        let connected_at = if ctx.config.connection_tracking_enabled {
            ctx.connection_tracker.on_connect(addr)
        } else {
            Instant::now()
        };

        // Generate unique nonce_1 for this channel
        let channel_id = Channel::next_id();
        let nonce_1 = match Channel::generate_nonce_1(channel_id, ctx.config.nonce_1_len) {
            Some(n) => n,
            None => {
                error!(
                    "Invalid nonce_1_len configuration: {}",
                    ctx.config.nonce_1_len
                );
                return Err(PoolError::InvalidMessage(format!(
                    "Invalid nonce_1_len: {}",
                    ctx.config.nonce_1_len
                )));
            }
        };

        // Create vardiff config
        let vardiff_config = VardiffConfig {
            target_shares_per_minute: ctx.config.target_shares_per_minute,
            initial_difficulty: ctx.config.initial_difficulty,
            min_difficulty: ctx.config.initial_difficulty,
            max_difficulty: 1e12,
            retarget_interval: Duration::from_secs(90),
            variance_tolerance: 0.25,
            ..Default::default()
        };

        // Create channel
        let channel = match Channel::new_with_id(channel_id, nonce_1, vardiff_config) {
            Some(c) => c,
            None => {
                error!("Failed to create channel {}", channel_id);
                return Err(PoolError::InvalidMessage(
                    "Failed to create channel".to_string(),
                ));
            }
        };

        // Create communication channels
        let (server_to_session_tx, server_to_session_rx) = mpsc::channel(1000);

        // Store session sender
        {
            let mut sessions = ctx.sessions.write().await;
            sessions.insert(channel_id, server_to_session_tx.clone());
        }

        // Store channel state
        {
            let mut channels = ctx.channels.write().await;
            channels.insert(channel_id, channel);
        }

        // Create session
        let session = Session::new(
            transport,
            channel_id,
            ctx.session_tx.clone(),
            server_to_session_rx,
        );

        // Store connection time for tracking
        {
            let mut conn_times = ctx.connection_times.write().await;
            conn_times.insert(channel_id, (connected_at, addr));
        }

        // Send initial job if available
        let initial_job = {
            let distributor = ctx.job_distributor.read().await;
            if distributor.has_template() {
                let mut channels = ctx.channels.write().await;
                if let Some(channel) = channels.get_mut(&channel_id) {
                    if let Some((job, template)) =
                        distributor.create_job_with_template(channel, true)
                    {
                        ctx.duplicate_detector.start_job(job.job_id);
                        channel.add_job(job.clone(), template, true);
                        Some(job)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(job) = initial_job {
            let _ = server_to_session_tx.send(ServerMessage::NewJob(job)).await;
        }

        // Spawn session task
        let sessions = Arc::clone(&ctx.sessions);
        let channels = Arc::clone(&ctx.channels);
        let metrics = Arc::clone(&ctx.metrics);
        let connection_tracker = Arc::clone(&ctx.connection_tracker);
        let sequence_validator = Arc::clone(&ctx.sequence_validator);
        let connection_times = Arc::clone(&ctx.connection_times);
        let connection_tracking_enabled = ctx.config.connection_tracking_enabled;
        let short_lived_threshold = Duration::from_secs(ctx.config.short_lived_threshold_secs);

        tokio::spawn(async move {
            let _permit = permit;
            let decryption_error = match session.run().await {
                Ok(()) => false,
                Err(e) => {
                    debug!("Session {} ended: {}", channel_id, e);
                    // Check if this is a decryption error using error variant
                    matches!(&e, PoolError::Io(io_err) if io_err.kind() == std::io::ErrorKind::InvalidData)
                }
            };

            // Get connection time info before cleanup
            let conn_info = connection_times.write().await.remove(&channel_id);

            // Clean up session and channel atomically on exit
            // Note: We take both locks before modifying either to prevent race conditions
            // where share validation could access a channel that's partially cleaned up.
            // The worker identity is intentionally NOT released here: accepted_identities
            // is a process-lifetime cap bounding Prometheus label cardinality, and the
            // metric series for this worker persist regardless of disconnect.
            {
                let mut sessions_guard = sessions.write().await;
                let mut channels_guard = channels.write().await;
                sessions_guard.remove(&channel_id);
                channels_guard.remove(&channel_id);
            }

            // Track connection duration and detect attack patterns
            if let Some((connected_at, addr)) = conn_info {
                let duration = connected_at.elapsed();
                metrics.observe_connection_duration(duration.as_secs_f64());

                // Check for short-lived connection
                if duration < short_lived_threshold {
                    metrics.record_short_lived_connection();
                }

                // Track disconnection for attack pattern detection
                if connection_tracking_enabled
                    && connection_tracker.on_disconnect(addr, connected_at, decryption_error)
                {
                    metrics.inc_flagged_addresses();
                }

                // Clean up sequence validator state
                sequence_validator.remove_channel(channel_id);
            }

            metrics.record_disconnection();
        });

        info!("Session {} started", channel_id);
        Ok(())
    }

    /// Handle a new block template
    async fn handle_new_template(&self, template: BlockTemplate) -> Result<()> {
        let height = template.height;
        info!("New template at height {}", height);

        // Update JD Server's current prev_hash (for stale detection)
        self.jd_server
            .set_current_prev_hash(template.header.prev_hash.0)
            .await;
        let template_txids: Vec<[u8; 32]> = template
            .transactions
            .iter()
            .filter_map(|tx| zcash_template_provider::types::Hash256::from_hex(&tx.hash).ok())
            .map(|hash| hash.0)
            .collect();
        let tx_auth_digests = CurrentTemplateContext::tx_auth_digests_from_hex(
            template.transactions.iter().map(|tx| tx.data.as_str()),
        );
        if let Err(reason) = &tx_auth_digests {
            warn!(
                height,
                %reason,
                "cannot compute template auth digests; Coinbase-Only declarations for this template will be refused"
            );
        }
        self.jd_server
            .set_current_template(CurrentTemplateContext {
                version: template.header.version,
                prev_hash: template.header.prev_hash.0,
                block_commitments: template.header.hash_block_commitments.0,
                chain_history_root: template.chain_history_root.0,
                consensus_branch_id: template.consensus_branch_id,
                bits: template.header.bits,
                time: template.header.time,
                txids: template_txids,
                tx_auth_digests,
                coinbase_tx_len: template.coinbase.len(),
            })
            .await;

        // Announce to relay network (non-blocking)
        #[cfg(feature = "relay")]
        if let Some(ref relay) = self.relay {
            let relay = Arc::clone(relay);
            let template_clone = template.clone();
            tokio::spawn(async move {
                if let Err(e) = relay.announce_template(&template_clone).await {
                    warn!("Failed to announce template to relay: {}", e);
                }
            });
        }

        // Update job distributor
        let is_new_block = {
            let mut distributor = self.job_distributor.write().await;
            distributor.update_template(template)
        };

        // Broadcast jobs to all sessions
        self.broadcast_jobs(is_new_block).await?;

        // Prune stale job entries from the duplicate detector.
        // We do this AFTER broadcasting so that in-flight shares for old jobs
        // can still be checked against the detector before their entries are removed.
        if is_new_block {
            let active_job_ids: HashSet<u32> = {
                let channels = self.channels.read().await;
                channels
                    .values()
                    .flat_map(|ch| ch.tracked_job_ids())
                    .collect()
            };
            self.duplicate_detector.prune_inactive(&active_job_ids);
            // Cross-path solution hashes are only meaningful within one block epoch:
            // once jobs are stale, per-path dedups already prevent re-submission on
            // each individual path. Clearing here ties the cross-path window to the
            // same epoch boundary as the per-job dedups, preventing the LRU-eviction
            // replay attack (age out a hash, then resubmit via the other path).
            self.payout_tracker.clear_cross_path_solutions();
            info!("New block detected, pruned inactive jobs from duplicate detector");
        }

        Ok(())
    }

    /// Broadcast new jobs to all connected sessions
    async fn broadcast_jobs(&self, clean_jobs: bool) -> Result<()> {
        // Collect session senders first, then release the sessions lock before
        // acquiring channels.write(). This prevents sessions.read() from being
        // held while channels.write() is acquired, which would block all share
        // submissions for the duration of job creation.
        let session_senders: Vec<(u32, mpsc::Sender<ServerMessage>)> = {
            let sessions = self.sessions.read().await;
            sessions
                .iter()
                .map(|(&id, sender)| (id, sender.clone()))
                .collect()
        };

        let jobs_to_send = {
            let distributor = self.job_distributor.read().await;

            if !distributor.has_template() {
                return Ok(());
            }

            let mut jobs: Vec<(mpsc::Sender<ServerMessage>, NewEquihashJob)> = Vec::new();

            {
                let mut channels = self.channels.write().await;
                for (channel_id, sender) in &session_senders {
                    if let Some(channel) = channels.get_mut(channel_id)
                        && let Some((job, template)) =
                            distributor.create_job_with_template(channel, clean_jobs)
                    {
                        channel.add_job(job.clone(), template, clean_jobs);
                        jobs.push((sender.clone(), job));
                    }
                }
            }

            jobs
        };

        let mut broadcast_count = 0;
        let mut slow_or_closed = Vec::new();
        for (sender, job) in jobs_to_send {
            match sender.try_send(ServerMessage::NewJob(job)) {
                Ok(()) => {
                    broadcast_count += 1;
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(ServerMessage::NewJob(job)))
                | Err(tokio::sync::mpsc::error::TrySendError::Closed(ServerMessage::NewJob(job))) =>
                {
                    slow_or_closed.push(job.channel_id);
                }
                Err(_) => {}
            }
        }

        if !slow_or_closed.is_empty() {
            // Drop the session/channel state for slow or closed peers. Worker
            // identities are NOT released: accepted_identities is a process-lifetime
            // cap (see its field doc) — the metric label series outlive the session.
            let mut sessions = self.sessions.write().await;
            let mut channels = self.channels.write().await;
            for channel_id in slow_or_closed {
                warn!(
                    "Dropping slow or closed session {} during job broadcast",
                    channel_id
                );
                sessions.remove(&channel_id);
                channels.remove(&channel_id);
            }
        }

        debug!(
            "Broadcast job to {} sessions (clean={})",
            broadcast_count, clean_jobs
        );
        Ok(())
    }

    /// Handle a message from a session
    async fn handle_session_message(&self, msg: SessionMessage) -> Result<()> {
        match msg {
            SessionMessage::ShareSubmitted {
                channel_id,
                share,
                response_tx,
            } => {
                self.handle_share_submission(channel_id, *share, response_tx)
                    .await
            }
            SessionMessage::Disconnected { channel_id } => {
                // Cleanup is handled by the spawned session task on exit
                // (see handle_new_connection). This message is informational only
                // to avoid a double-cleanup race between the task exit path and
                // this message handler.
                info!("Session {} disconnected", channel_id);
                Ok(())
            }
            SessionMessage::IdentityDeclared {
                channel_id,
                worker_name,
            } => {
                let mut accepted = self.accepted_identities.write().await;
                let mut channels = self.channels.write().await;
                let Some(channel) = channels.get_mut(&channel_id) else {
                    warn!("Identity for unknown channel {}", channel_id);
                    return Ok(());
                };
                match apply_identity_policy(
                    &mut accepted,
                    &channel.worker_identity,
                    &worker_name,
                    MAX_WORKER_IDENTITIES,
                ) {
                    IdentityDecision::Accept => {
                        accepted.insert(worker_name.clone());
                        info!(
                            "Channel {} identified as worker '{}'",
                            channel_id, worker_name
                        );
                        channel.worker_identity = Some(worker_name);
                    }
                    IdentityDecision::AlreadySet => {
                        warn!(
                            "Channel {} attempted to re-declare identity '{}' (already '{}') - ignored",
                            channel_id,
                            worker_name,
                            channel.worker_identity.as_deref().unwrap_or("?")
                        );
                    }
                    IdentityDecision::CapReached => {
                        warn!(
                            "Worker identity cap ({}) reached; channel {} stays as channel_{}",
                            MAX_WORKER_IDENTITIES, channel_id, channel_id
                        );
                    }
                    IdentityDecision::Reserved => {
                        warn!(
                            "Channel {} declared reserved-prefix identity '{}'; refused, stays as channel_{}",
                            channel_id, worker_name, channel_id
                        );
                    }
                }
                Ok(())
            }
        }
    }

    /// Handle a share submission
    async fn handle_share_submission(
        &self,
        channel_id: u32,
        share: zcash_mining_protocol::messages::SubmitEquihashShare,
        response_tx: tokio::sync::oneshot::Sender<zcash_mining_protocol::messages::ShareResult>,
    ) -> Result<()> {
        // Validate sequence number for replay protection
        if self.config.sequence_validation_enabled {
            let seq_result = self
                .sequence_validator
                .validate(channel_id, share.sequence_number);
            match seq_result {
                SequenceCheckResult::Valid => {}
                SequenceCheckResult::ValidOutOfOrder => {
                    self.metrics.record_sequence_anomaly();
                    debug!(
                        "Processing out-of-order sequence {} for channel {}",
                        share.sequence_number, channel_id
                    );
                }
                SequenceCheckResult::GapTooLarge | SequenceCheckResult::StaleSequence => {
                    self.metrics.record_sequence_anomaly();
                    warn!(
                        "Rejecting non-monotonic sequence {} for channel {}",
                        share.sequence_number, channel_id
                    );
                    return response_tx
                        .send(ShareResult::Rejected(
                            zcash_mining_protocol::messages::RejectReason::Other(
                                "invalid sequence".to_string(),
                            ),
                        ))
                        .map_err(|_| PoolError::ChannelSend)
                        .map(|_| ());
                }
                SequenceCheckResult::Replay => {
                    self.metrics.record_replay_attempt();
                    warn!(
                        "Replay detected: channel {} seq {} - rejecting share",
                        channel_id, share.sequence_number
                    );
                    return response_tx
                        .send(ShareResult::Rejected(
                            zcash_mining_protocol::messages::RejectReason::Duplicate,
                        ))
                        .map_err(|_| PoolError::ChannelSend)
                        .map(|_| ());
                }
            }
        }

        // Check rate limit BEFORE any expensive validation
        {
            let mut channels = self.channels.write().await;
            if let Some(channel) = channels.get_mut(&channel_id)
                && !channel.check_rate_limit()
            {
                debug!("Rate limiting channel {}", channel_id);
                return response_tx
                    .send(ShareResult::Rejected(
                        zcash_mining_protocol::messages::RejectReason::Other(
                            "rate limited".to_string(),
                        ),
                    ))
                    .map_err(|_| PoolError::ChannelSend)
                    .map(|_| ());
            }
        }

        // Grab the job without holding the lock during validation.
        // Use is_job_active() which checks BOTH the active flag AND the TTL,
        // matching the Quint spec's job expiry model.
        let (job, template) = {
            let channels = self.channels.read().await;
            let channel = channels
                .get(&channel_id)
                .ok_or(PoolError::UnknownChannel(channel_id))?;
            if !channel.is_job_active(share.job_id) {
                return response_tx
                    .send(ShareResult::Rejected(
                        zcash_mining_protocol::messages::RejectReason::StaleJob,
                    ))
                    .map_err(|_| PoolError::ChannelSend)
                    .map(|_| ());
            }
            let channel_job = channel
                .get_job(share.job_id)
                .ok_or(PoolError::UnknownJob(share.job_id))?;
            (channel_job.job.clone(), Arc::clone(&channel_job.template))
        };
        let block_target = template.target.0;

        // Validate share without holding the channel lock
        let validation_start = std::time::Instant::now();
        let result = self.share_processor.validate_share_with_job(
            &share,
            &job,
            self.duplicate_detector.as_ref(),
            &block_target,
        );
        self.metrics
            .observe_share_validation(validation_start.elapsed().as_secs_f64());

        // Apply vardiff update and record payout atomically under one lock.
        // This prevents the channel from being removed between the two operations.
        let mut stale_after_validation = false;
        // Set to true when try_record_share_once returns false: same valid solution
        // already credited via the jd-server path. Treat as Duplicate so vardiff,
        // accepted counters, and metrics are not updated for a non-credited share.
        let mut cross_path_dup = false;
        let maybe_new_target = if let Ok(ref validation) = result {
            if validation.accepted {
                let difficulty = validation.difficulty;
                let mut channels = self.channels.write().await;
                if let Some(channel) = channels.get_mut(&channel_id) {
                    // Re-check job is still active after regaining the lock.
                    // Between the read at line ~860 and this write lock, a new block
                    // could have deactivated the job via broadcast_jobs(clean=true).
                    // Without this re-check, shares for stale jobs would be accepted
                    // and paid — the TOCTOU race modeled by ConcurrentShareValidation
                    // in the Quint spec.
                    if !channel.is_job_active(share.job_id) {
                        debug!(
                            "Job {} became stale during validation for channel {}",
                            share.job_id, channel_id
                        );
                        stale_after_validation = true;
                        None
                    } else {
                        // Key payout credit by worker name, not IP, so credits
                        // survive reconnections as long as the worker label is stable.
                        let miner_id: MinerId =
                            resolve_worker_label(&channel.worker_identity, channel_id);
                        // Cross-path dedup check BEFORE updating vardiff: if the
                        // same valid solution already arrived via the jd-server path,
                        // skip vardiff and all accepted-share accounting. The
                        // try_record_share_once call is the authoritative credit gate.
                        let payout_credited = if let Some(diff) = difficulty {
                            self.payout_tracker.try_record_share_once(
                                &miner_id,
                                diff,
                                &share.solution,
                            )
                        } else {
                            true
                        };

                        if !payout_credited {
                            cross_path_dup = true;
                            None
                        } else if channel.record_share().is_some() {
                            Some(channel.current_target())
                        } else {
                            None
                        }
                    }
                } else {
                    warn!("Channel {} removed during share validation", channel_id);
                    stale_after_validation = true;
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        // Resolve the worker label once, after all write-lock scopes have closed.
        // This short read does not overlap any earlier write locks.
        let worker_label = {
            let channels = self.channels.read().await;
            channels
                .get(&channel_id)
                .map(|c| resolve_worker_label(&c.worker_identity, channel_id))
                .unwrap_or_else(|| format!("channel_{channel_id}"))
        };

        let share_result = match result {
            Ok(validation) => {
                if validation.accepted && stale_after_validation {
                    self.metrics.record_share_rejected("StaleJob");
                    self.metrics.record_worker_share_rejected(&worker_label);
                    debug!(
                        "Rejecting share from channel {} because job {} became stale during validation",
                        channel_id, share.job_id
                    );
                    zcash_mining_protocol::messages::ShareResult::Rejected(
                        zcash_mining_protocol::messages::RejectReason::StaleJob,
                    )
                } else if validation.accepted && cross_path_dup {
                    // Payout was already issued via the jd-server path, so no
                    // credit, vardiff, or accepted-counter update here. However,
                    // block propagation must still happen: the JD path does not
                    // build or submit full blocks, so the pool path must do it even
                    // when this share is a payout duplicate.
                    if validation.is_block {
                        info!(
                            "BLOCK FOUND (cross-path duplicate) by channel {}! Submitting block.",
                            channel_id
                        );

                        // Relay announce mirrors the normal block-found path so
                        // fast propagation fires regardless of which path saw the
                        // block-valid share first.
                        #[cfg(feature = "relay")]
                        if let Some(ref relay) = self.relay {
                            let header = job
                                .build_header(&job.build_nonce(&share.nonce_2).unwrap_or_default());
                            let (coinbase, tx_hashes) = relay_template_data(&template);
                            let relay = Arc::clone(relay);
                            tokio::spawn(async move {
                                if let Err(e) =
                                    relay.announce_block(&header, &coinbase, &tx_hashes).await
                                {
                                    warn!(
                                        "Failed to announce cross-path dup block to relay: {}",
                                        e
                                    );
                                }
                            });
                        }

                        if let Err(e) = self.submit_block(&job, &share, &template).await {
                            warn!(
                                "Failed to submit block for cross-path dup job {}: {}",
                                share.job_id, e
                            );
                        }

                        // A block was found and submitted by this branch; record
                        // the block-found metric even though the share is a payout
                        // duplicate, so cross-path blocks are not dropped from
                        // per-worker block-found stats (the normal accepted path
                        // records this too).
                        self.metrics.record_worker_block_found(&worker_label);
                    }
                    self.metrics.record_share_rejected("CrossPathDuplicate");
                    self.metrics.record_worker_share_rejected(&worker_label);
                    debug!(
                        "Rejecting share from channel {} as cross-path duplicate (payout already issued via jd-server)",
                        channel_id
                    );
                    zcash_mining_protocol::messages::ShareResult::Rejected(
                        zcash_mining_protocol::messages::RejectReason::Duplicate,
                    )
                } else if validation.accepted {
                    // Check for block find
                    if validation.is_block {
                        info!(
                            "BLOCK FOUND by channel {}! Job: {}, Height: {:?}",
                            channel_id, share.job_id, template.height
                        );

                        // Announce to relay BEFORE submitting to Zebra
                        // This gives the relay network a head start
                        #[cfg(feature = "relay")]
                        if let Some(ref relay) = self.relay {
                            let header = job
                                .build_header(&job.build_nonce(&share.nonce_2).unwrap_or_default());

                            let (coinbase, tx_hashes) = relay_template_data(&template);
                            let relay = Arc::clone(relay);
                            tokio::spawn(async move {
                                if let Err(e) =
                                    relay.announce_block(&header, &coinbase, &tx_hashes).await
                                {
                                    warn!("Failed to announce block to relay: {}", e);
                                }
                            });
                        }

                        if let Err(e) = self.submit_block(&job, &share, &template).await {
                            warn!("Failed to submit block for job {}: {}", share.job_id, e);
                        }
                    }

                    self.metrics.record_share_accepted();
                    self.metrics.record_worker_share_accepted(&worker_label);
                    // Accumulate windowed difficulty per worker label for the
                    // per-worker hashrate gauge (invalid difficulties are ignored
                    // by record_share).
                    if let Some(diff) = validation.difficulty {
                        self.worker_hashrate_tracker
                            .record_share(&worker_label, diff);
                    }
                    if validation.is_block {
                        self.metrics.record_worker_block_found(&worker_label);
                    }
                    debug!(
                        "Share accepted from channel {} (diff: {:?})",
                        channel_id, validation.difficulty
                    );
                    validation.result
                } else {
                    let reason = match &validation.result {
                        zcash_mining_protocol::messages::ShareResult::Rejected(r) => {
                            format!("{:?}", r)
                        }
                        _ => "unknown".to_string(),
                    };
                    self.metrics.record_share_rejected(&reason);
                    self.metrics.record_worker_share_rejected(&worker_label);
                    validation.result
                }
            }
            Err(e) => {
                self.metrics.record_share_rejected("validation_error");
                warn!("Share validation error: {}", e);
                zcash_mining_protocol::messages::ShareResult::Rejected(
                    zcash_mining_protocol::messages::RejectReason::InvalidSolution,
                )
            }
        };

        // Apply vardiff target update if needed
        if let Some(target) = maybe_new_target
            && let Some(sender) = self.sessions.read().await.get(&channel_id)
        {
            let _ = sender.send(ServerMessage::SetTarget { target }).await;
        }

        // Apply timing jitter before response (mitigates timing attacks)
        if self.config.timing_jitter_enabled {
            self.timing_jitter.apply().await;
        }

        // Send response back to session
        let _ = response_tx.send(share_result);

        Ok(())
    }

    async fn submit_block(
        &self,
        job: &NewEquihashJob,
        share: &SubmitEquihashShare,
        template: &BlockTemplate,
    ) -> Result<()> {
        if template.header.prev_hash.0 != job.prev_hash {
            return Err(PoolError::TemplateProvider(
                "template prev_hash mismatch for solved job".to_string(),
            ));
        }

        let block_bytes = build_block_bytes(job, share, template)?;
        let block_hex = hex::encode(block_bytes);

        // Two-stage: validate via proposal mode first
        match self
            .template_provider
            .submit_block(&block_hex, Some(SubmitMode::Proposal))
            .await
        {
            Ok(SubmitBlockResult::Accepted) => {
                info!(
                    "Block proposal accepted for job {}, submitting for real...",
                    share.job_id
                );
            }
            Ok(SubmitBlockResult::Rejected(reason)) => {
                warn!(
                    "Block proposal rejected for job {}: {}",
                    share.job_id, reason
                );
                return Err(PoolError::TemplateProvider(format!(
                    "block proposal rejected: {}",
                    reason
                )));
            }
            Ok(_) => {
                warn!(
                    "Block proposal check inconclusive for job {}, submitting anyway",
                    share.job_id
                );
            }
            Err(e) => {
                warn!(
                    "Block proposal RPC error for job {}: {}, not submitting",
                    share.job_id, e
                );
                return Err(PoolError::TemplateProvider(format!(
                    "block proposal RPC error: {}",
                    e
                )));
            }
        }

        // Submit for real
        match self.template_provider.submit_block(&block_hex, None).await {
            Ok(SubmitBlockResult::Accepted) => {
                info!("BLOCK SUBMITTED SUCCESSFULLY for job {}", share.job_id);
            }
            Ok(SubmitBlockResult::Duplicate) => {
                warn!("Block already known (duplicate) for job {}", share.job_id);
            }
            Ok(SubmitBlockResult::Rejected(reason)) => {
                warn!("Zebra rejected block for job {}: {}", share.job_id, reason);
            }
            Ok(SubmitBlockResult::Inconclusive) => {
                warn!("Block submission inconclusive for job {}", share.job_id);
            }
            Err(e) => {
                return Err(PoolError::TemplateProvider(e.to_string()));
            }
        }

        Ok(())
    }

    /// Get the number of active sessions
    pub async fn session_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Get payout tracker reference
    pub fn payout_tracker(&self) -> &Arc<PayoutTracker> {
        &self.payout_tracker
    }

    /// Get current pool stats
    pub async fn get_stats(&self) -> PoolStats {
        let sessions = self.session_count().await;
        let active_miners = self.payout_tracker.active_miner_count();
        let hashrate = self.payout_tracker.estimate_pool_hashrate();
        let current_height = self.job_distributor.read().await.current_height();

        PoolStats {
            connected_sessions: sessions,
            active_miners,
            estimated_hashrate: hashrate,
            current_height,
        }
    }
}

/// Pool statistics
#[derive(Debug, Clone)]
pub struct PoolStats {
    /// Number of connected sessions
    pub connected_sessions: usize,
    /// Number of active miners (submitted shares recently)
    pub active_miners: usize,
    /// Estimated pool hashrate
    pub estimated_hashrate: f64,
    /// Current block height
    pub current_height: Option<u64>,
}

use zcash_pool_common::write_compact_size as write_varint;

#[cfg(feature = "relay")]
fn relay_template_data(template: &BlockTemplate) -> (Vec<u8>, Vec<[u8; 32]>) {
    let tx_hashes = template
        .transactions
        .iter()
        .filter_map(|tx| {
            let bytes = hex::decode(&tx.hash).ok()?;
            if bytes.len() != 32 {
                return None;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&bytes);
            hash.reverse();
            Some(hash)
        })
        .collect();
    (template.coinbase.clone(), tx_hashes)
}

fn build_block_bytes(
    job: &NewEquihashJob,
    share: &SubmitEquihashShare,
    template: &BlockTemplate,
) -> Result<Vec<u8>> {
    if template.coinbase.is_empty() {
        return Err(PoolError::TemplateProvider(
            "template coinbase is empty".to_string(),
        ));
    }

    // Validate share timestamp: must be within ±2 hours of the job time
    // to match Zcash's MAX_FUTURE_BLOCK_TIME consensus rule
    const MAX_TIME_OFFSET: u32 = 7200; // 2 hours in seconds
    if share.time > job.time.saturating_add(MAX_TIME_OFFSET)
        || share.time < job.time.saturating_sub(MAX_TIME_OFFSET)
    {
        return Err(PoolError::InvalidMessage(format!(
            "share time {} is too far from job time {} (max offset: {}s)",
            share.time, job.time, MAX_TIME_OFFSET
        )));
    }

    let full_nonce = job
        .build_nonce(&share.nonce_2)
        .ok_or_else(|| PoolError::InvalidMessage("Invalid nonce_2 length".to_string()))?;
    let mut header = job.build_header(&full_nonce);
    header[100..104].copy_from_slice(&share.time.to_le_bytes());

    let mut block = Vec::with_capacity(
        header.len()
            + share.solution.len()
            + template.coinbase.len()
            + template.transactions.len() * 100,
    );
    block.extend_from_slice(&header);
    // CompactSize encoding for solution length (1344 bytes)
    write_varint(1344, &mut block);
    block.extend_from_slice(&share.solution);

    let tx_count = 1 + template.transactions.len() as u64;
    write_varint(tx_count, &mut block);
    block.extend_from_slice(&template.coinbase);

    for tx in &template.transactions {
        let tx_bytes = hex::decode(&tx.data)
            .map_err(|e| PoolError::TemplateProvider(format!("invalid tx data: {}", e)))?;
        block.extend_from_slice(&tx_bytes);
    }

    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_equihash_validator::difficulty::difficulty_to_target;
    use zcash_template_provider::testutil::MockZebraRpc;

    fn solved_mainnet_template() -> BlockTemplate {
        use zcash_template_provider::types::{EquihashHeader, Hash256, TemplateTransaction};

        let (header, _) = zcash_pool_common::fixtures::mainnet_header_and_solution();
        let transactions = zcash_pool_common::fixtures::mainnet_transactions();
        let bits = u32::from_le_bytes(header[104..108].try_into().unwrap());
        BlockTemplate {
            template_id: 41,
            height: 3_470_793,
            header: EquihashHeader {
                version: u32::from_le_bytes(header[..4].try_into().unwrap()),
                prev_hash: Hash256(header[4..36].try_into().unwrap()),
                merkle_root: Hash256(header[36..68].try_into().unwrap()),
                hash_block_commitments: Hash256(header[68..100].try_into().unwrap()),
                time: u32::from_le_bytes(header[100..104].try_into().unwrap()),
                bits,
                nonce: [0; 32],
            },
            target: Hash256(zcash_equihash_validator::compact_to_target(bits).to_le_bytes()),
            coinbase: transactions[0].clone(),
            transactions: transactions[1..]
                .iter()
                .map(|tx| {
                    let mut txid = sovright_relay::txid_from_tx_bytes(tx);
                    txid.reverse();
                    TemplateTransaction {
                        data: hex::encode(tx),
                        hash: hex::encode(txid),
                        fee: 0,
                        depends: Vec::new(),
                    }
                })
                .collect(),
            // The fixture supplies its committed header directly. These JD
            // metadata fields are not involved in standard share submission.
            chain_history_root: Hash256([0; 32]),
            consensus_branch_id: 0xc8e7_1055,
            total_fees: 0,
        }
    }

    async fn assert_solved_job_survives_same_tip_refresh(
        cross_path_duplicate: bool,
        change_block_target: bool,
    ) {
        use zcash_mining_protocol::messages::RejectReason;
        use zcash_template_provider::types::Hash256;

        let config = PoolConfig {
            initial_difficulty: 1e-9,
            payout_state_path: None,
            warn_plain_mode: false,
            ..PoolConfig::default()
        };
        let rpc = Arc::new(MockZebraRpc::new());
        let provider = TemplateProvider::with_rpc(
            TemplateProviderConfig {
                zebra_url: config.zebra_url.clone(),
                submit_url: None,
                poll_interval_ms: config.template_poll_ms,
            },
            Box::new(Arc::clone(&rpc)),
        );
        let server = PoolServer::with_template_provider(config, provider).unwrap();
        let (header, solution) = zcash_pool_common::fixtures::mainnet_header_and_solution();
        let mut channel = Channel::new(
            header[108..112].to_vec(),
            VardiffConfig {
                initial_difficulty: 1e-9,
                min_difficulty: 1e-9,
                ..VardiffConfig::default()
            },
        )
        .unwrap();
        let channel_id = channel.id;
        let worker = "snapshot-miner".to_string();
        channel.worker_identity = Some(worker.clone());
        let (sender, mut messages) = mpsc::channel(4);
        server.channels.write().await.insert(channel_id, channel);
        server.sessions.write().await.insert(channel_id, sender);

        let template_a = solved_mainnet_template();
        server
            .handle_new_template(template_a.clone())
            .await
            .unwrap();
        let Some(ServerMessage::NewJob(job_a)) = messages.recv().await else {
            panic!("template A must publish a mining job");
        };
        let share = SubmitEquihashShare {
            channel_id,
            sequence_number: 1,
            job_id: job_a.job_id,
            nonce_2: header[112..140].to_vec(),
            time: job_a.time,
            solution: solution.try_into().unwrap(),
        };
        assert_eq!(
            job_a.build_header(&job_a.build_nonce(&share.nonce_2).unwrap()),
            header
        );

        let mut template_b = template_a;
        template_b.template_id = 42;
        template_b.transactions.pop();
        let mut txids = vec![sovright_relay::txid_from_tx_bytes(&template_b.coinbase)];
        txids.extend(
            template_b
                .transactions
                .iter()
                .map(|tx| Hash256::from_hex(&tx.hash).unwrap().0),
        );
        template_b.header.merkle_root = Hash256(sovright_relay::merkle_root(&txids).unwrap());
        if change_block_target {
            // A distinct, deliberately impossible refreshed target makes a
            // read of the global/latest target suppress this real block find.
            template_b.target = Hash256([0; 32]);
        }
        server.handle_new_template(template_b).await.unwrap();
        let Some(ServerMessage::NewJob(job_b)) = messages.recv().await else {
            panic!("template B must publish a mining job");
        };
        assert_eq!(job_a.prev_hash, job_b.prev_hash);
        assert_ne!(job_a.merkle_root, job_b.merkle_root);
        assert!(!job_b.clean_jobs);
        assert!(server.channels.read().await[&channel_id].is_job_active(job_a.job_id));

        if cross_path_duplicate {
            // Model the shared payout tracker's state after JD credited this
            // solution. The direct path must reject duplicate payout while
            // still submitting the block using the original template.
            assert!(
                server
                    .payout_tracker
                    .try_record_share_once(&worker, 1.0, &share.solution)
            );
        }
        let (response_tx, response_rx) = tokio::sync::oneshot::channel();
        server
            .handle_share_submission(channel_id, share, response_tx)
            .await
            .unwrap();
        let expected_response = if cross_path_duplicate {
            ShareResult::Rejected(RejectReason::Duplicate)
        } else {
            ShareResult::Accepted
        };
        assert_eq!(response_rx.await.unwrap(), expected_response);
        assert_eq!(
            server
                .payout_tracker
                .get_stats(&worker)
                .unwrap()
                .total_shares,
            1
        );

        let submissions = rpc.submitted_blocks();
        assert_eq!(
            submissions.len(),
            2,
            "the real block find must reach proposal validation and final submission"
        );
        // Expected bytes come from the independently captured mainnet block,
        // not from the serializer or snapshot code being tested.
        let expected_block = zcash_pool_common::fixtures::mainnet_raw_block();
        for (stage, block_hex) in ["proposal", "submission"].iter().zip(&submissions) {
            assert!(
                hex::decode(block_hex).unwrap() == expected_block,
                "{stage} must contain job A's exact header and transaction body after same-tip refresh"
            );
        }
    }

    #[tokio::test]
    async fn solved_job_body_survives_same_tip_refresh() {
        assert_solved_job_survives_same_tip_refresh(false, false).await;
    }

    #[tokio::test]
    async fn solved_job_target_survives_same_tip_refresh() {
        assert_solved_job_survives_same_tip_refresh(false, true).await;
    }

    #[tokio::test]
    async fn cross_path_duplicate_body_survives_same_tip_refresh() {
        assert_solved_job_survives_same_tip_refresh(true, false).await;
    }

    #[tokio::test]
    async fn cross_path_duplicate_target_survives_same_tip_refresh() {
        assert_solved_job_survives_same_tip_refresh(true, true).await;
    }

    #[test]
    fn test_pool_server_creation() {
        let config = PoolConfig::default();
        let server = PoolServer::new(config);
        assert!(server.is_ok());
    }

    #[test]
    fn jd_share_target_follows_pool_initial_difficulty() {
        let config = PoolConfig {
            initial_difficulty: 1e-9,
            ..PoolConfig::default()
        };
        let template_provider = TemplateProvider::with_rpc(
            TemplateProviderConfig {
                zebra_url: config.zebra_url.clone(),
                submit_url: config.submit_zebra_url.clone(),
                poll_interval_ms: config.template_poll_ms,
            },
            Box::new(MockZebraRpc::new()),
        );

        let server = PoolServer::with_template_provider(config, template_provider)
            .expect("pool server constructs with mock template provider");

        assert_eq!(
            server.jd_server.config().share_target,
            difficulty_to_target(1e-9).0
        );
    }

    #[test]
    fn test_pool_stats_default() {
        let stats = PoolStats {
            connected_sessions: 0,
            active_miners: 0,
            estimated_hashrate: 0.0,
            current_height: None,
        };
        assert_eq!(stats.connected_sessions, 0);
    }

    #[test]
    fn identity_policy() {
        let mut accepted: HashSet<String> = HashSet::new();

        // First identity accepted
        assert_eq!(
            apply_identity_policy(&mut accepted, &None, "rig-1", 2),
            IdentityDecision::Accept
        );
        accepted.insert("rig-1".to_string());

        // Immutable: second declaration on same channel ignored
        assert_eq!(
            apply_identity_policy(&mut accepted, &Some("rig-1".into()), "rig-2", 2),
            IdentityDecision::AlreadySet
        );

        // Same name on another channel is fine (doesn't grow the set)
        assert_eq!(
            apply_identity_policy(&mut accepted, &None, "rig-1", 2),
            IdentityDecision::Accept
        );

        // Cap reached for a NEW name
        accepted.insert("rig-9".to_string());
        assert_eq!(
            apply_identity_policy(&mut accepted, &None, "rig-3", 2),
            IdentityDecision::CapReached
        );

        // A name already in the process-lifetime set is still accepted at the cap
        // (it occupies an existing slot), so a reconnecting worker is never locked out.
        assert_eq!(
            apply_identity_policy(&mut accepted, &None, "rig-1", 2),
            IdentityDecision::Accept
        );

        // A miner-declared identity using the reserved ephemeral prefix is
        // refused (cannot be set), regardless of cap/immutability state.
        assert_eq!(
            apply_identity_policy(&mut accepted, &None, "channel_5", 2),
            IdentityDecision::Reserved
        );
    }

    #[test]
    fn worker_label_resolution() {
        assert_eq!(resolve_worker_label(&Some("rig-1".into()), 5), "rig-1");
        assert_eq!(resolve_worker_label(&None, 5), "channel_5");
    }

    #[test]
    fn worker_hashrate_publication_clears_rotated_window() {
        let tracker = PayoutTracker::new(Duration::ZERO);
        let metrics = PoolMetrics::new();
        let worker = "rig-1".to_string();
        tracker.record_share(&worker, 10.0);
        publish_worker_hashrates(&metrics, &tracker);
        assert!(metrics.worker_hashrate.with_label_values(&["rig-1"]).get() > 0.0);

        // The maintenance loop rotates before publishing. No new shares means
        // the next snapshot is empty, not a reason to retain the previous rate.
        tracker.rotate_window_if_needed();
        publish_worker_hashrates(&metrics, &tracker);
        assert_eq!(tracker.estimate_pool_hashrate(), 0.0);
        assert!(!metrics.encode().contains("hashrate_sol_s{worker="));

        // A worker can publish a fresh estimate after the window restarts.
        tracker.record_share(&worker, 20.0);
        publish_worker_hashrates(&metrics, &tracker);
        assert!(metrics.worker_hashrate.with_label_values(&["rig-1"]).get() > 0.0);
    }

    #[test]
    fn worker_hashrate_publication_removes_evicted_workers() {
        let tracker = PayoutTracker::default();
        let metrics = PoolMetrics::new();
        tracker.record_share(&"rig-1".to_string(), 10.0);
        tracker.record_share(&"channel_2".to_string(), 20.0);
        metrics.record_worker_share_accepted("rig-1");
        publish_worker_hashrates(&metrics, &tracker);
        assert!(
            metrics
                .encode()
                .contains("hashrate_sol_s{worker=\"rig-1\"}")
        );
        assert!(
            metrics
                .encode()
                .contains("hashrate_sol_s{worker=\"channel_2\"}")
        );

        // The telemetry-only tracker evicts idle named and unnamed workers.
        assert_eq!(tracker.cleanup_stale_miners(Duration::ZERO), 2);
        tracker.record_share(&"rig-3".to_string(), 30.0);
        publish_worker_hashrates(&metrics, &tracker);
        let encoded = metrics.encode();
        assert!(!encoded.contains("hashrate_sol_s{worker=\"rig-1\"}"));
        assert!(!encoded.contains("hashrate_sol_s{worker=\"channel_2\"}"));
        assert!(encoded.contains("hashrate_sol_s{worker=\"rig-3\"}"));
        assert!(encoded.contains("worker_shares_accepted_total{worker=\"rig-1\"} 1"));
    }

    #[test]
    fn payout_keyed_by_worker_label_not_ip() {
        // Named worker -> worker name.
        assert_eq!(resolve_worker_label(&Some("rig1".to_string()), 42), "rig1");
        // Unnamed -> ephemeral channel id, which payout treats as non-durable.
        assert_eq!(resolve_worker_label(&None, 42), "channel_42");
        assert!(zcash_pool_common::is_ephemeral_miner_id(
            &resolve_worker_label(&None, 42)
        ));
    }
}
