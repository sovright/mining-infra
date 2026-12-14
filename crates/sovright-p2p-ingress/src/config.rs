use std::collections::HashSet;
use std::env;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::error::{IngressError, Result};
use crate::wire::{MIN_ACCEPTABLE_REMOTE_VERSION, Network};

/// Known Zcash forks that reused the Zcash network magic and gossip into
/// Zcash address books, but whose blocks are not Zcash mainnet blocks.
const DENIED_PEER_PORTS: &[u16] = &[16_125, 26_125];

const DEFAULT_SUBMITBLOCK_MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;

/// Per-peer inventory memory and response deadlines. Requests beyond these
/// limits are dropped and can be reconsidered on a later announcement.
#[derive(Debug, Clone)]
pub struct InventoryLimits {
    pub blocks: usize,
    pub transactions: usize,
    pub recent_entries: usize,
    pub timeout: Duration,
}

impl Default for InventoryLimits {
    fn default() -> Self {
        Self {
            blocks: 128,
            transactions: 1024,
            recent_entries: 4096,
            timeout: Duration::from_secs(30),
        }
    }
}

/// How many different unreadable bodies one header can send under the emergency
/// bypass by default. Honest copies use one place, so this leaves room for three
/// others, at a worst case of four raw sends per header per dedup window. Anyone
/// holding a real header can still use all of it.
pub const DEFAULT_UNREADABLE_BODIES_PER_HEADER: usize = 4;

/// Optional loopback JSON-RPC front door for pool-originated solved blocks.
///
/// The pool sends its normal `submitblock` request here. The ingress starts
/// relay fanout and local Zebra submission concurrently, then returns Zebra's
/// result. Both the listener and backend are loopback-only in v1 so this does
/// not create a new unauthenticated network service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitBlockRpcConfig {
    pub bind_addr: SocketAddr,
    pub zebra_url: String,
    pub max_block_bytes: usize,
    pub max_requests_per_minute: usize,
    pub relay_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub network: Network,
    pub seeds: Vec<String>,
    pub peers: Vec<SocketAddr>,
    pub max_peers: usize,
    pub connect_timeout: Duration,
    pub peer_runtime: Duration,
    pub crawler_enabled: bool,
    pub crawler_max_known_peers: usize,
    pub crawler_max_addr_per_message: usize,
    pub crawler_drain_interval: Duration,
    pub rotation_enabled: bool,
    pub rotation_cooldown: Duration,
    pub rotation_failure_cooldown: Duration,
    pub accept_nonstandard_ports: bool,
    /// Hosts the crawler must never dial, by IP. Used to keep our own nodes out
    /// of the peer set: they are the closest peers in every region, so without
    /// this the ingress becomes a downstream echo of our own Zebra rather than
    /// an independent block-acquisition path.
    pub excluded_peer_ips: HashSet<IpAddr>,
    pub peer_scoring_enabled: bool,
    pub peer_score_block_inv: i64,
    /// Rank-weighted awards. Being FIRST to announce a block is the signal the
    /// relay is built to win; a flat per-delivery credit cannot see it, because
    /// every connected peer eventually delivers every block. Defaults mirror
    /// the offline scorecard (scripts/p2p/summarize_peer_scorecard.py), which
    /// has always scored this way while the binary did not.
    pub peer_score_block_first: i64,
    pub peer_score_block_second: i64,
    pub peer_score_block_third: i64,
    /// Half-life for score decay. Without decay the score is a lifetime counter
    /// and ranking degenerates into connection age.
    pub peer_score_half_life: Duration,
    pub peer_score_block_received: i64,
    pub peer_score_relay_forwarded: i64,
    pub peer_score_error: i64,
    pub tx_cache_enabled: bool,
    pub tx_cache_max_entries: usize,
    pub tx_cache_max_bytes: usize,
    pub tx_cache_max_tx_bytes: usize,
    pub tx_feed_addr: Option<SocketAddr>,
    pub tx_request_limit_per_inv: usize,
    pub inventory_limits: InventoryLimits,
    pub event_log: Option<PathBuf>,
    /// Passive inclusion observation stream; off unless SOVRIGHT_P2P_OBSERVATION_LOG is set.
    pub observation: Option<crate::observation::ObservationConfig>,
    /// Optional Prometheus textfile for the relay bridge's metrics.
    pub metrics_textfile: Option<PathBuf>,
    pub relay_peers: Vec<SocketAddr>,
    pub relay_bind_addr: SocketAddr,
    pub relay_auth_key: Option<[u8; 32]>,
    pub relay_data_shards: usize,
    pub relay_parity_shards: usize,
    /// Emit adaptive (version-3) FEC chunks sized per block on the relay send
    /// path. Read from `SOVRIGHT_P2P_RELAY_ADAPTIVE_FEC` (default false). The
    /// receive path always decodes both v2 and v3, so this is safe to roll out
    /// across a mixed-version fleet.
    pub relay_adaptive_fec: bool,
    pub relay_send_burst_packets: usize,
    pub relay_send_burst_delay_micros: u64,
    pub relay_compact_from_tx_cache: bool,
    /// Send a compact *skeleton* (header + nonce + all-non-coinbase short_ids +
    /// coinbase) first and redundantly ahead of the full compact block, so a
    /// receiver that already holds the txs reconstructs before the FEC'd bodies
    /// arrive. Read from `SOVRIGHT_P2P_RELAY_SKELETON_FIRST` (default false).
    /// Only meaningful with `relay_compact_from_tx_cache`; a no-op otherwise.
    pub relay_skeleton_first: bool,
    pub relay_raw_fallback_with_tx_cache: bool,
    /// Emergency bypass, off by default: forward a body the transaction reader
    /// cannot read as raw segments, without the Merkle and duplicate checks. Every
    /// other refusal stands.
    pub relay_forward_unreadable_blocks: bool,
    /// How many different unreadable bodies one header can send under the bypass.
    /// An entry ends after `relay_forward_dedup_window`, or at once if its send
    /// failed or was cancelled. Honest copies are identical and use one place.
    pub relay_unreadable_bodies_per_header: usize,
    pub relay_raw_segment_send_rounds: usize,
    pub relay_raw_segment_round_delay_millis: u64,
    /// How raw blocks go out. `legacy` unless asked for: the others are #130 PR B research.
    pub relay_raw_wire: crate::relay_bridge::RawWire,
    /// Bodies one header can send in the forward dedup window, when the record is per
    /// body. A research value, and anyone holding that header can use it up.
    pub relay_bodies_per_header: usize,
    /// First-seen-wins window for the relay-bridge forward path. If the same
    /// block hash is offered to `forward_block` twice inside this window,
    /// the second call returns `ForwardMode::Deduplicated` without re-encoding
    /// or re-broadcasting. Default 30 seconds.
    pub relay_forward_dedup_window: Duration,
    /// Maximum bounded LRU size for the forward dedup ring. Default 64.
    pub relay_forward_dedup_capacity: usize,
    pub submitblock_rpc: Option<SubmitBlockRpcConfig>,
    /// Lowest peer version a forwarding session admits, when an operator sets
    /// one below the advertised version. Read from
    /// `SOVRIGHT_P2P_FORWARDING_MIN_PEER_VERSION` (default unset: the floor is
    /// the advertised version). Meant for the window before a network upgrade
    /// activates, so the ingress can advertise the new version while still
    /// hearing peers that have not upgraded yet; remove it at activation.
    pub forwarding_min_peer_version: Option<i32>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let network = match env::var("SOVRIGHT_P2P_NETWORK").as_deref() {
            Err(env::VarError::NotPresent) | Ok("mainnet") => Network::Mainnet,
            Ok("testnet") => Network::Testnet,
            _ => {
                return Err(IngressError::Config(
                    "SOVRIGHT_P2P_NETWORK must be mainnet or testnet".to_string(),
                ));
            }
        };
        // No implicit testnet discovery: operators must explicitly choose its peers/seeds.
        let seeds = env_csv("SOVRIGHT_P2P_DNS_SEEDS").unwrap_or_else(|| {
            if network == Network::Mainnet {
                default_seeds()
            } else {
                Vec::new()
            }
        });
        let peers = env_socket_csv("SOVRIGHT_P2P_PEERS")?;
        let max_peers = env_usize("SOVRIGHT_P2P_MAX_PEERS", 8)?;
        let connect_timeout = Duration::from_secs(env_u64("SOVRIGHT_P2P_CONNECT_TIMEOUT_SECS", 5)?);
        let peer_runtime = Duration::from_secs(env_u64("SOVRIGHT_P2P_PEER_RUNTIME_SECS", 0)?);
        let crawler_enabled = env_bool("SOVRIGHT_P2P_CRAWLER_ENABLED", false)?;
        let crawler_max_known_peers = env_usize("SOVRIGHT_P2P_CRAWLER_MAX_KNOWN_PEERS", 5_000)?;
        let crawler_max_addr_per_message =
            env_usize("SOVRIGHT_P2P_CRAWLER_MAX_ADDR_PER_MESSAGE", 1_000)?;
        let crawler_drain_interval =
            Duration::from_secs(env_u64("SOVRIGHT_P2P_CRAWLER_DRAIN_INTERVAL_SECS", 5)?);
        let rotation_enabled = env_bool("SOVRIGHT_P2P_ROTATION_ENABLED", false)?;
        let rotation_cooldown =
            Duration::from_secs(env_u64("SOVRIGHT_P2P_ROTATION_COOLDOWN_SECS", 30)?);
        let rotation_failure_cooldown =
            Duration::from_secs(env_u64("SOVRIGHT_P2P_ROTATION_FAILURE_COOLDOWN_SECS", 120)?);
        let accept_nonstandard_ports = env_bool("SOVRIGHT_P2P_ACCEPT_NONSTANDARD_PORTS", false)?;
        let excluded_peer_ips = env_ip_csv("SOVRIGHT_P2P_EXCLUDED_PEER_IPS")?;
        let peer_scoring_enabled = env_bool("SOVRIGHT_P2P_PEER_SCORING_ENABLED", false)?;
        let peer_score_block_inv = env_i64("SOVRIGHT_P2P_PEER_SCORE_BLOCK_INV", 5)?;
        let peer_score_block_first = env_i64("SOVRIGHT_P2P_PEER_SCORE_BLOCK_FIRST", 100)?;
        let peer_score_block_second = env_i64("SOVRIGHT_P2P_PEER_SCORE_BLOCK_SECOND", 50)?;
        let peer_score_block_third = env_i64("SOVRIGHT_P2P_PEER_SCORE_BLOCK_THIRD", 25)?;
        let peer_score_half_life =
            Duration::from_secs(env_u64("SOVRIGHT_P2P_PEER_SCORE_HALF_LIFE_SECS", 3600)?);
        let peer_score_block_received = env_i64("SOVRIGHT_P2P_PEER_SCORE_BLOCK_RECEIVED", 25)?;
        let peer_score_relay_forwarded = env_i64("SOVRIGHT_P2P_PEER_SCORE_FORGE_FORWARDED", 10)?;
        let peer_score_error = env_i64("SOVRIGHT_P2P_PEER_SCORE_ERROR", -50)?;
        let tx_cache_enabled = env_bool("SOVRIGHT_P2P_TX_CACHE_ENABLED", false)?;
        let tx_cache_max_entries = env_usize("SOVRIGHT_P2P_TX_CACHE_MAX_ENTRIES", 200_000)?;
        let tx_cache_max_bytes = env_usize("SOVRIGHT_P2P_TX_CACHE_MAX_BYTES", 536_870_912)?;
        let tx_cache_max_tx_bytes = env_usize("SOVRIGHT_P2P_TX_CACHE_MAX_TX_BYTES", 2_097_152)?;
        let tx_feed_addr = env_optional_socket("SOVRIGHT_P2P_TX_FEED_ADDR")?;
        let tx_request_limit_per_inv = env_usize("SOVRIGHT_P2P_TX_REQUEST_LIMIT_PER_INV", 256)?;
        let defaults = InventoryLimits::default();
        let inventory_limits = InventoryLimits {
            blocks: env_usize("SOVRIGHT_P2P_MAX_PENDING_BLOCKS", defaults.blocks)?,
            transactions: env_usize("SOVRIGHT_P2P_MAX_PENDING_TXS", defaults.transactions)?,
            recent_entries: env_usize(
                "SOVRIGHT_P2P_RECENT_INVENTORY_ENTRIES",
                defaults.recent_entries,
            )?,
            timeout: Duration::from_secs(env_u64(
                "SOVRIGHT_P2P_REQUEST_TIMEOUT_SECS",
                defaults.timeout.as_secs(),
            )?),
        };
        if inventory_limits.timeout.is_zero()
            || inventory_limits.timeout > Duration::from_secs(3600)
        {
            return Err(IngressError::Config(
                "SOVRIGHT_P2P_REQUEST_TIMEOUT_SECS must be between 1 and 3600".to_string(),
            ));
        }
        let event_log = env::var("SOVRIGHT_P2P_EVENT_LOG").ok().map(PathBuf::from);
        if network == Network::Testnet
            && event_log.as_ref().is_none_or(|p| p.as_os_str().is_empty())
        {
            return Err(IngressError::Config("testnet requires an explicit SOVRIGHT_P2P_EVENT_LOG isolated from mainnet collectors".to_string()));
        }
        let metrics_textfile = env::var("SOVRIGHT_P2P_METRICS_TEXTFILE")
            .ok()
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
        let relay_peers = env_socket_csv("SOVRIGHT_P2P_RELAY_PEERS")?;
        let relay_bind_addr = env::var("SOVRIGHT_P2P_RELAY_BIND_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:0".to_string())
            .parse()
            .map_err(|e| {
                IngressError::Config(format!("invalid SOVRIGHT_P2P_RELAY_BIND_ADDR: {e}"))
            })?;
        let relay_auth_key = match env::var("SOVRIGHT_P2P_RELAY_AUTH_KEY_HEX") {
            Ok(value) => Some(parse_auth_key(&value)?),
            Err(_) => None,
        };
        let relay_data_shards = env_usize("SOVRIGHT_P2P_RELAY_DATA_SHARDS", 10)?;
        let relay_parity_shards = env_usize("SOVRIGHT_P2P_RELAY_PARITY_SHARDS", 3)?;
        let relay_adaptive_fec = env_bool("SOVRIGHT_P2P_RELAY_ADAPTIVE_FEC", false)?;
        let relay_send_burst_packets = env_usize("SOVRIGHT_P2P_RELAY_SEND_BURST_PACKETS", 0)?;
        let relay_send_burst_delay_micros =
            env_u64("SOVRIGHT_P2P_RELAY_SEND_BURST_DELAY_MICROS", 0)?;
        let relay_compact_from_tx_cache =
            env_bool("SOVRIGHT_P2P_RELAY_COMPACT_FROM_TX_CACHE", false)?;
        let relay_skeleton_first = env_bool("SOVRIGHT_P2P_RELAY_SKELETON_FIRST", false)?;
        let relay_raw_fallback_with_tx_cache =
            env_bool("SOVRIGHT_P2P_RELAY_RAW_FALLBACK_WITH_TX_CACHE", false)?;
        let relay_forward_unreadable_blocks =
            env_bool("SOVRIGHT_P2P_RELAY_FORWARD_UNREADABLE_BLOCKS", false)?;
        let relay_unreadable_bodies_per_header = env_usize(
            "SOVRIGHT_P2P_RELAY_UNREADABLE_BODIES_PER_HEADER",
            DEFAULT_UNREADABLE_BODIES_PER_HEADER,
        )?;
        if relay_unreadable_bodies_per_header == 0 {
            return Err(IngressError::Config(
                "SOVRIGHT_P2P_RELAY_UNREADABLE_BODIES_PER_HEADER must be at least 1".to_string(),
            ));
        }
        let relay_raw_segment_send_rounds =
            env_usize("SOVRIGHT_P2P_RELAY_RAW_SEGMENT_SEND_ROUNDS", 1)?;
        if relay_raw_segment_send_rounds == 0 {
            return Err(IngressError::Config(
                "SOVRIGHT_P2P_RELAY_RAW_SEGMENT_SEND_ROUNDS must be at least 1".to_string(),
            ));
        }
        let relay_raw_segment_round_delay_millis =
            env_u64("SOVRIGHT_P2P_RELAY_RAW_SEGMENT_ROUND_DELAY_MILLIS", 0)?;
        let relay_raw_wire = match std::env::var("SOVRIGHT_P2P_RELAY_RAW_WIRE").as_deref() {
            Err(_) | Ok("legacy") => crate::relay_bridge::RawWire::Legacy,
            Ok("dual") => crate::relay_bridge::RawWire::Dual,
            Ok("bound") => crate::relay_bridge::RawWire::Bound,
            Ok(other) => {
                return Err(IngressError::Config(format!(
                    "SOVRIGHT_P2P_RELAY_RAW_WIRE must be legacy, dual or bound, not {other}"
                )));
            }
        };
        if relay_raw_wire != crate::relay_bridge::RawWire::Legacy
            && let Some(reason) = sovright_relay::bound_raw_refused()
        {
            return Err(IngressError::Config(format!(
                "SOVRIGHT_P2P_RELAY_RAW_WIRE is not legacy: {reason}"
            )));
        }
        let relay_bodies_per_header = env_usize("SOVRIGHT_P2P_RELAY_BODIES_PER_HEADER", 4)?;
        if relay_bodies_per_header == 0 {
            return Err(IngressError::Config(
                "SOVRIGHT_P2P_RELAY_BODIES_PER_HEADER must be at least 1".to_string(),
            ));
        }
        let relay_forward_dedup_window =
            Duration::from_secs(env_u64("SOVRIGHT_P2P_RELAY_FORWARD_DEDUP_WINDOW_SECS", 30)?);
        let relay_forward_dedup_capacity =
            env_usize("SOVRIGHT_P2P_RELAY_FORWARD_DEDUP_CAPACITY", 64)?;
        let submitblock_rpc = submitblock_rpc_from_env()?;
        let forwarding_min_peer_version = forwarding_min_peer_version_from_env(network)?;

        if network == Network::Testnet
            && (!relay_peers.is_empty()
                || tx_feed_addr.is_some()
                || submitblock_rpc.is_some()
                || metrics_textfile.is_some())
        {
            return Err(IngressError::Config("testnet is observation-only: relay peers, tx feed, submitblock RPC and the metrics textfile are forbidden".to_string()));
        }
        if seeds.is_empty() && peers.is_empty() {
            return Err(IngressError::Config(
                "configure at least one DNS seed or peer".to_string(),
            ));
        }

        Ok(Self {
            network,
            seeds,
            peers,
            max_peers,
            connect_timeout,
            peer_runtime,
            crawler_enabled,
            crawler_max_known_peers,
            crawler_max_addr_per_message,
            crawler_drain_interval,
            rotation_enabled,
            rotation_cooldown,
            rotation_failure_cooldown,
            accept_nonstandard_ports,
            excluded_peer_ips,
            peer_scoring_enabled,
            peer_score_block_inv,
            peer_score_block_first,
            peer_score_block_second,
            peer_score_block_third,
            peer_score_half_life,
            peer_score_block_received,
            peer_score_relay_forwarded,
            peer_score_error,
            tx_cache_enabled,
            tx_cache_max_entries,
            tx_cache_max_bytes,
            tx_cache_max_tx_bytes,
            tx_feed_addr,
            tx_request_limit_per_inv,
            inventory_limits,
            event_log,
            observation: observation_from_env(network, tx_cache_enabled || tx_feed_addr.is_some())?,
            metrics_textfile,
            relay_peers,
            relay_bind_addr,
            relay_auth_key,
            relay_data_shards,
            relay_parity_shards,
            relay_adaptive_fec,
            relay_send_burst_packets,
            relay_send_burst_delay_micros,
            relay_compact_from_tx_cache,
            relay_skeleton_first,
            relay_raw_fallback_with_tx_cache,
            relay_forward_unreadable_blocks,
            relay_unreadable_bodies_per_header,
            relay_raw_segment_send_rounds,
            relay_raw_wire,
            relay_bodies_per_header,
            relay_raw_segment_round_delay_millis,
            relay_forward_dedup_window,
            relay_forward_dedup_capacity,
            submitblock_rpc,
            forwarding_min_peer_version,
        })
    }
}

fn submitblock_rpc_from_env() -> Result<Option<SubmitBlockRpcConfig>> {
    let Some(bind_addr) = env_optional_socket("SOVRIGHT_P2P_SUBMITBLOCK_RPC_BIND_ADDR")? else {
        return Ok(None);
    };
    if !bind_addr.ip().is_loopback() {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_SUBMITBLOCK_RPC_BIND_ADDR must be loopback; put an authenticated TLS proxy in front for remote pool access"
                .to_string(),
        ));
    }

    let zebra_url = env::var("SOVRIGHT_P2P_SUBMITBLOCK_ZEBRA_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8232".to_string());
    if !is_loopback_http_url(&zebra_url) {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_SUBMITBLOCK_ZEBRA_URL must use http:// with a loopback host".to_string(),
        ));
    }

    let max_block_bytes = env_usize(
        "SOVRIGHT_P2P_SUBMITBLOCK_MAX_BLOCK_BYTES",
        DEFAULT_SUBMITBLOCK_MAX_BLOCK_BYTES,
    )?;
    if max_block_bytes < sovright_relay::ZCASH_FULL_HEADER_SIZE {
        return Err(IngressError::Config(format!(
            "SOVRIGHT_P2P_SUBMITBLOCK_MAX_BLOCK_BYTES must be at least {}",
            sovright_relay::ZCASH_FULL_HEADER_SIZE
        )));
    }
    let max_requests_per_minute = env_usize("SOVRIGHT_P2P_SUBMITBLOCK_MAX_REQUESTS_PER_MINUTE", 4)?;
    if max_requests_per_minute == 0 || max_requests_per_minute > 120 {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_SUBMITBLOCK_MAX_REQUESTS_PER_MINUTE must be between 1 and 120"
                .to_string(),
        ));
    }
    let relay_timeout_millis = env_u64("SOVRIGHT_P2P_SUBMITBLOCK_RELAY_TIMEOUT_MILLIS", 1_000)?;
    if relay_timeout_millis == 0 || relay_timeout_millis > 10_000 {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_SUBMITBLOCK_RELAY_TIMEOUT_MILLIS must be between 1 and 10000".to_string(),
        ));
    }

    Ok(Some(SubmitBlockRpcConfig {
        bind_addr,
        zebra_url,
        max_block_bytes,
        max_requests_per_minute,
        relay_timeout: Duration::from_millis(relay_timeout_millis),
    }))
}

fn is_loopback_http_url(value: &str) -> bool {
    // Case-insensitive: the scheme and `localhost` are case-insensitive per URL
    // rules, so `http://Localhost` is as valid a loopback as `http://localhost`.
    // IP literals are unaffected by lowercasing. This stays fail-closed for
    // spoofs like `localhost.evil.com` or `evil.com@127.0.0.1` (still rejected).
    let value = value.to_ascii_lowercase();
    let Some(authority_and_path) = value.strip_prefix("http://") else {
        return false;
    };
    let authority = authority_and_path.split('/').next().unwrap_or_default();
    authority == "localhost"
        || authority.starts_with("localhost:")
        || authority == "127.0.0.1"
        || authority.starts_with("127.0.0.1:")
        || authority == "[::1]"
        || authority.starts_with("[::1]:")
}

/// Optional Zakura native block source (`zakura-native` feature).
///
/// Off unless `SOVRIGHT_P2P_ZAKURA_ENABLED` is set, and mainnet only. The source
/// dials the configured native peers, but discovery may dial others and any peer
/// may connect to it. It hands their blocks to the same relay bridge as the legacy
/// peers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(feature = "zakura-native"), allow(dead_code))]
pub struct ZakuraNativeConfig {
    /// Native peers to dial, as `node_id@ip:port`.
    pub bootstrap_peers: Vec<String>,
    /// UDP address the native endpoint binds.
    pub listen_addr: SocketAddr,
    /// Directory for the native node key. It has no default: a default such as
    /// `~/.zakura` could share a real node's identity.
    pub identity_dir: PathBuf,
    /// Advertisements waiting for a fetch; further ones are dropped.
    pub advert_queue: usize,
    /// Body requests running at once.
    pub max_concurrent_fetches: usize,
    /// Time allowed for one body request.
    pub fetch_timeout: Duration,
}

/// Reads the Zakura native source settings: `None` unless the source is enabled.
///
/// Enabling it is an error in a build without the feature and on any `network`
/// but mainnet. Each bootstrap peer must be one `zakura-network` can read: it
/// skips an entry it cannot read with only a warning.
pub fn zakura_native_from_env(network: Network) -> Result<Option<ZakuraNativeConfig>> {
    if !env_bool("SOVRIGHT_P2P_ZAKURA_ENABLED", false)? {
        return Ok(None);
    }
    if !cfg!(feature = "zakura-native") {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_ZAKURA_ENABLED is set, but this build lacks the zakura-native feature"
                .to_string(),
        ));
    }
    if network != Network::Mainnet {
        return Err(IngressError::Config(format!(
            "SOVRIGHT_P2P_ZAKURA_ENABLED is mainnet only; SOVRIGHT_P2P_NETWORK is {}",
            network.name()
        )));
    }

    let bootstrap_peers: Vec<String> = env::var("SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|peer| !peer.is_empty())
        .map(str::to_string)
        .collect();
    if bootstrap_peers.is_empty() {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS must list node_id@ip:port peers".to_string(),
        ));
    }
    for peer in &bootstrap_peers {
        check_zakura_bootstrap_peer(peer).map_err(|error| {
            IngressError::Config(format!(
                "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS entry {peer:?} is not node_id@ip:port: {error}"
            ))
        })?;
    }
    let identity_dir = env::var("SOVRIGHT_P2P_ZAKURA_IDENTITY_DIR")
        .ok()
        .map(|dir| dir.trim().to_string())
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            IngressError::Config(
                "SOVRIGHT_P2P_ZAKURA_IDENTITY_DIR must name the native node key directory"
                    .to_string(),
            )
        })?;
    let listen_addr = env_optional_socket("SOVRIGHT_P2P_ZAKURA_LISTEN_ADDR")?
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));

    let advert_queue = env_usize("SOVRIGHT_P2P_ZAKURA_ADVERT_QUEUE", 64)?;
    if !(1..=4096).contains(&advert_queue) {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_ZAKURA_ADVERT_QUEUE must be between 1 and 4096".to_string(),
        ));
    }
    let max_concurrent_fetches = env_usize("SOVRIGHT_P2P_ZAKURA_MAX_CONCURRENT_FETCHES", 4)?;
    if !(1..=32).contains(&max_concurrent_fetches) {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_ZAKURA_MAX_CONCURRENT_FETCHES must be between 1 and 32".to_string(),
        ));
    }
    // Longer than the Zakura request client's own 30 s timeout.
    let fetch_timeout_secs = env_u64("SOVRIGHT_P2P_ZAKURA_FETCH_TIMEOUT_SECS", 40)?;
    if !(1..=120).contains(&fetch_timeout_secs) {
        return Err(IngressError::Config(
            "SOVRIGHT_P2P_ZAKURA_FETCH_TIMEOUT_SECS must be between 1 and 120".to_string(),
        ));
    }

    Ok(Some(ZakuraNativeConfig {
        bootstrap_peers,
        listen_addr,
        identity_dir,
        advert_queue,
        max_concurrent_fetches,
        fetch_timeout: Duration::from_secs(fetch_timeout_secs),
    }))
}

#[cfg(feature = "zakura-native")]
fn check_zakura_bootstrap_peer(peer: &str) -> std::result::Result<(), String> {
    sovright_zakura_native::native::check_bootstrap_peer(peer).map_err(|error| error.to_string())
}

/// Never reached: without the feature, enabling the source fails first.
#[cfg(not(feature = "zakura-native"))]
fn check_zakura_bootstrap_peer(_peer: &str) -> std::result::Result<(), String> {
    Ok(())
}

pub fn default_seeds() -> Vec<String> {
    vec![
        "dnsseed.z.cash".to_string(),
        "dnsseed.str4d.xyz".to_string(),
        "mainnet.seeder.zfnd.org".to_string(),
        "mainnet.is.yolo.money".to_string(),
    ]
}

impl Config {
    /// The version floor for sessions that forward into the relay or tx feed.
    pub fn forwarding_min_peer_version(&self) -> i32 {
        self.forwarding_min_peer_version
            .unwrap_or_else(|| self.network.protocol_version())
    }
}

fn forwarding_min_peer_version_from_env(network: Network) -> Result<Option<i32>> {
    const NAME: &str = "SOVRIGHT_P2P_FORWARDING_MIN_PEER_VERSION";
    let value = match env::var(NAME) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let version: i32 = value
        .trim()
        .parse()
        .map_err(|e| IngressError::Config(format!("invalid {NAME}: {e}")))?;
    let advertised = network.protocol_version();
    if !(MIN_ACCEPTABLE_REMOTE_VERSION..=advertised).contains(&version) {
        return Err(IngressError::Config(format!(
            "{NAME} must be between {MIN_ACCEPTABLE_REMOTE_VERSION} and the advertised version {advertised}: {version}"
        )));
    }
    Ok(Some(version))
}

fn env_csv(name: &str) -> Option<Vec<String>> {
    env::var(name).ok().map(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
}

fn env_socket_csv(name: &str) -> Result<Vec<SocketAddr>> {
    let Some(values) = env_csv(name) else {
        return Ok(Vec::new());
    };
    values
        .into_iter()
        .map(|value| {
            value.parse().map_err(|e| {
                IngressError::Config(format!("invalid socket address in {name}: {value}: {e}"))
            })
        })
        .collect()
}

/// Parse a comma-separated list of bare IP addresses.
///
/// Fails closed on a malformed entry rather than skipping it: a typo here would
/// silently leave one of our own nodes dialable, which is the exact failure this
/// setting exists to prevent.
fn env_ip_csv(name: &str) -> Result<HashSet<IpAddr>> {
    let Some(values) = env_csv(name) else {
        return Ok(HashSet::new());
    };
    values
        .into_iter()
        .map(|value| {
            value.parse().map_err(|e| {
                IngressError::Config(format!("invalid IP address in {name}: {value}: {e}"))
            })
        })
        .collect()
}

fn env_optional_socket(name: &str) -> Result<Option<SocketAddr>> {
    let Ok(value) = env::var(name) else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed.parse().map(Some).map_err(|e| {
        IngressError::Config(format!("invalid socket address in {name}: {trimmed}: {e}"))
    })
}

/// `require_tx_payloads` is true when tx fetch (cache or feed) is enabled.
fn observation_from_env(
    network: Network,
    require_tx_payloads: bool,
) -> Result<Option<crate::observation::ObservationConfig>> {
    let Ok(path) = env::var("SOVRIGHT_P2P_OBSERVATION_LOG") else {
        return Ok(None);
    };
    if path.is_empty() {
        return Ok(None);
    }
    let config = crate::observation::ObservationConfig {
        path: path.into(),
        sensor_id: env::var("SOVRIGHT_P2P_OBSERVATION_SENSOR_ID").unwrap_or_default(),
        network,
        queue_capacity: env_usize("SOVRIGHT_P2P_OBSERVATION_QUEUE_CAPACITY", 4096)?,
        max_bytes: env_u64("SOVRIGHT_P2P_OBSERVATION_MAX_BYTES", 64 * 1024 * 1024)?,
        max_files: env_usize("SOVRIGHT_P2P_OBSERVATION_MAX_FILES", 8)?,
        heartbeat_interval: Duration::from_millis(env_u64(
            "SOVRIGHT_P2P_OBSERVATION_HEARTBEAT_MS",
            5000,
        )?),
        payload_stale_after: Duration::from_millis(env_u64(
            "SOVRIGHT_P2P_OBSERVATION_PAYLOAD_STALE_MS",
            crate::observation::DEFAULT_PAYLOAD_STALE_MS,
        )?),
        tx_payload_stale_after: Duration::from_millis(env_u64(
            "SOVRIGHT_P2P_OBSERVATION_TX_PAYLOAD_STALE_MS",
            crate::observation::DEFAULT_TX_PAYLOAD_STALE_MS,
        )?),
        require_tx_payloads,
    };
    config
        .validate()
        .map_err(|e| IngressError::Config(format!("invalid SOVRIGHT_P2P_OBSERVATION_*: {e}")))?;
    Ok(Some(config))
}

fn env_usize(name: &str, default: usize) -> Result<usize> {
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|e| IngressError::Config(format!("invalid {name}: {e}"))),
        Err(_) => Ok(default),
    }
}

fn env_u64(name: &str, default: u64) -> Result<u64> {
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|e| IngressError::Config(format!("invalid {name}: {e}"))),
        Err(_) => Ok(default),
    }
}

fn env_i64(name: &str, default: i64) -> Result<i64> {
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|e| IngressError::Config(format!("invalid {name}: {e}"))),
        Err(_) => Ok(default),
    }
}

fn env_bool(name: &str, default: bool) -> Result<bool> {
    match env::var(name) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(IngressError::Config(format!("invalid {name}: {value}"))),
        },
        Err(_) => Ok(default),
    }
}

fn parse_auth_key(value: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(value.trim(), &mut out)
        .map_err(|e| IngressError::Config(format!("invalid relay auth key hex: {e}")))?;
    Ok(out)
}

pub fn seed_socket(seed: &str, network: Network) -> String {
    if seed.contains(':') {
        seed.to_string()
    } else {
        format!("{seed}:{}", network.default_port())
    }
}

pub fn is_denied_peer_addr(peer: &SocketAddr) -> bool {
    DENIED_PEER_PORTS.contains(&peer.port())
}

pub fn is_accepted_peer_addr(
    peer: &SocketAddr,
    accept_nonstandard_ports: bool,
    network: Network,
) -> bool {
    !is_denied_peer_addr(peer)
        && (accept_nonstandard_ports || peer.port() == network.default_port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl EnvGuard {
        fn set(vars: &[(&'static str, String)]) -> Self {
            let saved = vars
                .iter()
                .map(|(name, _)| (*name, env::var(name).ok()))
                .collect();
            unsafe {
                for (name, value) in vars {
                    env::set_var(name, value);
                }
            }
            Self { saved }
        }

        fn remove(names: &[&'static str]) -> Self {
            let saved = names
                .iter()
                .map(|name| (*name, env::var(name).ok()))
                .collect();
            unsafe {
                for name in names {
                    env::remove_var(name);
                }
            }
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                for (name, value) in &self.saved {
                    match value {
                        Some(value) => env::set_var(name, value),
                        None => env::remove_var(name),
                    }
                }
            }
        }
    }

    #[test]
    fn testnet_requires_explicit_peers_and_disallows_pipeline_outputs() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_NETWORK", "testnet".to_string()),
            ("SOVRIGHT_P2P_DNS_SEEDS", "".to_string()),
            ("SOVRIGHT_P2P_PEERS", "127.0.0.1:18233".to_string()),
        ]);
        assert!(
            Config::from_env().is_err(),
            "testnet requires an explicit event log"
        );
        let _log = EnvGuard::set(&[(
            "SOVRIGHT_P2P_EVENT_LOG",
            "/tmp/nu7-test-events.jsonl".to_string(),
        )]);
        let config = Config::from_env().unwrap();
        assert_eq!(config.network, Network::Testnet);
        assert!(config.seeds.is_empty());
        assert_eq!(
            seed_socket("seed.example", config.network),
            "seed.example:18233"
        );
        for (name, value) in [
            ("SOVRIGHT_P2P_RELAY_PEERS", "127.0.0.1:9000"),
            ("SOVRIGHT_P2P_TX_FEED_ADDR", "127.0.0.1:9001"),
            ("SOVRIGHT_P2P_SUBMITBLOCK_RPC_BIND_ADDR", "127.0.0.1:9002"),
            (
                "SOVRIGHT_P2P_METRICS_TEXTFILE",
                "/tmp/nu7-test-metrics.prom",
            ),
        ] {
            let _output = EnvGuard::set(&[(name, value.to_string())]);
            assert!(
                Config::from_env().is_err(),
                "testnet output {name} must be rejected"
            );
        }
        let _empty = EnvGuard::set(&[("SOVRIGHT_P2P_PEERS", "".to_string())]);
        assert!(Config::from_env().is_err());
    }

    #[test]
    fn public_network_ports_are_distinct() {
        assert!(is_accepted_peer_addr(
            &"127.0.0.1:18233".parse().unwrap(),
            false,
            Network::Testnet
        ));
        assert!(!is_accepted_peer_addr(
            &"127.0.0.1:8233".parse().unwrap(),
            false,
            Network::Testnet
        ));
        assert!(!is_accepted_peer_addr(
            &"127.0.0.1:18233".parse().unwrap(),
            false,
            Network::Mainnet
        ));
    }

    #[test]
    fn invalid_network_is_rejected() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[("SOVRIGHT_P2P_NETWORK", "tesnet".to_string())]);
        assert!(Config::from_env().is_err());
    }

    /// Node ids from `zakura-network`'s default Mainnet bootstrap list, used here
    /// with loopback addresses.
    #[cfg(feature = "zakura-native")]
    const NODE_ID_1: &str = "1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca";
    #[cfg(feature = "zakura-native")]
    const NODE_ID_2: &str = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";

    const ZAKURA_VARS: [&str; 7] = [
        "SOVRIGHT_P2P_ZAKURA_ENABLED",
        "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS",
        "SOVRIGHT_P2P_ZAKURA_IDENTITY_DIR",
        "SOVRIGHT_P2P_ZAKURA_LISTEN_ADDR",
        "SOVRIGHT_P2P_ZAKURA_ADVERT_QUEUE",
        "SOVRIGHT_P2P_ZAKURA_MAX_CONCURRENT_FETCHES",
        "SOVRIGHT_P2P_ZAKURA_FETCH_TIMEOUT_SECS",
    ];

    #[test]
    fn zakura_native_is_off_unless_enabled() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _clear = EnvGuard::remove(&ZAKURA_VARS);
        assert_eq!(zakura_native_from_env(Network::Mainnet).unwrap(), None);
        // Settings alone do not turn it on.
        let _peers = EnvGuard::set(&[(
            "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS",
            "id@127.0.0.1:1".to_string(),
        )]);
        assert_eq!(zakura_native_from_env(Network::Mainnet).unwrap(), None);
        let _off = EnvGuard::set(&[("SOVRIGHT_P2P_ZAKURA_ENABLED", "false".to_string())]);
        assert_eq!(zakura_native_from_env(Network::Mainnet).unwrap(), None);
    }

    #[cfg(not(feature = "zakura-native"))]
    #[test]
    fn enabling_zakura_native_without_the_feature_is_an_error() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _clear = EnvGuard::remove(&ZAKURA_VARS);
        let _on = EnvGuard::set(&[
            ("SOVRIGHT_P2P_ZAKURA_ENABLED", "true".to_string()),
            (
                "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS",
                "id@127.0.0.1:1".to_string(),
            ),
            (
                "SOVRIGHT_P2P_ZAKURA_IDENTITY_DIR",
                "/tmp/zakura-native-test-identity".to_string(),
            ),
        ]);
        assert!(matches!(
            zakura_native_from_env(Network::Mainnet),
            Err(IngressError::Config(_))
        ));
    }

    #[cfg(feature = "zakura-native")]
    #[test]
    fn zakura_native_settings_are_read_and_bounded() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _clear = EnvGuard::remove(&ZAKURA_VARS);
        let _on = EnvGuard::set(&[("SOVRIGHT_P2P_ZAKURA_ENABLED", "true".to_string())]);
        assert!(
            zakura_native_from_env(Network::Mainnet).is_err(),
            "peers are required"
        );
        let _peers = EnvGuard::set(&[(
            "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS",
            format!(" {NODE_ID_1}@127.0.0.1:1 , ,{NODE_ID_2}@127.0.0.1:2 "),
        )]);
        assert!(
            zakura_native_from_env(Network::Mainnet).is_err(),
            "an identity directory is required"
        );
        let _identity = EnvGuard::set(&[(
            "SOVRIGHT_P2P_ZAKURA_IDENTITY_DIR",
            "/tmp/zakura-native-test-identity".to_string(),
        )]);
        assert_eq!(
            zakura_native_from_env(Network::Mainnet).unwrap(),
            Some(ZakuraNativeConfig {
                bootstrap_peers: vec![
                    format!("{NODE_ID_1}@127.0.0.1:1"),
                    format!("{NODE_ID_2}@127.0.0.1:2")
                ],
                listen_addr: "0.0.0.0:0".parse().unwrap(),
                identity_dir: PathBuf::from("/tmp/zakura-native-test-identity"),
                advert_queue: 64,
                max_concurrent_fetches: 4,
                fetch_timeout: Duration::from_secs(40),
            })
        );
        let bad_address = format!("{NODE_ID_1}@not-an-address");
        let second_without_port = format!("{NODE_ID_1}@127.0.0.1:1,{NODE_ID_2}@127.0.0.1");
        for (name, value) in [
            ("SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS", "127.0.0.1:1"),
            ("SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS", "@"),
            ("SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS", "id@127.0.0.1:1"),
            (
                "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS",
                "not-a-node@127.0.0.1:8233",
            ),
            ("SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS", bad_address.as_str()),
            (
                "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS",
                second_without_port.as_str(),
            ),
            ("SOVRIGHT_P2P_ZAKURA_LISTEN_ADDR", "not-an-address"),
            ("SOVRIGHT_P2P_ZAKURA_ADVERT_QUEUE", "0"),
            ("SOVRIGHT_P2P_ZAKURA_ADVERT_QUEUE", "4097"),
            ("SOVRIGHT_P2P_ZAKURA_MAX_CONCURRENT_FETCHES", "0"),
            ("SOVRIGHT_P2P_ZAKURA_MAX_CONCURRENT_FETCHES", "33"),
            ("SOVRIGHT_P2P_ZAKURA_FETCH_TIMEOUT_SECS", "0"),
            ("SOVRIGHT_P2P_ZAKURA_FETCH_TIMEOUT_SECS", "121"),
        ] {
            let _bad = EnvGuard::set(&[(name, value.to_string())]);
            assert!(
                zakura_native_from_env(Network::Mainnet).is_err(),
                "{name}={value} must be rejected"
            );
        }
    }

    /// Review finding 9: enabling the source on testnet is refused with a reason,
    /// whatever the relay settings, before anything starts.
    #[cfg(feature = "zakura-native")]
    #[test]
    fn zakura_native_is_mainnet_only() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _clear = EnvGuard::remove(&ZAKURA_VARS);
        let _on = EnvGuard::set(&[
            ("SOVRIGHT_P2P_ZAKURA_ENABLED", "true".to_string()),
            (
                "SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS",
                format!("{NODE_ID_1}@127.0.0.1:1"),
            ),
            (
                "SOVRIGHT_P2P_ZAKURA_IDENTITY_DIR",
                "/tmp/zakura-native-test-identity".to_string(),
            ),
        ]);
        assert!(zakura_native_from_env(Network::Mainnet).unwrap().is_some());
        match zakura_native_from_env(Network::Testnet) {
            Err(IngressError::Config(message)) => assert!(message.contains("mainnet only")),
            other => panic!("expected a mainnet-only error, got {other:?}"),
        }
    }

    #[test]
    fn observation_requires_identity_and_positive_bounds_when_enabled() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            (
                "SOVRIGHT_P2P_OBSERVATION_LOG",
                "/tmp/observation-config-test".to_string(),
            ),
            ("SOVRIGHT_P2P_OBSERVATION_SENSOR_ID", "".to_string()),
            (
                "SOVRIGHT_P2P_OBSERVATION_TX_PAYLOAD_STALE_MS",
                "1800000".to_string(),
            ),
            ("SOVRIGHT_P2P_TX_CACHE_ENABLED", "false".to_string()),
            (
                "SOVRIGHT_P2P_OBSERVATION_QUEUE_CAPACITY",
                "4096".to_string(),
            ),
            (
                "SOVRIGHT_P2P_OBSERVATION_PAYLOAD_STALE_MS",
                "600000".to_string(),
            ),
        ]);
        assert!(Config::from_env().is_err(), "blank sensor id");
        unsafe {
            env::set_var("SOVRIGHT_P2P_OBSERVATION_SENSOR_ID", "ingress-region-1");
        }
        let observation = Config::from_env().unwrap().observation.unwrap();
        assert_eq!(observation.network, Network::Mainnet);
        assert_eq!(observation.payload_stale_after, Duration::from_secs(600));
        unsafe {
            env::set_var("SOVRIGHT_P2P_OBSERVATION_QUEUE_CAPACITY", "0");
        }
        assert!(Config::from_env().is_err(), "zero queue");
        unsafe {
            env::set_var("SOVRIGHT_P2P_OBSERVATION_QUEUE_CAPACITY", "4096");
            env::set_var("SOVRIGHT_P2P_OBSERVATION_PAYLOAD_STALE_MS", "0");
        }
        assert!(Config::from_env().is_err(), "zero stale window");
        unsafe {
            env::set_var("SOVRIGHT_P2P_OBSERVATION_PAYLOAD_STALE_MS", "600000");
            env::set_var("SOVRIGHT_P2P_OBSERVATION_TX_PAYLOAD_STALE_MS", "0");
        }
        assert!(Config::from_env().is_err(), "zero tx stale window");
        unsafe {
            env::set_var("SOVRIGHT_P2P_OBSERVATION_TX_PAYLOAD_STALE_MS", "900000");
            env::set_var("SOVRIGHT_P2P_TX_CACHE_ENABLED", "true");
        }
        let observation = Config::from_env().unwrap().observation.unwrap();
        assert_eq!(observation.tx_payload_stale_after, Duration::from_secs(900));
        assert!(
            observation.require_tx_payloads,
            "tx fetch on requires tx payloads"
        );
        unsafe {
            env::set_var("SOVRIGHT_P2P_TX_CACHE_ENABLED", "false");
        }
        assert!(
            !Config::from_env()
                .unwrap()
                .observation
                .unwrap()
                .require_tx_payloads
        );
        unsafe {
            env::set_var("SOVRIGHT_P2P_OBSERVATION_LOG", "");
        }
        assert!(
            Config::from_env().unwrap().observation.is_none(),
            "empty path disables"
        );
        // Restored from e337adc: observation bounds are not read when it is off.
        unsafe {
            env::remove_var("SOVRIGHT_P2P_OBSERVATION_LOG");
            env::set_var("SOVRIGHT_P2P_OBSERVATION_QUEUE_CAPACITY", "broken");
        }
        assert!(Config::from_env().unwrap().observation.is_none());
    }

    #[test]
    fn seed_socket_adds_default_port() {
        assert_eq!(
            seed_socket("dnsseed.z.cash", Network::Mainnet),
            "dnsseed.z.cash:8233"
        );
        assert_eq!(
            seed_socket("127.0.0.1:8233", Network::Mainnet),
            "127.0.0.1:8233"
        );
    }

    #[test]
    fn parses_per_peer_inventory_limits() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_MAX_PENDING_BLOCKS", "3".to_string()),
            ("SOVRIGHT_P2P_MAX_PENDING_TXS", "7".to_string()),
            ("SOVRIGHT_P2P_RECENT_INVENTORY_ENTRIES", "11".to_string()),
            ("SOVRIGHT_P2P_REQUEST_TIMEOUT_SECS", "13".to_string()),
        ]);
        let limits = Config::from_env().unwrap().inventory_limits;
        assert_eq!(limits.blocks, 3);
        assert_eq!(limits.transactions, 7);
        assert_eq!(limits.recent_entries, 11);
        assert_eq!(limits.timeout, Duration::from_secs(13));
    }

    #[test]
    fn rejects_invalid_inventory_request_timeouts() {
        let _lock = ENV_LOCK.lock().unwrap();
        for timeout in ["0", "3601", "18446744073709551615"] {
            let _guard = EnvGuard::set(&[
                ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
                ("SOVRIGHT_P2P_REQUEST_TIMEOUT_SECS", timeout.to_string()),
            ]);
            assert!(
                Config::from_env()
                    .unwrap_err()
                    .to_string()
                    .contains("SOVRIGHT_P2P_REQUEST_TIMEOUT_SECS")
            );
        }
    }

    #[test]
    fn parses_auth_key() {
        let key = parse_auth_key(&"42".repeat(32)).unwrap();
        assert_eq!(key, [0x42; 32]);
    }

    #[test]
    fn identifies_known_zcash_fork_ports() {
        assert!(is_denied_peer_addr(&"127.0.0.1:16125".parse().unwrap()));
        assert!(is_denied_peer_addr(&"127.0.0.1:26125".parse().unwrap()));
        assert!(!is_denied_peer_addr(&"127.0.0.1:8233".parse().unwrap()));
    }

    #[test]
    fn accepts_standard_port_by_default() {
        assert!(is_accepted_peer_addr(
            &"127.0.0.1:8233".parse().unwrap(),
            false,
            Network::Mainnet
        ));
        assert!(!is_accepted_peer_addr(
            &"127.0.0.1:34567".parse().unwrap(),
            false,
            Network::Mainnet
        ));
        assert!(is_accepted_peer_addr(
            &"127.0.0.1:34567".parse().unwrap(),
            true,
            Network::Mainnet
        ));
        assert!(!is_accepted_peer_addr(
            &"127.0.0.1:16125".parse().unwrap(),
            true,
            Network::Mainnet
        ));
    }

    #[test]
    fn parses_optional_socket_env() {
        let key = format!(
            "SOVRIGHT_P2P_TEST_TX_FEED_ADDR_{}_{}",
            std::process::id(),
            19091
        );
        unsafe {
            std::env::set_var(&key, "127.0.0.1:19091");
        }

        assert_eq!(
            env_optional_socket(&key).unwrap(),
            Some("127.0.0.1:19091".parse().unwrap())
        );

        unsafe {
            std::env::remove_var(&key);
        }
    }

    #[test]
    fn submitblock_rpc_defaults_off() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_SUBMITBLOCK_RPC_BIND_ADDR", "".to_string()),
        ]);

        let config = Config::from_env().unwrap();

        assert_eq!(config.submitblock_rpc, None);
    }

    #[test]
    fn parses_loopback_submitblock_rpc() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            (
                "SOVRIGHT_P2P_SUBMITBLOCK_RPC_BIND_ADDR",
                "127.0.0.1:8234".to_string(),
            ),
            (
                "SOVRIGHT_P2P_SUBMITBLOCK_ZEBRA_URL",
                "http://127.0.0.1:8232".to_string(),
            ),
            (
                "SOVRIGHT_P2P_SUBMITBLOCK_MAX_BLOCK_BYTES",
                "2097152".to_string(),
            ),
        ]);

        let config = Config::from_env().unwrap();

        assert_eq!(
            config.submitblock_rpc,
            Some(SubmitBlockRpcConfig {
                bind_addr: "127.0.0.1:8234".parse().unwrap(),
                zebra_url: "http://127.0.0.1:8232".to_string(),
                max_block_bytes: 2_097_152,
                max_requests_per_minute: 4,
                relay_timeout: Duration::from_secs(1),
            })
        );
    }

    #[test]
    fn rejects_non_loopback_submitblock_rpc_listener() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            (
                "SOVRIGHT_P2P_SUBMITBLOCK_RPC_BIND_ADDR",
                "0.0.0.0:8234".to_string(),
            ),
        ]);

        let error = Config::from_env().unwrap_err();

        assert!(error.to_string().contains("must be loopback"), "{error}");
    }

    #[test]
    fn rejects_non_loopback_submitblock_zebra_url() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            (
                "SOVRIGHT_P2P_SUBMITBLOCK_RPC_BIND_ADDR",
                "127.0.0.1:8234".to_string(),
            ),
            (
                "SOVRIGHT_P2P_SUBMITBLOCK_ZEBRA_URL",
                "http://10.0.0.2:8232".to_string(),
            ),
        ]);

        let error = Config::from_env().unwrap_err();

        assert!(error.to_string().contains("loopback host"), "{error}");
    }

    #[test]
    fn recognizes_only_explicit_loopback_http_urls() {
        assert!(is_loopback_http_url("http://127.0.0.1:8232"));
        assert!(is_loopback_http_url("http://localhost:8232/"));
        assert!(is_loopback_http_url("http://[::1]:8232"));
        // Scheme and `localhost` are case-insensitive.
        assert!(is_loopback_http_url("http://Localhost:8232"));
        assert!(is_loopback_http_url("HTTP://127.0.0.1:8232"));
        assert!(!is_loopback_http_url("https://127.0.0.1:8232"));
        assert!(!is_loopback_http_url("http://127.0.0.1.example:8232"));
        assert!(!is_loopback_http_url("http://10.0.0.2:8232"));
        // Spoofs remain fail-closed even after lowercasing.
        assert!(!is_loopback_http_url("http://localhost.evil.com:8232"));
        assert!(!is_loopback_http_url("http://evil.com@127.0.0.1:8232"));
    }

    #[test]
    fn the_bypass_budget_has_a_default_and_can_be_set() {
        let _lock = ENV_LOCK.lock().unwrap();
        let base = [
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_AUTH_KEY_HEX", "42".repeat(32)),
        ];
        {
            let _guard = EnvGuard::set(&base);
            assert_eq!(
                Config::from_env()
                    .unwrap()
                    .relay_unreadable_bodies_per_header,
                DEFAULT_UNREADABLE_BODIES_PER_HEADER
            );
        }
        let with_budget = |value: &str| {
            let mut vars = base.to_vec();
            vars.push((
                "SOVRIGHT_P2P_RELAY_UNREADABLE_BODIES_PER_HEADER",
                value.to_string(),
            ));
            vars
        };
        {
            let _guard = EnvGuard::set(&with_budget("7"));
            assert_eq!(
                Config::from_env()
                    .unwrap()
                    .relay_unreadable_bodies_per_header,
                7
            );
        }
        let _guard = EnvGuard::set(&with_budget("0"));
        assert!(Config::from_env().is_err());
    }

    #[test]
    fn the_emergency_bypass_is_off_unless_set() {
        let _lock = ENV_LOCK.lock().unwrap();
        let base = [
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_AUTH_KEY_HEX", "42".repeat(32)),
        ];
        {
            let _guard = EnvGuard::set(&base);
            assert!(!Config::from_env().unwrap().relay_forward_unreadable_blocks);
        }
        let mut with_bypass = base.to_vec();
        with_bypass.push((
            "SOVRIGHT_P2P_RELAY_FORWARD_UNREADABLE_BLOCKS",
            "true".to_string(),
        ));
        let _guard = EnvGuard::set(&with_bypass);

        assert!(Config::from_env().unwrap().relay_forward_unreadable_blocks);
    }

    #[test]
    fn parses_raw_segment_retransmission_env() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_AUTH_KEY_HEX", "42".repeat(32)),
            (
                "SOVRIGHT_P2P_RELAY_RAW_SEGMENT_SEND_ROUNDS",
                "3".to_string(),
            ),
            (
                "SOVRIGHT_P2P_RELAY_RAW_SEGMENT_ROUND_DELAY_MILLIS",
                "25".to_string(),
            ),
        ]);

        let config = Config::from_env().unwrap();

        assert_eq!(config.relay_raw_segment_send_rounds, 3);
        assert_eq!(config.relay_raw_segment_round_delay_millis, 25);
    }

    #[test]
    fn parses_excluded_peer_ips_env() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            (
                "SOVRIGHT_P2P_EXCLUDED_PEER_IPS",
                " 34.182.139.187 ,34.91.248.94,".to_string(),
            ),
        ]);

        let config = Config::from_env().unwrap();

        assert_eq!(config.excluded_peer_ips.len(), 2);
        assert!(
            config
                .excluded_peer_ips
                .contains(&"34.182.139.187".parse().unwrap())
        );
        assert!(
            config
                .excluded_peer_ips
                .contains(&"34.91.248.94".parse().unwrap())
        );
    }

    #[test]
    fn excluded_peer_ips_defaults_to_empty() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_EXCLUDED_PEER_IPS", "".to_string()),
        ]);

        let config = Config::from_env().unwrap();

        assert!(config.excluded_peer_ips.is_empty());
    }

    #[test]
    fn rejects_malformed_excluded_peer_ip() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            // Fail closed: a typo must not silently leave our own node dialable.
            (
                "SOVRIGHT_P2P_EXCLUDED_PEER_IPS",
                "34.182.139.187:8233".to_string(),
            ),
        ]);

        assert!(Config::from_env().is_err());
    }

    #[test]
    fn parses_relay_adaptive_fec_flag() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_ADAPTIVE_FEC", "true".to_string()),
        ]);

        let config = Config::from_env().unwrap();
        assert!(config.relay_adaptive_fec);
    }

    #[test]
    fn relay_adaptive_fec_parses_false() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_ADAPTIVE_FEC", "false".to_string()),
        ]);

        let config = Config::from_env().unwrap();
        assert!(!config.relay_adaptive_fec);
    }

    #[test]
    fn relay_skeleton_first_defaults_off_and_parses_true() {
        let _lock = ENV_LOCK.lock().unwrap();
        {
            let _guard = EnvGuard::set(&[
                ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
                ("SOVRIGHT_P2P_PEERS", "".to_string()),
                ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
            ]);
            let config = Config::from_env().unwrap();
            assert!(!config.relay_skeleton_first, "defaults off");
        }
        {
            let _guard = EnvGuard::set(&[
                ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
                ("SOVRIGHT_P2P_PEERS", "".to_string()),
                ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
                ("SOVRIGHT_P2P_RELAY_SKELETON_FIRST", "true".to_string()),
            ]);
            let config = Config::from_env().unwrap();
            assert!(config.relay_skeleton_first);
        }
    }

    #[test]
    fn rejects_zero_raw_segment_send_rounds() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::set(&[
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            (
                "SOVRIGHT_P2P_RELAY_RAW_SEGMENT_SEND_ROUNDS",
                "0".to_string(),
            ),
        ]);

        let err = Config::from_env().unwrap_err();

        assert!(
            err.to_string()
                .contains("SOVRIGHT_P2P_RELAY_RAW_SEGMENT_SEND_ROUNDS must be at least 1"),
            "{err}"
        );
    }

    fn forwarding_floor_env(value: Option<&str>) -> Vec<(&'static str, String)> {
        let mut vars = vec![
            ("SOVRIGHT_P2P_DNS_SEEDS", "dnsseed.z.cash".to_string()),
            ("SOVRIGHT_P2P_PEERS", "".to_string()),
            ("SOVRIGHT_P2P_RELAY_PEERS", "".to_string()),
        ];
        if let Some(value) = value {
            vars.push((
                "SOVRIGHT_P2P_FORWARDING_MIN_PEER_VERSION",
                value.to_string(),
            ));
        }
        vars
    }

    #[test]
    fn forwarding_min_peer_version_defaults_to_none() {
        let _lock = ENV_LOCK.lock().unwrap();
        // Register the key with the guard so drop restores any outside value.
        let _guard = EnvGuard::set(&forwarding_floor_env(Some("170190")));
        unsafe { env::remove_var("SOVRIGHT_P2P_FORWARDING_MIN_PEER_VERSION") };
        assert_eq!(
            Config::from_env().unwrap().forwarding_min_peer_version,
            None
        );
    }

    #[test]
    fn parses_pre_activation_forwarding_floor() {
        let _lock = ENV_LOCK.lock().unwrap();
        // 170190 is the NU7 mainnet version, kept as a floor until NU8
        // activates on Mainnet at height 3,685,000.
        for (value, floor) in [("170160", 170_160), ("170190", 170_190)] {
            let _guard = EnvGuard::set(&forwarding_floor_env(Some(value)));
            assert_eq!(
                Config::from_env().unwrap().forwarding_min_peer_version,
                Some(floor)
            );
        }
    }

    #[test]
    fn forwarding_floor_must_sit_between_observation_floor_and_advertised_version() {
        let _lock = ENV_LOCK.lock().unwrap();
        for bad in ["170119", "170211", "-1", "nu7", ""] {
            let _guard = EnvGuard::set(&forwarding_floor_env(Some(bad)));
            let err = Config::from_env().unwrap_err().to_string();
            assert!(
                err.contains("SOVRIGHT_P2P_FORWARDING_MIN_PEER_VERSION"),
                "{bad}: {err}"
            );
        }
    }
}
