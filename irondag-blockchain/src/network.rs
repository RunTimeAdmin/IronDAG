//! P2P Network layer for multi-node communication
//!
//! Features:
//! - Peer discovery
//! - Block propagation (with compact blocks)
//! - Transaction propagation
//! - Chain synchronization (headers-first sync)
//! - Orphan pool for out-of-order BlockDAG blocks

mod block_requests;
mod connection;
mod peer_score;
mod peers;
mod process;
pub mod stun;
pub mod sync;
mod tx_relay;
mod wire;

use connection::*;
pub use peer_score::*;
pub use peers::*;
use process::*;
pub use wire::*;

use crate::blockchain::{Block, Blockchain, CheckedBlock, Transaction};
use crate::consensus::forks::ForkSchedule;
use crate::quic_transport::{STREAM_TYPE_GOSSIP, STREAM_TYPE_SYNC};
use crate::types::Hash;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;
use tokio::sync::{mpsc, Mutex, RwLock};

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, error, info, warn};

/// Type alias for QUIC gossip stream (send only)
pub type GossipStream = Arc<Mutex<quinn::SendStream>>;

/// Attempt to detect the primary network interface IP address.
/// Uses UDP socket trick — connects to external address without sending data.
fn detect_public_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

/// Maximum peers allowed from the same /16 subnet (eclipse attack prevention)
/// Set to 10 for testnet multi-node deployments; tighten for mainnet
const MAX_PEERS_PER_SUBNET_16: usize = 10;

/// Global maximum peer count. Prevents unbounded memory growth.
/// Tighten for testnet (e.g., 100), raise for mainnet (e.g., 2000).
const MAX_TOTAL_PEERS: usize = 500;

/// Capability bit flags advertised in the P2P handshake.
/// Add a new bit when a protocol feature or algorithm variant is introduced.
/// Never reuse a bit — retired bits must stay 0 forever to avoid false positives.
pub const CAP_BLAKE3_POW: u32 = 1 << 0; // Blake3 PoW (Stream A/C)
pub const CAP_B3MEMHASH: u32 = 1 << 1; // Retired: B3MemHash PoW (Stream B), replaced by Argon2d
pub const CAP_ML_KEM_768: u32 = 1 << 2; // Retired: separate ML-KEM-768 layer, replaced by hybrid TLS (D5-3)
pub const CAP_DILITHIUM3: u32 = 1 << 3; // Dilithium3 / ML-DSA-65 signatures
pub const CAP_SPHINCS_PLUS: u32 = 1 << 4; // SPHINCS+-SHA256-128f signatures
pub const CAP_COMPACT_BLOCKS: u32 = 1 << 5; // BIP-152 style compact block relay
pub const CAP_SHARDING: u32 = 1 << 6; // Retired: sharding, removed in network era 4
pub const CAP_ARGON2D_POW: u32 = 1 << 7; // Argon2d PoW (Stream B)
/// Network era 3 (Fork 3): chain ID 11568, purpose-bound signatures. A node of an
/// older era lacks it and is refused at the handshake with "missing capability"
/// (D-1). Each era gets its own bit; the current one is required.
pub const CAP_NETWORK_ERA_3: u32 = 1 << 8;
/// Network era 4: chain ID 11569, Fork 4 EVM rules, EIP-6780 SELFDESTRUCT and the
/// state digest in every header. Replaces era 3's bit, which is no longer sent.
pub const CAP_NETWORK_ERA_4: u32 = 1 << 9;
/// The node knows the height of Fork 5 and follows its rules from there
/// (`consensus::forks`). Sent only by a node with the height set, and required of
/// peers once the chain has reached it.
pub const CAP_FORK5: u32 = 1 << 10;
/// The same for Fork 6.
pub const CAP_FORK6: u32 = 1 << 11;
/// The same for Fork 7.
pub const CAP_FORK7: u32 = 1 << 13;
/// The node answers a sync request with each public key once
/// (`sync::SyncRequestType::GetBlocksAfterKeysOnce`).
pub const CAP_SYNC_KEYS_ONCE: u32 = 1 << 12;

/// Every bit defined above. A peer that sends another runs newer software.
const KNOWN_CAPABILITIES: u32 = (CAP_FORK7 << 1) - 1;

/// Bitmask of capabilities this node advertises. Update when new features ship.
pub const LOCAL_CAPABILITIES: u32 = CAP_BLAKE3_POW
    | CAP_ARGON2D_POW
    | CAP_DILITHIUM3
    | CAP_SPHINCS_PLUS
    | CAP_COMPACT_BLOCKS
    | CAP_NETWORK_ERA_4
    | CAP_SYNC_KEYS_ONCE;

/// Minimum capability set a peer MUST advertise to be accepted.
/// Peers missing these bits cannot validate IronDAG blocks and are rejected
/// during the handshake: the two PoW algorithms required for Stream A/B/C
/// validation, and the current network era (D-1).
pub const REQUIRED_CAPABILITIES: u32 = CAP_BLAKE3_POW | CAP_ARGON2D_POW | CAP_NETWORK_ERA_4;

/// Returns true if `peer_caps` satisfies `REQUIRED_CAPABILITIES`.
pub fn meets_required_capabilities(peer_caps: u32) -> bool {
    peer_caps & REQUIRED_CAPABILITIES == REQUIRED_CAPABILITIES
}

/// Each fork's capability bit and its height on this node's schedule.
fn fork_bits(forks: &ForkSchedule) -> [(u32, Option<u64>); 3] {
    [
        (CAP_FORK5, forks.fork5_height()),
        (CAP_FORK6, forks.fork6_height()),
        (CAP_FORK7, forks.fork7_height()),
    ]
}

/// The capabilities a node with this fork schedule advertises: a fork's bit once
/// the node knows its height.
fn local_capabilities(forks: &ForkSchedule) -> u32 {
    fork_bits(forks)
        .into_iter()
        .filter(|(_, height)| height.is_some())
        .fold(LOCAL_CAPABILITIES, |caps, (bit, _)| caps | bit)
}

/// Whether these capabilities hold a bit for rules this node would not follow: one
/// it has no name for, or a fork it has the code of but no height for.
fn has_newer_rules(forks: &ForkSchedule, capabilities: u32) -> bool {
    let without_height = fork_bits(forks)
        .into_iter()
        .filter(|(_, height)| height.is_none())
        .fold(0, |bits, (bit, _)| bits | bit);
    capabilities & (!KNOWN_CAPABILITIES | without_height) != 0
}

/// Check a peer's handshake and keep its capabilities. A peer of another era is
/// refused, and so is one that does not know a fork this node's chain has reached:
/// neither can follow the chain.
async fn admit_handshake(
    ctx: &NetworkContext,
    addr: SocketAddr,
    capabilities: u32,
) -> Result<(), String> {
    if !meets_required_capabilities(capabilities) {
        return Err(format!(
            "insufficient capabilities (advertised {:#010x}, required {:#010x})",
            capabilities, REQUIRED_CAPABILITIES
        ));
    }
    let missing = fork_bits(&ctx.forks)
        .into_iter()
        .filter_map(|(bit, height)| height.filter(|_| capabilities & bit == 0))
        .min();
    if let Some(height) = missing {
        let tip = ctx.blockchain.read().await.latest_block_number();
        if tip >= height {
            return Err(format!(
                "it runs outdated software without the rules that start at block {height}"
            ));
        }
    }
    // Only a warning: any peer can claim any bit.
    if has_newer_rules(&ctx.forks, capabilities) {
        warn!(
            "Peer {} runs newer rules than this node knows. Check for a node update",
            addr
        );
    }
    ctx.peer_scores
        .write()
        .await
        .entry(addr)
        .or_default()
        .capabilities = Some(capabilities);
    Ok(())
}

/// Ratio of peer slots reserved for outbound connections (eclipse attack prevention)
const OUTBOUND_SLOT_RATIO: f64 = 0.7; // 70% of slots reserved for outbound

/// Calculate number of outbound slots (70% of max_peers)
fn outbound_slots(max_peers: usize) -> usize {
    (max_peers as f64 * OUTBOUND_SLOT_RATIO) as usize
}

/// Calculate number of inbound slots (30% of max_peers)
fn inbound_slots(max_peers: usize) -> usize {
    max_peers.saturating_sub(outbound_slots(max_peers))
}

/// Jaccard similarity threshold for Sybil warning (80% overlap)
const JACCARD_WARNING_THRESHOLD: f64 = 0.8;
/// Jaccard similarity threshold for strong Sybil signal (90% overlap)
const JACCARD_SYBIL_THRESHOLD: f64 = 0.9;

/// Shared network context for P2P communication.
///
/// Bundles all shared state needed by `handle_peer`, `process_message`,
/// and `handle_connection_streams` to avoid 30+ parameter functions.
///
/// Peers and connections are keyed by **actual remote SocketAddr** only (the TCP endpoint).
/// We do not key by advertised listen address from Handshake, so multiple nodes that
/// advertise the same address (e.g. 127.0.0.1:8080) each get their own entry and all
/// receive broadcast blocks and sync.
#[derive(Clone)]
pub struct NetworkContext {
    /// Blockchain state
    pub blockchain: Arc<RwLock<Blockchain>>,
    /// Connected peer addresses
    pub peers: Arc<RwLock<HashSet<SocketAddr>>>,
    /// Atomic peer counter for non-blocking peer_count() RPC
    pub peer_count_atomic: Arc<AtomicUsize>,
    /// Listen address for advertising to peers
    pub listen_addr: SocketAddr,
    /// Running state flag
    pub is_running: Arc<RwLock<bool>>,
    /// Gossip streams for each peer
    pub gossip_streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    /// Orphan pool for out-of-order BlockDAG blocks
    pub orphan_pool: Arc<sync::OrphanPool>,
    /// Mining manager: gossiped transactions go to its mempool, and compact blocks
    /// are built and rebuilt from it. Weak, because the mining manager holds the
    /// network manager.
    pub mining_manager: Option<Weak<crate::mining::MiningManager>>,
    /// Channel to request peer connections
    pub peer_connect_tx: Option<mpsc::Sender<SocketAddr>>,
    /// Per-peer quality scores
    pub peer_scores: Arc<RwLock<PeerScores>>,
    /// Max peers limit
    pub max_peers: Option<u32>,
    /// Transaction hashes seen (deduplication)
    pub tx_seen: Arc<RwLock<HashMap<Hash, Instant>>>,
    /// Block hashes seen (deduplication)
    pub block_seen: Arc<RwLock<HashMap<Hash, Instant>>>,
    /// Partition detection flag
    pub partition_detected: Arc<AtomicBool>,
    /// Partition start time
    pub partition_start: Arc<RwLock<Option<Instant>>>,
    /// Last block received timestamp
    pub last_block_received: Arc<RwLock<Instant>>,
    /// Local tip height
    pub local_tip_height: Arc<AtomicU64>,
    /// Peer advertised listen addresses
    pub peer_advertised_addrs: Arc<RwLock<HashMap<SocketAddr, String>>>,
    /// RequestPeers rate limiting
    pub peer_request_peers_time: Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    /// Subnet diversity tracking
    pub subnet_peer_counts: Arc<RwLock<HashMap<[u8; 2], usize>>>,
    /// Connection type tracking
    pub connection_types: Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    /// Jaccard Sybil detection
    pub peer_exchange_lists: Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    /// Peers this node sent `RequestPeers` and has no `Peers` answer from yet. A
    /// peer list is read only from one of these (`note_peers_asked`).
    pub peers_asked: Arc<RwLock<HashSet<SocketAddr>>>,
    /// QUIC connections map
    pub quic_connections: Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    /// Cached sorted peer list for fanout (timestamp, peer list)
    pub cached_fanout_peers: Arc<RwLock<Option<(Instant, Vec<SocketAddr>)>>>,
    /// Peers to sync from soon: they sent a block whose parents this node lacks
    /// (D3b-5). The node's sync task drains it (`NetworkManager::take_sync_wanted`).
    pub sync_wanted: Arc<Mutex<HashSet<SocketAddr>>>,
    /// Block replies this node may hold at once, over all peers
    /// (`process::SYNC_REPLIES_TOTAL`).
    sync_reply_slots: Arc<tokio::sync::Semaphore>,
    /// Sends transactions received from a peer on to the others
    tx_relay: Arc<tx_relay::TxRelay>,
    /// Blocks asked for and not here yet
    block_requests: Arc<block_requests::BlockRequests>,
    /// Which rules apply to a block, by its number
    pub forks: ForkSchedule,
}

/// Network manager for P2P communication.
///
/// Peers and connections are keyed by **actual remote SocketAddr** only (the TCP endpoint).
/// We do not key by advertised listen address from Handshake, so multiple nodes that
/// advertise the same address (e.g. 127.0.0.1:8080) each get their own entry and all
/// receive broadcast blocks and sync.
pub struct NetworkManager {
    blockchain: Arc<RwLock<Blockchain>>,
    /// Connected peer addresses (remote SocketAddr per connection). One entry per peer.
    peers: Arc<RwLock<HashSet<SocketAddr>>>,
    /// Atomic peer counter for non-blocking peer_count() RPC
    peer_count_atomic: Arc<AtomicUsize>,
    listen_addr: SocketAddr,
    /// Override for handshake (e.g. public IP:port). If set, used instead of listen_addr for advertising.
    advertise_addr: Option<String>,
    is_running: Arc<RwLock<bool>>,
    /// QUIC endpoint for P2P connections (set up during start())
    quic_endpoint: Arc<RwLock<Option<quinn::Endpoint>>>,
    /// Active QUIC connections (peer_addr -> connection)
    peer_quic_connections: Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    /// Gossip streams for each peer (peer_addr -> (send_stream, recv_stream))
    peer_gossip_streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    /// ML-DSA-87 node identity key, proven to every peer on connect (D5-1, D5-2)
    identity: Arc<crate::pqc::PqAccount>,
    // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
    // Headers-first sync removed as dead code — DAG block structure makes
    // header-only validation insufficient.
    /// Orphan pool for out-of-order BlockDAG blocks
    orphan_pool: Arc<sync::OrphanPool>,
    /// Mining manager (see `NetworkContext::mining_manager`)
    mining_manager: Option<Weak<crate::mining::MiningManager>>,
    /// Max peers (None = no limit). Enforced in connect_peer and on accept.
    max_peers: Option<u32>,
    /// Channel to request peer connections (peer exchange). Node receives and calls connect_peer.
    peer_connect_tx: Option<mpsc::Sender<SocketAddr>>,
    /// Per-peer quality (last_seen, success/failure counts). Used to evict lowest-scoring peer when at max.
    peer_scores: Arc<RwLock<PeerScores>>,
    /// Peers we've sent RequestPeers to recently (for deduplication)
    recent_request_peers: Arc<RwLock<HashSet<SocketAddr>>>,
    /// Peer advertised listen addresses (from Handshake) - maps connection addr to advertised addr
    peer_advertised_addrs: Arc<RwLock<HashMap<SocketAddr, String>>>,
    /// Last time we processed RequestPeers from each peer (for rate limiting)
    peer_request_peers_time: Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    /// Transaction hashes we've seen (for deduplication). Max 10,000 entries.
    tx_seen: Arc<RwLock<HashMap<Hash, Instant>>>,
    /// Block hashes we've seen (for deduplication). Max 10,000 entries.
    block_seen: Arc<RwLock<HashMap<Hash, Instant>>>,
    // Partition detection fields
    /// True when we've detected a potential network partition
    partition_detected: Arc<AtomicBool>,
    /// When the partition was first detected (Instant)
    partition_start: Arc<RwLock<Option<Instant>>>,
    /// Timestamp of last received block (from mining or P2P)
    last_block_received: Arc<RwLock<Instant>>,
    /// Local tip height (block number) for peer divergence comparison
    local_tip_height: Arc<AtomicU64>,

    /// Node ID each connected peer proved on connect (peer_addr -> node ID, D5-2)
    peer_identities: Arc<RwLock<HashMap<SocketAddr, crate::quic_transport::NodeId>>>,
    /// The node ID a peer this node dials must prove (D5-4): from `id@addr` in the
    /// config, or the ID a saved peer proved before. A config pin wins.
    pinned_peers: Arc<RwLock<HashMap<SocketAddr, crate::quic_transport::NodeId>>>,
    /// Shutdown signal sender for graceful shutdown (watch channel)
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    /// Shutdown signal receiver (cloned for accept loop)
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    /// Subnet diversity tracking: /16 prefix -> peer count (eclipse attack prevention)
    subnet_peer_counts: Arc<RwLock<HashMap<[u8; 2], usize>>>,
    /// Connection type tracking: peer addr -> Inbound/Outbound (eclipse attack prevention)
    connection_types: Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    /// Last peer list received from each peer (for Jaccard Sybil detection)
    peer_exchange_lists: Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    /// QUIC connection idle timeout in seconds
    quic_idle_timeout_secs: u64,
    /// Cached sorted peer list for fanout (timestamp, peer list)
    /// Invalidated on peer join/leave or latency change
    cached_fanout_peers: Arc<RwLock<Option<(Instant, Vec<SocketAddr>)>>>,
    /// Peers to sync from soon (D3b-5), shared with the message handlers.
    sync_wanted: Arc<Mutex<HashSet<SocketAddr>>>,
    /// Explicitly configured public IP (skips UDP discovery)
    public_ip: Option<std::net::IpAddr>,
    /// Shared network context for handle_peer/process_message (bundled Arc state)
    ctx: Arc<NetworkContext>,
}

/// Loads the node's ML-DSA-87 identity key (D5-1) from `{data_dir}/node_pq_key`, a
/// 32-byte FIPS 204 seed, or generates and saves one. A seed saved before era 4
/// held an ML-DSA-65 key; read as ML-DSA-87 it gives the node a new ID. Peers know the node by
/// `quic_transport::node_id` of its public key, so a file that exists but cannot be
/// read is an error, never silently replaced. A new key is written to a temporary
/// file, synced and renamed into place, so a crash leaves no key or a whole one.
pub fn load_or_generate_node_identity(data_dir: &str) -> Result<crate::pqc::PqAccount, String> {
    use std::path::Path;
    use zeroize::Zeroizing;

    let key_path = Path::new(data_dir).join("node_pq_key");
    match std::fs::read(&key_path).map(Zeroizing::new) {
        Ok(bytes) => {
            let seed: Zeroizing<[u8; 32]> =
                Zeroizing::new(bytes.as_slice().try_into().map_err(|_| {
                    format!(
                        "{:?} holds {} bytes, expected a 32-byte ML-DSA-87 seed",
                        key_path,
                        bytes.len()
                    )
                })?);
            let identity = crate::pqc::PqAccount::from_ml_dsa_87_seed(&seed);
            info!("Loaded node identity key from {:?}", key_path);
            Ok(identity)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let identity = crate::pqc::PqAccount::new_ml_dsa_87();
            let tmp_path = Path::new(data_dir).join("node_pq_key.tmp");
            // Left by a crash before the rename: it never named the node.
            match std::fs::remove_file(&tmp_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Cannot remove {:?}: {}", tmp_path, e)),
            }
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&tmp_path)
                .map_err(|e| format!("Cannot create {:?}: {}", tmp_path, e))?;
            std::io::Write::write_all(&mut file, identity.secret_key())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("Cannot write {:?}: {}", tmp_path, e))?;
            drop(file);
            std::fs::rename(&tmp_path, &key_path)
                .map_err(|e| format!("Cannot rename {:?} to {:?}: {}", tmp_path, key_path, e))?;
            // The rename is in the directory: sync it too, where that is possible.
            #[cfg(unix)]
            if let Ok(dir) = std::fs::File::open(data_dir) {
                let _ = dir.sync_all();
            }
            info!(
                "Generated and saved new node identity key to {:?}",
                key_path
            );
            Ok(identity)
        }
        Err(e) => Err(format!("Cannot read {:?}: {}", key_path, e)),
    }
}

impl NetworkManager {
    /// Creates a new network manager, loading the persisted ML-DSA-87 identity key or generating one.
    ///
    /// # Arguments
    /// * `blockchain` - The blockchain instance to share with peers
    /// * `listen_addr` - The local address to bind for P2P connections
    /// * `data_dir` - Data directory used to load or save the identity key
    pub fn new_with_data_dir(
        blockchain: Arc<RwLock<Blockchain>>,
        listen_addr: SocketAddr,
        data_dir: &str,
    ) -> Self {
        let identity = load_or_generate_node_identity(data_dir)
            .unwrap_or_else(|e| panic!("Cannot load the node identity key: {}", e));
        Self::new_inner(blockchain, listen_addr, identity)
    }

    /// Creates a new network manager with a freshly generated ML-DSA-87 identity key.
    pub fn new(blockchain: Arc<RwLock<Blockchain>>, listen_addr: SocketAddr) -> Self {
        Self::new_inner(
            blockchain,
            listen_addr,
            crate::pqc::PqAccount::new_ml_dsa_87(),
        )
    }

    /// Sets the QUIC idle timeout in seconds.
    pub fn set_quic_idle_timeout(&mut self, secs: u64) {
        self.quic_idle_timeout_secs = secs;
    }

    /// Sets the mining manager that takes gossiped transactions and backs compact
    /// blocks. Call before `start`: connection handlers copy the context then.
    pub fn set_mining_manager(&mut self, mining_manager: &Arc<crate::mining::MiningManager>) {
        let mining_manager = Arc::downgrade(mining_manager);
        Arc::make_mut(&mut self.ctx).mining_manager = Some(mining_manager.clone());
        self.mining_manager = Some(mining_manager);
    }

    /// Shared initialization logic for the constructors.
    fn new_inner(
        blockchain: Arc<RwLock<Blockchain>>,
        listen_addr: SocketAddr,
        identity: crate::pqc::PqAccount,
    ) -> Self {
        let identity = Arc::new(identity);
        info!(
            "Node ID: {}",
            hex::encode(crate::quic_transport::node_id(identity.public_key()))
        );

        // Create shutdown signal channel (watch channel for graceful shutdown)
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        // Create shared Arc instances once, then reuse for both NetworkManager and ctx
        let peers = Arc::new(RwLock::new(HashSet::new()));
        let peer_count_atomic = Arc::new(AtomicUsize::new(0));
        let is_running = Arc::new(RwLock::new(false));
        let peer_quic_connections = Arc::new(Mutex::new(HashMap::new()));
        let peer_gossip_streams = Arc::new(Mutex::new(HashMap::new()));
        let orphan_pool = Arc::new(sync::OrphanPool::new(1000));
        let peer_scores = Arc::new(RwLock::new(PeerScores::default()));
        let recent_request_peers = Arc::new(RwLock::new(HashSet::new()));
        let peer_advertised_addrs = Arc::new(RwLock::new(HashMap::new()));
        let peer_request_peers_time = Arc::new(RwLock::new(HashMap::new()));
        let tx_seen = Arc::new(RwLock::new(HashMap::new()));
        let block_seen = Arc::new(RwLock::new(HashMap::new()));
        let partition_detected = Arc::new(AtomicBool::new(false));
        let partition_start = Arc::new(RwLock::new(None));
        let last_block_received = Arc::new(RwLock::new(Instant::now()));
        let local_tip_height = Arc::new(AtomicU64::new(0));
        let peer_identities = Arc::new(RwLock::new(HashMap::new()));
        let subnet_peer_counts = Arc::new(RwLock::new(HashMap::new()));
        let connection_types = Arc::new(RwLock::new(HashMap::new()));
        let peer_exchange_lists = Arc::new(RwLock::new(HashMap::new()));
        let sync_wanted = Arc::new(Mutex::new(HashSet::new()));
        let cached_fanout_peers = Arc::new(RwLock::new(None));

        let ctx = Arc::new(NetworkContext {
            blockchain: blockchain.clone(),
            peers: peers.clone(),
            peer_count_atomic: peer_count_atomic.clone(),
            listen_addr,
            is_running: is_running.clone(),
            gossip_streams: peer_gossip_streams.clone(),
            orphan_pool: orphan_pool.clone(),
            mining_manager: None,
            peer_connect_tx: None,
            peer_scores: peer_scores.clone(),
            max_peers: None,
            tx_seen: tx_seen.clone(),
            block_seen: block_seen.clone(),
            partition_detected: partition_detected.clone(),
            partition_start: partition_start.clone(),
            last_block_received: last_block_received.clone(),
            local_tip_height: local_tip_height.clone(),
            peer_advertised_addrs: peer_advertised_addrs.clone(),
            peer_request_peers_time: peer_request_peers_time.clone(),
            subnet_peer_counts: subnet_peer_counts.clone(),
            connection_types: connection_types.clone(),
            peer_exchange_lists: peer_exchange_lists.clone(),
            peers_asked: Arc::new(RwLock::new(HashSet::new())),
            quic_connections: peer_quic_connections.clone(),
            cached_fanout_peers: cached_fanout_peers.clone(),
            sync_wanted: sync_wanted.clone(),
            sync_reply_slots: Arc::new(tokio::sync::Semaphore::new(process::SYNC_REPLIES_TOTAL)),
            tx_relay: Arc::new(tx_relay::TxRelay::new(peer_gossip_streams.clone())),
            block_requests: Arc::new(block_requests::BlockRequests::new(
                peer_gossip_streams.clone(),
            )),
            forks: ForkSchedule::default(),
        });

        Self {
            blockchain,
            peers,
            peer_count_atomic,
            listen_addr,
            advertise_addr: None,
            is_running,
            quic_endpoint: Arc::new(RwLock::new(None)),
            peer_quic_connections,
            peer_gossip_streams,
            identity,
            // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
            orphan_pool,
            mining_manager: None,
            max_peers: None,
            peer_connect_tx: None,
            peer_scores,
            recent_request_peers,
            peer_advertised_addrs,
            peer_request_peers_time,
            tx_seen,
            block_seen,
            // Partition detection initialization
            partition_detected,
            partition_start,
            last_block_received,
            local_tip_height,
            peer_identities,
            pinned_peers: Arc::new(RwLock::new(HashMap::new())),
            shutdown_tx,
            shutdown_rx,
            subnet_peer_counts,
            connection_types,
            peer_exchange_lists,
            quic_idle_timeout_secs: 30, // Default 30 seconds
            cached_fanout_peers,
            sync_wanted,
            public_ip: None,
            ctx,
        }
    }

    /// Sets the channel for peer connect requests (peer exchange). Call before
    /// `start`, like `set_max_peers`: connection handlers copy the context then.
    pub fn set_peer_connect_tx(&mut self, tx: mpsc::Sender<SocketAddr>) {
        Arc::make_mut(&mut self.ctx).peer_connect_tx = Some(tx.clone());
        self.peer_connect_tx = Some(tx);
    }

    /// Sets the maximum number of peers (None = no limit).
    pub fn set_max_peers(&mut self, max: u32) {
        Arc::make_mut(&mut self.ctx).max_peers = Some(max);
        self.max_peers = Some(max);
    }

    /// Sets the fork schedule, which must be the chain's. Call before `start`, like
    /// `set_max_peers`.
    pub fn set_forks(&mut self, forks: ForkSchedule) {
        Arc::make_mut(&mut self.ctx).forks = forks;
    }

    /// The fork schedule.
    pub fn forks(&self) -> ForkSchedule {
        self.ctx.forks
    }

    /// How many connected peers do not know a fork this node has a height for, and
    /// how many run newer rules than this node knows.
    pub async fn peer_readiness(&self) -> (usize, usize) {
        let expected = local_capabilities(&self.ctx.forks) & (CAP_FORK5 | CAP_FORK6 | CAP_FORK7);
        let scores = self.peer_scores.read().await;
        let capabilities = || scores.values().filter_map(|s| s.capabilities);
        (
            capabilities().filter(|c| c & expected != expected).count(),
            capabilities()
                .filter(|c| has_newer_rules(&self.ctx.forks, *c))
                .count(),
        )
    }

    /// Start the tip height the peer handlers compare against at the loaded chain's.
    /// Left at 0 until the first block arrived, it made the first blocks a peer sent
    /// after a restart log as a partition as wide as the whole chain.
    async fn load_local_tip_height(&self) {
        let tip = self.blockchain.read().await.latest_block_number();
        self.local_tip_height.store(tip, Ordering::Relaxed);
    }

    /// Sets the public IP for P2P handshake (skips UDP discovery).
    pub fn set_public_ip(&mut self, ip: std::net::IpAddr) {
        self.public_ip = Some(ip);
    }

    /// Evicts the lowest-scoring peer when at max_peers limit.
    pub async fn evict_lowest_scoring_peer(&self) -> Option<SocketAddr> {
        evict_lowest_peer(
            &self.peers,
            &self.peer_gossip_streams,
            &self.peer_scores,
            &self.peer_count_atomic,
            &self.connection_types,
            &self.subnet_peer_counts,
            &self.peer_quic_connections,
        )
        .await
    }

    /// Records a successful send to a peer, updating quality metrics.
    pub async fn record_send_success(&self, addr: SocketAddr) {
        let mut scores = self.peer_scores.write().await;
        if let Some(s) = scores.get_mut(&addr) {
            s.last_seen = Instant::now();
            s.success_count = s.success_count.saturating_add(1);
        }
    }

    /// Records a failed send to a peer, updating quality metrics.
    pub async fn record_send_failure(&self, addr: SocketAddr) {
        let mut scores = self.peer_scores.write().await;
        if let Some(s) = scores.get_mut(&addr) {
            s.failure_count = s.failure_count.saturating_add(1);
        }
    }

    /// Sets the advertise address for P2P handshake (used when binding to 0.0.0.0).
    pub fn set_advertise_addr(&mut self, addr: String) {
        self.advertise_addr = Some(addr);
    }

    /// Returns the listen address (bind address).
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Get a QUIC connection for a peer (for sync operations)
    ///
    /// # Arguments
    /// * `peer_addr` - The address of the peer to get connection for
    ///
    /// # Returns
    /// The QUIC connection if it exists, None otherwise
    pub async fn get_peer_connection(&self, peer_addr: SocketAddr) -> Option<quinn::Connection> {
        self.peer_quic_connections
            .lock()
            .await
            .get(&peer_addr)
            .cloned()
    }

    /// Whether the peer's handshake has `CAP_SYNC_KEYS_ONCE`.
    pub async fn sends_keys_once(&self, peer_addr: SocketAddr) -> bool {
        self.peer_scores
            .read()
            .await
            .get(&peer_addr)
            .and_then(|score| score.capabilities)
            .is_some_and(|capabilities| capabilities & CAP_SYNC_KEYS_ONCE != 0)
    }

    /// Close the connections of connected peers that have lost their gossip stream
    /// (`close_gossipless_connections`). `missing` carries the peers found without
    /// one from each call to the next. Returns the peers whose connection was closed.
    pub async fn close_connections_without_gossip(
        &self,
        missing: &mut HashSet<SocketAddr>,
    ) -> Vec<SocketAddr> {
        let connected = self.get_peers().await;
        close_gossipless_connections(
            &self.peer_quic_connections,
            &self.peer_gossip_streams,
            &connected,
            missing,
        )
        .await
    }

    /// Penalise a sync peer that sent a block failing `Blockchain::check_block`,
    /// as gossip does (`check_peer_block`, N-7). A bad proof of work bans it at
    /// once; a banned peer's connection is closed. Returns whether it is banned.
    /// A peer on other rules is disconnected only (`is_wrong_rules`).
    pub async fn penalize_sync_peer(
        &self,
        peer_addr: SocketAddr,
        error: &crate::error::BlockValidationError,
    ) -> bool {
        if is_wrong_rules(error) {
            if let Some(connection) = self.get_peer_connection(peer_addr).await {
                connection.close(PEER_DROPPED_CLOSE.into(), b"other consensus rules");
            }
            return false;
        }
        let banned = {
            let mut scores = self.peer_scores.write().await;
            penalize_peer(&mut scores, &peer_addr, block_penalty(error));
            scores.is_banned(&peer_addr)
        };
        if banned {
            if let Some(connection) = self.get_peer_connection(peer_addr).await {
                connection.close(BANNED_PEER_CLOSE.into(), b"banned");
            }
        }
        banned
    }

    /// This node's ID: the hash of its ML-DSA-87 identity key (D5-1).
    pub fn node_id(&self) -> crate::quic_transport::NodeId {
        crate::quic_transport::node_id(self.identity.public_key())
    }

    /// Pin a peer: a connection this node dials to `addr` is dropped unless the
    /// peer proves `node_id` (D5-4). Replaces any pin, so a config pin wins over a
    /// saved one.
    pub async fn pin_peer(&self, addr: SocketAddr, node_id: crate::quic_transport::NodeId) {
        self.pinned_peers.write().await.insert(addr, node_id);
    }

    /// Pin a saved peer to the node ID it proved before, unless `addr` is already
    /// pinned (by the config).
    pub async fn pin_saved_peer(&self, addr: SocketAddr, node_id: crate::quic_transport::NodeId) {
        self.pinned_peers
            .write()
            .await
            .entry(addr)
            .or_insert(node_id);
    }

    /// The node ID a dial to `addr` must prove, if it is pinned.
    pub async fn pinned_node_id(&self, addr: SocketAddr) -> Option<crate::quic_transport::NodeId> {
        self.pinned_peers.read().await.get(&addr).copied()
    }

    /// The node ID a connected peer proved when it connected (D5-2).
    pub async fn peer_node_id(
        &self,
        peer_addr: SocketAddr,
    ) -> Option<crate::quic_transport::NodeId> {
        self.peer_identities.read().await.get(&peer_addr).copied()
    }

    /// Starts the network layer and begins listening for peer connections using QUIC.
    pub async fn start(&self) -> crate::error::BlockchainResult<()> {
        *self.is_running.write().await = true;
        self.load_local_tip_height().await;

        info!(
            "Starting P2P network on {} (QUIC transport)",
            self.listen_addr
        );

        // Load persisted peers from storage and queue for reconnection
        // FIX: Also register them as known peers to avoid rejection on reconnect
        let mut persisted_peers = load_persisted_peers(&self.blockchain).await;
        persisted_peers.truncate(MAX_SAVED_PEERS);
        for (addr, node_id) in &persisted_peers {
            if let Some(node_id) = node_id {
                self.pin_saved_peer(*addr, *node_id).await;
            }
        }
        let persisted_peers: Vec<SocketAddr> =
            persisted_peers.into_iter().map(|(addr, _)| addr).collect();
        if !persisted_peers.is_empty() {
            info!(
                "Registering {} persisted peers as known",
                persisted_peers.len()
            );

            // Register persisted peers in peers set and peer_scores
            let mut peers_set = self.peers.write().await;
            let mut scores = self.peer_scores.write().await;
            for peer_addr in &persisted_peers {
                peers_set.insert(*peer_addr);
                scores.entry(*peer_addr).or_insert_with(PeerScore::default);
            }
            drop(scores);
            drop(peers_set);
        }

        // Create QUIC endpoint with TLS 1.3
        let endpoint = crate::quic_transport::create_endpoint_with_reset_key(
            self.listen_addr,
            self.quic_idle_timeout_secs,
            crate::quic_transport::stateless_reset_key(self.identity.secret_key()),
        )
        .map_err(|e| {
            crate::error::BlockchainError::Network(format!(
                "Failed to create QUIC endpoint on {}: {}",
                self.listen_addr, e
            ))
        })?;

        // Store endpoint in the struct
        *self.quic_endpoint.write().await = Some(endpoint.clone());

        // Queue persisted peers for reconnection now that dialling can work
        if !persisted_peers.is_empty() {
            info!(
                "Queueing {} persisted peers for reconnection",
                persisted_peers.len()
            );
            // Not awaited: the queue empties one dial at a time, and the node must not
            // wait for peers that no longer answer.
            if let Some(tx) = self.peer_connect_tx.clone() {
                tokio::spawn(async move {
                    for peer_addr in persisted_peers {
                        if let Err(e) = tx.send(peer_addr).await {
                            warn!("Failed to queue persisted peer {}: {}", peer_addr, e);
                        }
                    }
                });
            }
        }

        info!(
            "QUIC endpoint listening on {}, node ID {} (peers pin it as ID@IP:PORT)",
            endpoint.local_addr().unwrap_or(self.listen_addr),
            hex::encode(self.node_id().0)
        );

        let peers = self.peers.clone();
        let blockchain = self.blockchain.clone();
        let is_running = self.is_running.clone();
        let quic_connections = self.peer_quic_connections.clone();
        let gossip_streams = self.peer_gossip_streams.clone();
        // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
        let orphan_pool = self.orphan_pool.clone();
        let mining_manager = self.mining_manager.clone();
        let peer_connect_tx = self.peer_connect_tx.clone();
        let peer_scores = self.peer_scores.clone();
        let max_peers = self.max_peers;
        let listen_addr = self.listen_addr;
        let tx_seen = self.tx_seen.clone();
        let block_seen = self.block_seen.clone();
        let peer_count_atomic = self.peer_count_atomic.clone();
        // Partition detection fields
        let partition_detected = self.partition_detected.clone();
        let partition_start = self.partition_start.clone();
        let last_block_received = self.last_block_received.clone();
        let local_tip_height = self.local_tip_height.clone();
        // Advertise address for handshake
        let _advertise_addr = self.advertise_addr.clone();
        // Peer identities for TOFU tracking
        let peer_identities = self.peer_identities.clone();
        // Peer exchange fields
        let peer_advertised_addrs = self.peer_advertised_addrs.clone();
        let peer_request_peers_time = self.peer_request_peers_time.clone();
        // Subnet diversity tracking
        let subnet_peer_counts = self.subnet_peer_counts.clone();
        // Connection type tracking (eclipse attack prevention)
        let connection_types = self.connection_types.clone();
        // Jaccard Sybil detection
        let peer_exchange_lists = self.peer_exchange_lists.clone();
        let cached_fanout_peers = self.cached_fanout_peers.clone();
        let sync_wanted = self.sync_wanted.clone();
        let tx_relay = self.ctx.tx_relay.clone();
        let block_requests = self.ctx.block_requests.clone();
        let sync_reply_slots = self.ctx.sync_reply_slots.clone();
        let peers_asked = self.ctx.peers_asked.clone();
        let forks = self.ctx.forks;
        // Shutdown signal for graceful shutdown
        let mut shutdown_rx = self.shutdown_rx.clone();

        // Settles which connection to keep when a peer is connected twice.
        let own_id = self.node_id();
        let pinned_peers = self.pinned_peers.clone();
        // Inbound connections arrive here only after the peer proved its node identity.
        let mut authenticated =
            crate::quic_transport::spawn_acceptor(endpoint.clone(), self.identity.clone());

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    conn = authenticated.recv() => {
                        match conn {
                            Some((connection, peer_node_id)) => {
                                let addr = connection.remote_address();

                                // Check if peer is banned before accepting connection or evicting another peer
                                {
                                    let scores = peer_scores.read().await;
                                    if is_peer_banned(&scores, &addr) {
                                        warn!("Rejecting connection from banned peer {}", addr);
                                        // Connection will be dropped when it goes out of scope
                                        continue;
                                    }
                                }

                                // Before the connection is recorded, so a refused one never
                                // replaces a connection that is kept: this node reached by
                                // another address, a pinned peer (D5-4) proving another
                                // node ID, or one address past its connection limit.
                                let pinned = pinned_peers.read().await.get(&addr).copied();
                                let refusal = if peer_node_id == own_id {
                                    Some((SELF_CONNECTION_CLOSE, "it proved this node's own node ID"))
                                } else if pinned.is_some_and(|pinned| pinned != peer_node_id) {
                                    Some((PIN_MISMATCH_CLOSE, "its node ID does not match the pin"))
                                } else if ip_is_full(addr, quic_connections.lock().await.keys().copied()) {
                                    Some((IP_FULL_CLOSE, "its IP address has the most connections allowed"))
                                } else {
                                    None
                                };
                                if let Some((code, reason)) = refusal {
                                    warn!("Rejecting connection from {} (node {}): {}", addr, hex::encode(peer_node_id.0), reason);
                                    connection.close(code.into(), reason.as_bytes());
                                    continue;
                                }

                                // Check global peer limit (memory budgeting)
                                {
                                    let current = peers.read().await.len();
                                    if current >= MAX_TOTAL_PEERS {
                                        // Try to evict lowest-reputation peer to make room
                                        let evicted = evict_lowest_peer(&peers, &gossip_streams, &peer_scores, &peer_count_atomic, &connection_types, &subnet_peer_counts, &quic_connections).await;
                                        if evicted.is_none() {
                                            warn!("Rejecting connection from {}: global peer limit reached ({} >= {})", addr, current, MAX_TOTAL_PEERS);
                                            continue;
                                        }
                                    }
                                }

                                // One connection per peer. When both nodes dial each other at
                                // once, both keep the same one, and a peer that restarted
                                // replaces its stale connection (`keep_new_connection`).
                                // Recorded now, so a connection that authenticates at the
                                // same moment sees this one.
                                let replacing = match register_connection(
                                    &quic_connections,
                                    &connection_types,
                                    addr,
                                    &connection,
                                    false,
                                    &own_id,
                                    &peer_node_id,
                                )
                                .await
                                {
                                    Registration::New => false,
                                    Registration::Replaced(old) => {
                                        if let Some(old) = old {
                                            debug!("Inbound from {} replaces the open connection", addr);
                                            old.close(DUPLICATE_CONNECTION_CLOSE.into(), b"duplicate connection");
                                        }
                                        true
                                    }
                                    Registration::Refused(kept) => {
                                        debug!("Keeping the open connection to {}; closing the inbound one", addr);
                                        connection.close(DUPLICATE_CONNECTION_CLOSE.into(), b"duplicate connection");
                                        probe_kept_connection(kept, addr, peer_connect_tx.clone());
                                        continue;
                                    }
                                };

                                // Check subnet diversity limit (eclipse attack prevention).
                                // A replacement keeps the counted peer's place.
                                if let Some(prefix) = subnet_prefix_16(&addr).filter(|_| !replacing) {
                                    let mut subnet_counts = subnet_peer_counts.write().await;
                                    let current_count = subnet_counts.get(&prefix).copied().unwrap_or(0);
                                    if current_count >= MAX_PEERS_PER_SUBNET_16 {
                                        drop(subnet_counts);
                                        unregister_connection(&quic_connections, &connection_types, addr, &connection).await;
                                        warn!("Rejecting connection from {}: /16 subnet {}.{}.0.0/16 already has {} peers (max {})",
                                              addr, prefix[0], prefix[1], current_count, MAX_PEERS_PER_SUBNET_16);
                                        continue;
                                    }
                                    // Increment subnet counter
                                    subnet_counts.insert(prefix, current_count + 1);
                                    debug!("Accepted peer from /16 subnet {}.{}.0.0/16 (count: {})",
                                           prefix[0], prefix[1], current_count + 1);
                                }

                                // Check inbound slot limit (eclipse attack prevention)
                                // Localhost connections are exempt for testing
                                if let Some(max) = max_peers.filter(|_| !replacing) {
                                    let max_inbound = inbound_slots(max as usize);
                                    let conn_types = connection_types.read().await;
                                    let inbound_count = conn_types.values().filter(|&&t| t == ConnectionType::Inbound).count();
                                    drop(conn_types);

                                    // Only enforce slot limit for non-localhost connections
                                    let is_localhost = match addr.ip() {
                                        std::net::IpAddr::V4(ip) => ip.octets()[0] == 127,
                                        std::net::IpAddr::V6(_) => false,
                                    };

                                    if !is_localhost && inbound_count >= max_inbound {
                                        unregister_connection(&quic_connections, &connection_types, addr, &connection).await;
                                        warn!("Rejecting inbound connection from {}: inbound slots full ({}/{})",
                                              addr, inbound_count, max_inbound);
                                        // Decrement subnet counter since we incremented it above
                                        if let Some(prefix) = subnet_prefix_16(&addr) {
                                            let mut subnet_counts = subnet_peer_counts.write().await;
                                            if let Some(count) = subnet_counts.get_mut(&prefix) {
                                                *count = count.saturating_sub(1);
                                                if *count == 0 {
                                                    subnet_counts.remove(&prefix);
                                                }
                                            }
                                        }
                                        continue;
                                    }
                                }

                                // Check if we need to evict a peer to make room
                                if let Some(max) = max_peers.filter(|_| !replacing) {
                                    let current = peers.read().await.len();
                                    if current >= max as usize {
                                        evict_lowest_peer(&peers, &gossip_streams, &peer_scores, &peer_count_atomic, &connection_types, &subnet_peer_counts, &quic_connections).await;
                                    }
                                }

                                // Count the peer when its first connection is recorded. A
                                // replacement keeps the count. `peers` may already hold the
                                // address: startup adds saved peers there uncounted.
                                peers.write().await.insert(addr);
                                if !replacing {
                                    peer_count_atomic.fetch_add(1, Ordering::Relaxed);
                                }
                                peer_scores.write().await.insert(addr, PeerScore::default());
                                // Not saved: only peers this node dialled are redialled after
                                // a restart. This one dials again itself, and its address may
                                // be a NAT port that will not answer.

                                // Log peer diversity after accepting new peer
                                {
                                    let connected: Vec<SocketAddr> =
                                        quic_connections.lock().await.keys().copied().collect();
                                    log_peer_diversity(&connected);
                                }

                                info!("Peer {} authenticated as node {}", addr, hex::encode(peer_node_id));
                                // Entries of peers since gone are dropped here, so the map
                                // does not grow by one for every connection ever made.
                                {
                                    let connected = peers.read().await;
                                    let mut identities = peer_identities.write().await;
                                    identities.retain(|a, _| connected.contains(a));
                                    identities.insert(addr, peer_node_id);
                                }

                                // Spawn the connection stream handler immediately
                                // This handler accepts ALL streams (gossip, sync) in a single loop
                                // to avoid the race condition where sync streams arrive before gossip handshake completes
                                debug!("Spawning connection stream handler for {}", addr);

                                // Create NetworkContext for the handler
                                let ctx = Arc::new(NetworkContext {
                                    blockchain: blockchain.clone(),
                                    peers: peers.clone(),
                                    peer_count_atomic: peer_count_atomic.clone(),
                                    listen_addr,
                                    is_running: is_running.clone(),
                                    gossip_streams: gossip_streams.clone(),
                                    orphan_pool: orphan_pool.clone(),
                                    mining_manager: mining_manager.clone(),
                                    peer_connect_tx: peer_connect_tx.clone(),
                                    peer_scores: peer_scores.clone(),
                                    max_peers,
                                    tx_seen: tx_seen.clone(),
                                    block_seen: block_seen.clone(),
                                    partition_detected: partition_detected.clone(),
                                    partition_start: partition_start.clone(),
                                    last_block_received: last_block_received.clone(),
                                    local_tip_height: local_tip_height.clone(),
                                    peer_advertised_addrs: peer_advertised_addrs.clone(),
                                    peer_request_peers_time: peer_request_peers_time.clone(),
                                    subnet_peer_counts: subnet_peer_counts.clone(),
                                    connection_types: connection_types.clone(),
                                    peer_exchange_lists: peer_exchange_lists.clone(),
                                    peers_asked: peers_asked.clone(),
                                    quic_connections: quic_connections.clone(),
                                    cached_fanout_peers: cached_fanout_peers.clone(),
                                    sync_wanted: sync_wanted.clone(),
                                    sync_reply_slots: sync_reply_slots.clone(),
                                    tx_relay: tx_relay.clone(),
                                    block_requests: block_requests.clone(),
                                    forks,
                                });

                                let connection_clone = connection.clone();

                                tokio::spawn(async move {
                                    handle_connection_streams(
                                        connection_clone,
                                        addr,
                                        ctx,
                                    ).await;
                                });
                            }
                            None => {
                                // Endpoint closed, exit loop
                                break;
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        info!("Network shutting down gracefully");
                        break;
                    }
                }
            }
        });

        Ok(())
    }

    /// Stops the network layer.
    pub async fn stop(&self) {
        *self.is_running.write().await = false;
    }

    /// Shuts down the network layer gracefully. Every connection is closed and the
    /// QUIC endpoint released: peers drop this node at once instead of holding a
    /// dead connection until it times out, and the port is free for a node started
    /// again in the same process. Without this, the old socket stayed bound (the
    /// socket allows address reuse), so a node restarted in-process shared its port
    /// with the dead one, missed its handshake replies and could not reconnect.
    pub async fn shutdown(&self) {
        info!("Network shutdown requested");
        let _ = self.shutdown_tx.send(true);
        if let Some(endpoint) = self.quic_endpoint.write().await.take() {
            endpoint.close(SHUTDOWN_CLOSE.into(), b"node shutting down");
            // Give the close frames a moment to leave, without holding shutdown up.
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(2), endpoint.wait_idle()).await;
        }
    }

    /// Starts the periodic peer exchange task (runs every 5 minutes).
    pub fn start_periodic_peer_exchange(&self) {
        let peers = self.peers.clone();
        let peer_gossip_streams = self.peer_gossip_streams.clone();
        let peer_scores = self.peer_scores.clone();
        let recent_request_peers = self.recent_request_peers.clone();
        let peers_asked = self.ctx.peers_asked.clone();
        let is_running = self.is_running.clone();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(90)); // 90 seconds
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;

                if !*is_running.read().await {
                    break;
                }

                // BPR-008: Cleanup expired bans
                {
                    let mut scores = peer_scores.write().await;
                    let now = Instant::now();
                    scores.retain(|addr, score| {
                        if let Some(banned_until) = score.banned_until {
                            if banned_until <= now {
                                info!("Ban expired for peer {}", addr);
                                // Clear the ban but keep the peer entry
                                score.banned_until = None;
                                score.ban_reason = None;
                                // Reset invalid counters on ban expiry
                                score.invalid_messages = 0;
                                score.invalid_blocks = 0;
                                score.invalid_txs = 0;
                            }
                        }
                        true // Keep all entries
                    });
                    // IP addresses keep their limits only while they matter
                    scores.prune_ips(now);
                }

                // Log peer reputation scores periodically with freshness and novelty stats
                {
                    // `peers` before `peer_scores`, as in `evict_lowest_peer`.
                    let connected_peers = peers.read().await;
                    let scores = peer_scores.read().await;
                    for &peer_addr in connected_peers.iter() {
                        if let Some(score) = scores.get(&peer_addr) {
                            let freshness_total =
                                score.stale_blocks.saturating_add(score.fresh_blocks);
                            let freshness_pct = if freshness_total > 0 {
                                (score.fresh_blocks as f64 / freshness_total as f64) * 100.0
                            } else {
                                0.0
                            };

                            let novelty_total =
                                score.novel_blocks.saturating_add(score.duplicate_blocks);
                            let novelty_pct = if novelty_total > 0 {
                                (score.novel_blocks as f64 / novelty_total as f64) * 100.0
                            } else {
                                0.0
                            };

                            info!(
                                "Peer {} stats: reputation={:.1}, fresh={}/{} ({:.0}%), novelty={:.0}%",
                                peer_addr,
                                score.reputation(),
                                score.fresh_blocks,
                                freshness_total,
                                freshness_pct,
                                novelty_pct
                            );

                            debug!(
                                "Peer {} details: blocks={}/{}, latency={}ms, stale={}, novel={}/{}",
                                peer_addr,
                                score.blocks_delivered,
                                score.blocks_delivered + score.invalid_blocks,
                                score.latency_ms.map(|l| l.to_string()).unwrap_or_else(|| "N/A".to_string()),
                                score.stale_blocks,
                                score.novel_blocks,
                                novelty_total
                            );
                        }
                    }
                }

                // Clear recent request peers set every 5 minutes
                recent_request_peers.write().await.clear();

                // Get connected peers
                let connected: Vec<SocketAddr> = peers.read().await.iter().copied().collect();
                if connected.is_empty() {
                    continue;
                }

                // === Send pings to all peers for latency measurement ===
                // Each peer gets a UNIQUE nonce to correctly match pong responses
                {
                    let now = Instant::now();

                    // Generate unique nonces per peer and record timestamps
                    let peer_nonces: HashMap<SocketAddr, u64> = connected
                        .iter()
                        .map(|&addr| (addr, rand::random::<u64>()))
                        .collect();

                    // Update ping timestamps and nonces for all peers
                    {
                        let mut scores = peer_scores.write().await;
                        for &peer_addr in &connected {
                            if let Some(score) = scores.get_mut(&peer_addr) {
                                score.ping_sent_at = Some(now);
                                score.pending_ping_nonce = peer_nonces.get(&peer_addr).copied();
                            }
                        }
                    }

                    // Send authenticated ping to each peer with their unique nonce
                    for &peer_addr in &connected {
                        let nonce = match peer_nonces.get(&peer_addr) {
                            Some(&n) => n,
                            None => continue,
                        };

                        let ping = NetworkMessage::Ping { nonce };
                        let authenticated = timestamped(ping);
                        if let Ok(data) = bincode::serialize(&authenticated) {
                            let _ = write_gossip(
                                &peer_gossip_streams,
                                peer_addr,
                                MSG_FRAME_PLAINTEXT,
                                &data,
                            )
                            .await;
                        }
                    }
                    debug!(
                        "Periodic latency ping sent to {} peers with unique nonces",
                        connected.len()
                    );
                }

                // Pick a random connected peer that we haven't requested from recently
                let mut target_peer = None;
                let recent = recent_request_peers.read().await;
                for peer in &connected {
                    if !recent.contains(peer) {
                        target_peer = Some(*peer);
                        break;
                    }
                }
                drop(recent);

                if let Some(peer_addr) = target_peer {
                    // Send RequestPeers to the selected peer
                    note_peers_asked(&peers_asked, &peers, peer_addr).await;
                    let request = NetworkMessage::RequestPeers;

                    let authenticated = timestamped(request);

                    if let Ok(data) = bincode::serialize(&authenticated) {
                        if let Ok(true) = write_gossip(
                            &peer_gossip_streams,
                            peer_addr,
                            MSG_FRAME_PLAINTEXT,
                            &data,
                        )
                        .await
                        {
                            debug!("Periodic peer exchange: sent RequestPeers to {}", peer_addr);
                            recent_request_peers.write().await.insert(peer_addr);
                        }
                    }
                }
            }
        });
    }

    /// Starts the background partition checker task (runs every 30 seconds).
    pub fn start_partition_checker(&self) {
        let partition_detected = self.partition_detected.clone();
        let partition_start = self.partition_start.clone();
        let last_block_received = self.last_block_received.clone();
        let is_running = self.is_running.clone();
        let peers = self.peers.clone();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;

                if !*is_running.read().await {
                    break;
                }

                let now = Instant::now();
                let last_block = *last_block_received.read().await;
                let elapsed_secs = now.duration_since(last_block).as_secs();
                let peer_count = peers.read().await.len();

                // Only check for partition if we have peers (can't be partitioned if alone)
                if peer_count > 0 && elapsed_secs >= PARTITION_DETECTION_THRESHOLD_SECS {
                    let already_detected = partition_detected.load(Ordering::Relaxed);

                    if !already_detected {
                        // New partition detection
                        partition_detected.store(true, Ordering::Relaxed);
                        *partition_start.write().await = Some(last_block);
                        warn!("[PARTITION] No new blocks received for {}s - possible network partition ({} peers connected)",
                                 elapsed_secs, peer_count);
                    }
                    // If already detected, just continue silently until recovery
                }
            }
        });
    }

    /// Connects to a peer at the specified address.
    ///
    /// # Arguments
    /// * `addr` - The socket address of the peer to connect to
    pub async fn connect_peer(&self, addr: SocketAddr) -> crate::error::BlockchainResult<()> {
        // A banned address is not dialled: peer exchange could otherwise bring it
        // straight back, and its messages would be refused anyway.
        if is_peer_banned(&*self.peer_scores.read().await, &addr) {
            return Err(crate::error::BlockchainError::Network(format!(
                "Not dialling {}: it is banned",
                addr
            )));
        }
        // Nor is this node's own configured address, which peer exchange hands back.
        // A dial that reaches this node any other way is refused once it proves this
        // node's ID (`try_connect_peer`).
        let own_public = self
            .public_ip
            .map(|ip| SocketAddr::new(ip, self.listen_addr.port()));
        let own_advertised = self.advertise_addr.as_deref().and_then(|a| a.parse().ok());
        if own_public == Some(addr) || own_advertised == Some(addr) {
            return Err(crate::error::BlockchainError::Network(format!(
                "Not dialling {}: it is this node's own address",
                addr
            )));
        }
        let result = self.try_connect_peer(addr).await;
        if result.is_err() {
            self.forget_saved_peer(addr).await;
        }
        result
    }

    /// Drop a saved peer that could not be dialled from the peer list, its score and
    /// storage. Startup puts every saved peer in `peers`, uncounted, and only a
    /// connection's cleanup took an address out again, so a saved peer that never
    /// answered stayed there: blocks and peer exchange went to it, and it was saved
    /// again for the next restart. Saved inbound peers are often a NAT source port
    /// that no longer answers; on the testnet each node kept 16 old ports of one
    /// home address. A configured peer is still redialled from the config.
    ///
    /// An address with a connection, live or closed, is left to that connection's
    /// cleanup, which keeps the peer count right. `peers` is locked first, so a
    /// connection recorded meanwhile finds the address gone and counts it.
    async fn forget_saved_peer(&self, addr: SocketAddr) {
        let mut peers = self.peers.write().await;
        if self.peer_quic_connections.lock().await.contains_key(&addr) || !peers.remove(&addr) {
            return;
        }
        drop(peers);
        self.peer_scores.write().await.remove(&addr);
        remove_persisted_peer(&self.blockchain, &addr).await;
        *self.cached_fanout_peers.write().await = None;
        info!("Dropped saved peer {}: it could not be dialled", addr);
    }

    /// Undo what `try_connect_peer` recorded for a dialled peer whose gossip stream
    /// could not be set up, and close the connection. Left behind, the peer kept an
    /// outbound place, which eviction never frees, and its counts until a restart.
    async fn undo_outbound_peer(&self, addr: SocketAddr, connection: &quinn::Connection) {
        // Clean up peer state
        let was_present = self.peers.write().await.remove(&addr);
        self.peer_scores.write().await.remove(&addr);
        unregister_connection(
            &self.peer_quic_connections,
            &self.connection_types,
            addr,
            &connection,
        )
        .await;
        // Remove from persisted peers
        remove_persisted_peer(&self.blockchain, &addr).await;
        // Invalidate fanout cache since peer list changed
        *self.cached_fanout_peers.write().await = None;
        if was_present {
            let prev = self.peer_count_atomic.load(Ordering::Relaxed);
            if prev > 0 {
                self.peer_count_atomic.fetch_sub(1, Ordering::Relaxed);
            }
        }
        if let Some(prefix) = subnet_prefix_16(&addr) {
            let mut subnet_counts = self.subnet_peer_counts.write().await;
            if let Some(count) = subnet_counts.get_mut(&prefix) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    subnet_counts.remove(&prefix);
                }
            }
        }
        connection.close(PEER_DROPPED_CLOSE.into(), b"dropped");
    }

    async fn try_connect_peer(&self, addr: SocketAddr) -> crate::error::BlockchainResult<()> {
        // Already connected: a second connection to the same address would replace the
        // stored one while the first one's tasks keep running, crossing streams and
        // pinned keys so the peer rejects every message. irondagd connects to each
        // --peer twice (bootstrap list and command line), which broke syncing.
        if let Some(existing) = self.peer_quic_connections.lock().await.get(&addr) {
            if existing.close_reason().is_none() {
                debug!(
                    "Already connected to {}, keeping the existing connection",
                    addr
                );
                return Ok(());
            }
        }

        // Check outbound slot limit (eclipse attack prevention)
        // Localhost connections are exempt for testing
        if let Some(max) = self.max_peers {
            let max_outbound = outbound_slots(max as usize);
            let conn_types = self.connection_types.read().await;
            let outbound_count = conn_types
                .values()
                .filter(|&&t| t == ConnectionType::Outbound)
                .count();
            drop(conn_types);

            // Only enforce slot limit for non-localhost connections
            let is_localhost = match addr.ip() {
                std::net::IpAddr::V4(ip) => ip.octets()[0] == 127,
                std::net::IpAddr::V6(_) => false,
            };

            if !is_localhost && outbound_count >= max_outbound {
                return Err(crate::error::BlockchainError::Network(format!(
                    "Outbound slot limit reached ({}/{}), cannot connect to {}",
                    outbound_count, max_outbound, addr
                )));
            }

            // Also check total peer limit
            let current = self.peers.read().await.len();
            if current >= max as usize {
                if self.evict_lowest_scoring_peer().await.is_none() {
                    return Err(crate::error::BlockchainError::Network(format!(
                        "Max peers limit reached ({}/{}), cannot connect to {}",
                        current, max, addr
                    )));
                }
            }
        }

        // Check subnet diversity limit (eclipse attack prevention)
        if let Some(prefix) = subnet_prefix_16(&addr) {
            let mut subnet_counts = self.subnet_peer_counts.write().await;
            let current_count = subnet_counts.get(&prefix).copied().unwrap_or(0);
            if current_count >= MAX_PEERS_PER_SUBNET_16 {
                return Err(crate::error::BlockchainError::Network(format!(
                    "Subnet limit reached for {}.{}.0.0/16 ({} peers max), cannot connect to {}",
                    prefix[0], prefix[1], MAX_PEERS_PER_SUBNET_16, addr
                )));
            }
            // Increment subnet counter
            subnet_counts.insert(prefix, current_count + 1);
            debug!(
                "Outbound peer from /16 subnet {}.{}.0.0/16 (count: {})",
                prefix[0],
                prefix[1],
                current_count + 1
            );
        }

        // Try to connect with retry logic using QUIC
        let mut attempts = 0;
        const MAX_ATTEMPTS: u32 = 3;
        const RETRY_DELAY_MS: u64 = 2000;

        // Get the QUIC endpoint
        let endpoint = self.quic_endpoint.read().await.clone();
        let endpoint = match endpoint {
            Some(ep) => ep,
            None => {
                return Err(crate::error::BlockchainError::Network(
                    "QUIC endpoint not initialized - call start() first".to_string(),
                ));
            }
        };

        let (connection, peer_node_id) = loop {
            match crate::quic_transport::connect_to_peer(&endpoint, addr, &self.identity).await {
                Ok(authenticated) => break authenticated,
                Err(e) => {
                    // Convert error to string immediately to avoid holding non-Send type across await
                    let error_msg = {
                        let e = e;
                        format!("{}", e)
                    }; // e is dropped here
                    attempts += 1;
                    if attempts >= MAX_ATTEMPTS {
                        error!(
                            "Failed to connect to {} after {} attempts: {}",
                            addr, attempts, error_msg
                        );
                        // Decrement subnet counter since we incremented it above
                        if let Some(prefix) = subnet_prefix_16(&addr) {
                            let mut subnet_counts = self.subnet_peer_counts.write().await;
                            if let Some(count) = subnet_counts.get_mut(&prefix) {
                                *count = count.saturating_sub(1);
                                if *count == 0 {
                                    subnet_counts.remove(&prefix);
                                }
                            }
                        }
                        return Err(crate::error::BlockchainError::Network(format!(
                            "Failed to connect to {}: {}",
                            addr, error_msg
                        )));
                    }
                    // Retry silently
                    tokio::time::sleep(tokio::time::Duration::from_millis(RETRY_DELAY_MS)).await;
                }
            }
        };

        // Peer pinning (D5-4): a pinned peer that proves another node ID is dropped
        // here, before the handshake, so nothing it sends is read. So is a peer that
        // proves this node's own ID: this node, reached at another address.
        let refusal = if peer_node_id == self.node_id() {
            Some((
                SELF_CONNECTION_CLOSE,
                &b"connected to itself"[..],
                format!("{} proved this node's own node ID", addr),
            ))
        } else {
            match self.pinned_node_id(addr).await {
                Some(pinned) if pinned != peer_node_id => Some((
                    PIN_MISMATCH_CLOSE,
                    &b"node ID does not match the pin"[..],
                    format!(
                        "{} proved node {}, not the pinned node {}",
                        addr,
                        hex::encode(peer_node_id.0),
                        hex::encode(pinned.0)
                    ),
                )),
                _ => None,
            }
        };
        if let Some((code, reason, message)) = refusal {
            warn!("Dropping {}: {}", addr, message);
            connection.close(code.into(), reason);
            if let Some(prefix) = subnet_prefix_16(&addr) {
                let mut subnet_counts = self.subnet_peer_counts.write().await;
                if let Some(count) = subnet_counts.get_mut(&prefix) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        subnet_counts.remove(&prefix);
                    }
                }
            }
            return Err(crate::error::BlockchainError::Network(message));
        }

        // One connection per peer (`register_connection`). The peer may have dialled
        // this node while this dial was authenticating.
        let registration = register_connection(
            &self.peer_quic_connections,
            &self.connection_types,
            addr,
            &connection,
            true,
            &self.node_id(),
            &peer_node_id,
        )
        .await;
        let first_connection = matches!(registration, Registration::New);
        if !first_connection {
            // The peer already holds its subnet place; this dial counted it again.
            if let Some(prefix) = subnet_prefix_16(&addr) {
                let mut subnet_counts = self.subnet_peer_counts.write().await;
                if let Some(count) = subnet_counts.get_mut(&prefix) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        subnet_counts.remove(&prefix);
                    }
                }
            }
        }
        match registration {
            Registration::New => {}
            Registration::Replaced(old) => {
                if let Some(old) = old {
                    debug!("Connection to {} replaces the open one", addr);
                    old.close(DUPLICATE_CONNECTION_CLOSE.into(), b"duplicate connection");
                }
            }
            Registration::Refused(kept) => {
                debug!(
                    "Keeping the open connection to {}; closing the one just dialled",
                    addr
                );
                connection.close(DUPLICATE_CONNECTION_CLOSE.into(), b"duplicate connection");
                probe_kept_connection(kept, addr, self.peer_connect_tx.clone());
                return Ok(());
            }
        }

        // Count the peer when its first connection is recorded (see the inbound
        // path: `peers` may already hold a saved peer, uncounted).
        self.peers.write().await.insert(addr);
        if first_connection {
            self.peer_count_atomic.fetch_add(1, Ordering::Relaxed);
        }
        self.peer_scores
            .write()
            .await
            .insert(addr, PeerScore::default());
        // Invalidate fanout cache since peer list changed
        *self.cached_fanout_peers.write().await = None;
        debug!("QUIC connection established to {}", addr);
        // Persist peer for reconnection on restart
        persist_peer(&self.blockchain, &addr, &peer_node_id).await;

        info!(
            "Peer {} authenticated as node {}",
            addr,
            hex::encode(peer_node_id)
        );
        {
            let connected = self.peers.read().await;
            let mut identities = self.peer_identities.write().await;
            identities.retain(|a, _| connected.contains(a));
            identities.insert(addr, peer_node_id);
        }

        // Log peer diversity after connecting to new peer
        {
            let connected: Vec<SocketAddr> = self
                .peer_quic_connections
                .lock()
                .await
                .keys()
                .copied()
                .collect();
            log_peer_diversity(&connected);
        }

        // Open a bidirectional gossip stream
        let (mut send_stream, recv_stream) = match connection.open_bi().await {
            Ok(streams) => streams,
            Err(e) => {
                if connection_replaced(&self.peer_quic_connections, addr, &connection).await {
                    debug!("Connection to {} was replaced by the peer's own dial", addr);
                    return Ok(());
                }
                warn!("Failed to open gossip stream to {}: {}", addr, e);
                self.undo_outbound_peer(addr, &connection).await;
                return Err(crate::error::BlockchainError::Network(format!(
                    "Failed to open gossip stream to {}: {}",
                    addr, e
                )));
            }
        };

        // Write stream type byte for gossip
        if let Err(e) = send_stream.write_all(&[STREAM_TYPE_GOSSIP]).await {
            if connection_replaced(&self.peer_quic_connections, addr, &connection).await {
                debug!("Connection to {} was replaced by the peer's own dial", addr);
                return Ok(());
            }
            warn!("Failed to write stream type byte to {}: {}", addr, e);
            self.undo_outbound_peer(addr, &connection).await;
            return Err(crate::error::BlockchainError::Network(format!(
                "Failed to write stream type byte to {}: {}",
                addr, e
            )));
        }

        // Send handshake immediately after connection.
        // Determine advertise address with priority: config > public_ip > auto-detect > localhost fallback
        let advertise_addr = if let Some(config_advertise) = &self.advertise_addr {
            // Use explicitly configured advertise address
            debug!("Using configured advertise address: {}", config_advertise);
            config_advertise.clone()
        } else if let Some(public_ip) = self.public_ip {
            // Use explicitly configured public IP
            let addr = format!("{}:{}", public_ip, self.listen_addr.port());
            debug!("Using configured public IP: {}", addr);
            addr
        } else if self.listen_addr.ip().is_unspecified() {
            // Try auto-detection for 0.0.0.0 bind
            if let Some(detected_ip) = detect_public_ip() {
                let detected_addr = format!("{}:{}", detected_ip, self.listen_addr.port());
                debug!("Auto-detected advertise address: {}", detected_addr);
                detected_addr
            } else {
                // Fallback to localhost
                let fallback = format!("127.0.0.1:{}", self.listen_addr.port());
                warn!("Could not detect public IP; advertising as {}. Use --advertise or --public-ip to set manually.", fallback);
                fallback
            }
        } else {
            // Use listen_addr directly if it's a specific IP
            self.listen_addr.to_string()
        };
        let handshake = NetworkMessage::Handshake {
            listen_addr: advertise_addr,
            capabilities: local_capabilities(&self.ctx.forks),
        };

        let authenticated = timestamped(handshake);
        let data = bincode::serialize(&authenticated)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;
        // Protocol v2: Send with frame byte (0x00 = plaintext)
        let total_len = 1 + data.len();
        let sent = async {
            send_stream
                .write_u32(total_len as u32)
                .await
                .map_err(|e| format!("Failed to send handshake length to {}: {}", addr, e))?;
            send_stream
                .write_u8(MSG_FRAME_PLAINTEXT)
                .await
                .map_err(|e| format!("Failed to send handshake frame byte to {}: {}", addr, e))?;
            send_stream
                .write_all(&data)
                .await
                .map_err(|e| format!("Failed to send handshake to {}: {}", addr, e))
        }
        .await;
        if let Err(msg) = sent {
            if connection_replaced(&self.peer_quic_connections, addr, &connection).await {
                debug!("Connection to {} was replaced by the peer's own dial", addr);
                return Ok(());
            }
            warn!("{}", msg);
            self.undo_outbound_peer(addr, &connection).await;
            return Err(crate::error::BlockchainError::Network(msg));
        }

        debug!("Sent handshake to {}", addr);

        // Send RequestPeers to discover more peers from this new connection
        note_peers_asked(&self.ctx.peers_asked, &self.peers, addr).await;
        let request_peers_msg = NetworkMessage::RequestPeers;
        if let Ok(data) = bincode::serialize(&timestamped(request_peers_msg)) {
            // Protocol v2: Send with frame byte (0x00 = plaintext)
            let total_len = 1 + data.len();
            if let Err(e) = send_stream.write_u32(total_len as u32).await {
                warn!("Failed to send RequestPeers length to {}: {}", addr, e);
            } else if let Err(e) = send_stream.write_u8(MSG_FRAME_PLAINTEXT).await {
                warn!("Failed to send RequestPeers frame byte to {}: {}", addr, e);
            } else if let Err(e) = send_stream.write_all(&data).await {
                warn!("Failed to send RequestPeers to {}: {}", addr, e);
            } else {
                debug!("Sent RequestPeers to {}", addr);
            }
        }

        // Wrap streams for storage and handle_peer
        let gossip_stream: GossipStream = Arc::new(Mutex::new(send_stream));

        // Store the gossip stream
        self.peer_gossip_streams
            .lock()
            .await
            .insert(addr, gossip_stream.clone());

        // Pass send_stream Arc and recv_stream to handle_peer
        let stored_send = gossip_stream.clone();
        let stored_recv = recv_stream;

        // Use ctx for handle_connection_streams and handle_peer
        let ctx = self.ctx.clone();

        // Spawn incoming stream handler for all stream types (gossip, sync)
        let conn_id = connection.stable_id();
        let connection_clone = connection.clone();
        let ctx_for_streams = ctx.clone();
        let addr_for_streams = addr;
        tokio::spawn(async move {
            handle_connection_streams(connection_clone, addr_for_streams, ctx_for_streams).await;
        });

        tokio::spawn(async move {
            handle_peer(stored_send, stored_recv, addr, ctx, conn_id).await;
        });

        // The node's sync task checks the new peer's tip and syncs if it is ahead
        // (D3b-5).
        self.sync_wanted.lock().await.insert(addr);

        Ok(())
    }

    /// Broadcasts a block to peers with fanout-based relay.
    ///
    /// # Arguments
    /// * `block` - The block to broadcast
    /// * `is_own_block` - If true, broadcasts to all peers; if false, uses compact block format
    pub async fn broadcast_block(
        &self,
        block: &Block,
        is_own_block: bool,
    ) -> crate::error::BlockchainResult<()> {
        // A block this node mined is already in its chain. Without this the tip height
        // moved only for blocks from peers, so after a run of its own blocks the next
        // peer block looked many blocks ahead and was logged as a partition.
        if is_own_block {
            self.local_tip_height
                .fetch_max(block.header.block_number, Ordering::Relaxed);
        }

        // Mark block as seen before broadcasting (atomic insert + cleanup)
        {
            let mut block_seen = self.block_seen.write().await;
            block_seen.insert(block.hash, Instant::now());
            // Evict old entries if cache is full
            evict_seen_cache(&mut block_seen, 10_000);
        }

        let peers = self.peers.read().await;
        let peer_count = peers.len();

        if peers.is_empty() {
            // No peers - silently skip broadcast
            return Ok(());
        }

        // Determine which peers to broadcast to based on is_own_block
        let selected_peers: Vec<SocketAddr> = if is_own_block {
            // Own-mined blocks: broadcast to ALL peers (critical path)
            debug!(
                "[BROADCAST_BLOCK] Broadcasting own-mined block #{} to ALL {} peers",
                block.header.block_number, peer_count
            );
            // Release the peers lock before the writes, which record their results
            // under the peer scores lock: holding both lets a task that takes them
            // in the other order deadlock the broadcast.
            let all = peers.iter().copied().collect();
            drop(peers);
            all
        } else {
            // Relayed blocks: use sqrt-based fanout with adaptive increase for stale blocks
            // Stale blocks (>10 blocks behind tip) get doubled fanout to help lagging nodes converge
            let local_tip = self.local_tip_height.load(Ordering::Relaxed);
            let block_height = block.header.block_number;
            let is_stale = local_tip.saturating_sub(block_height) > 10;

            let base_fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);
            let fanout = if is_stale {
                std::cmp::min(peer_count, base_fanout * 2) // Double fanout for stale blocks
            } else {
                base_fanout
            };

            // Release the peers lock before calling select_peers_for_fanout
            drop(peers);

            // Use latency-aware peer selection for relay
            let selected = self.select_peers_for_fanout(fanout).await;
            if is_stale {
                debug!("[BROADCAST_BLOCK] Relaying stale block #{} to {}/{} peers (2x fanout for convergence)",
                         block.header.block_number, selected.len(), peer_count);
            } else {
                debug!(
                    "[BROADCAST_BLOCK] Relaying block #{} to {}/{} peers (sqrt fanout)",
                    block.header.block_number,
                    selected.len(),
                    peer_count
                );
            }
            selected
        };

        // For own-mined blocks, send full block to all peers
        // For relayed blocks, try compact block format first
        if is_own_block {
            let message = NetworkMessage::NewBlock {
                block: block.clone(),
            };

            let authenticated = timestamped(message);
            let data = bincode::serialize(&authenticated)
                .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;

            // Check message size
            if data.len() > MAX_MESSAGE_SIZE {
                return Err(crate::error::BlockchainError::Network(format!(
                    "Message size {} exceeds maximum {}",
                    data.len(),
                    MAX_MESSAGE_SIZE
                )));
            }

            // Send via the stored QUIC gossip streams, to all selected peers at once
            for (peer_addr, result) in write_gossip_to_all(
                &self.peer_gossip_streams,
                &selected_peers,
                MSG_FRAME_PLAINTEXT,
                &data,
            )
            .await
            {
                match result {
                    Ok(true) => self.record_send_success(peer_addr).await,
                    Ok(false) => {
                        let connection = self.get_peer_connection(peer_addr).await;
                        if is_live(connection.as_ref()) {
                            warn!(
                                "No gossip stream to {}: own block #{} not sent to it",
                                peer_addr, block.header.block_number
                            );
                        } else {
                            debug!(
                                "Not connected to {}: own block #{} not sent to it",
                                peer_addr, block.header.block_number
                            );
                        }
                    }
                    Err(e) => {
                        self.record_send_failure(peer_addr).await;
                        warn!("Failed to send block to {}: {}", peer_addr, e);
                    }
                }
            }
        } else {
            // Relayed blocks: use compact block format for bandwidth efficiency
            // Get mempool hashes for compact block creation
            let mempool_hashes =
                if let Some(mining_mgr) = self.mining_manager.as_ref().and_then(Weak::upgrade) {
                    mining_mgr
                        .pooled_among(block.transactions.iter().map(|tx| tx.hash))
                        .await
                } else {
                    // No mining manager - fall back to full block
                    return self.broadcast_full_block(block, &selected_peers).await;
                };

            // Create compact block
            let compact_block = sync::CompactBlock::from_block(block, &mempool_hashes);

            let message = NetworkMessage::NewCompactBlock { compact_block };
            let authenticated = timestamped(message);
            let data = bincode::serialize(&authenticated)
                .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;

            // Check message size - if too large, fall back to full block
            if data.len() > MAX_MESSAGE_SIZE {
                return self.broadcast_full_block(block, &selected_peers).await;
            }

            for (peer_addr, result) in write_gossip_to_all(
                &self.peer_gossip_streams,
                &selected_peers,
                MSG_FRAME_PLAINTEXT,
                &data,
            )
            .await
            {
                match result {
                    Ok(true) => self.record_send_success(peer_addr).await,
                    Ok(false) => {}
                    Err(e) => {
                        self.record_send_failure(peer_addr).await;
                        warn!("Failed to send compact block to {}: {}", peer_addr, e);
                    }
                }
            }
        }

        Ok(())
    }

    /// Broadcast a full block to a specific set of peers (fallback for compact block failures)
    async fn broadcast_full_block(
        &self,
        block: &Block,
        selected_peers: &[SocketAddr],
    ) -> crate::error::BlockchainResult<()> {
        let message = NetworkMessage::NewBlock {
            block: block.clone(),
        };
        let authenticated = timestamped(message);
        let data = bincode::serialize(&authenticated)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;

        if data.len() > MAX_MESSAGE_SIZE {
            return Err(crate::error::BlockchainError::Network(format!(
                "Message size {} exceeds maximum {}",
                data.len(),
                MAX_MESSAGE_SIZE
            )));
        }

        for &peer_addr in selected_peers {
            // Use send_to_peer which properly handles frame bytes
            if let Err(e) = self.send_to_peer(&peer_addr, &data).await {
                warn!("Failed to send full block to {}: {}", peer_addr, e);
            }
        }

        Ok(())
    }

    /// Whether this node has seen (received or broadcast) a transaction.
    #[cfg(test)]
    pub(crate) async fn has_seen_transaction(&self, hash: &Hash) -> bool {
        self.tx_seen.read().await.contains_key(hash)
    }

    /// Broadcasts a transaction to a subset of peers using fanout relay.
    pub async fn broadcast_transaction(
        &self,
        tx: &Transaction,
    ) -> crate::error::BlockchainResult<()> {
        // Mark transaction as seen before broadcasting (atomic insert + cleanup)
        {
            let mut tx_seen = self.tx_seen.write().await;
            tx_seen.insert(tx.hash, Instant::now());
            // Evict old entries if cache is full
            evict_seen_cache(&mut tx_seen, 10_000);
        }

        let peer_count = self.peers.read().await.len();
        debug!("[BROADCAST_TX] Peer count: {}", peer_count);
        if peer_count == 0 {
            warn!("[BROADCAST_TX] No peers to broadcast to");
            return Ok(());
        }

        // Calculate fanout: k = max(3, sqrt(peer_count))
        let fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);

        // Use latency-aware peer selection
        let selected_peers = self.select_peers_for_fanout(fanout).await;

        debug!(
            "[BROADCAST_TX] Latency-aware fanout: {}/{} peers",
            selected_peers.len(),
            peer_count
        );

        let message = NetworkMessage::NewTransaction {
            transaction: tx.clone(),
        };
        let authenticated = timestamped(message);
        let data = bincode::serialize(&authenticated)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;

        debug!(
            "[BROADCAST_TX] Serialized message size: {} bytes",
            data.len()
        );

        // Check message size
        if data.len() > MAX_MESSAGE_SIZE {
            return Err(crate::error::BlockchainError::Network(format!(
                "Message size {} exceeds maximum {}",
                data.len(),
                MAX_MESSAGE_SIZE
            )));
        }

        // Send to selected peers only
        // All selected peers at once, so a stalled peer does not hold up the rest.
        let data = &data;
        let sends = selected_peers.iter().map(|peer_addr| async move {
            debug!("[BROADCAST_TX] Attempting to send to peer: {}", peer_addr);
            (*peer_addr, self.send_to_peer(peer_addr, data).await)
        });
        for (peer_addr, result) in futures::future::join_all(sends).await {
            if let Err(e) = result {
                warn!(
                    "[BROADCAST_TX] Failed to send transaction to {}: {}",
                    peer_addr, e
                );
            } else {
                debug!(
                    "[BROADCAST_TX] Successfully sent transaction to {}",
                    peer_addr
                );
            }
        }

        Ok(())
    }

    /// Returns the number of connected peers (non-blocking).
    pub fn peer_count(&self) -> usize {
        self.peer_count_atomic.load(Ordering::Relaxed)
    }

    /// Open QUIC connections to peers: one per connected peer.
    pub async fn open_connection_count(&self) -> usize {
        self.peer_quic_connections
            .lock()
            .await
            .values()
            .filter(|c| c.close_reason().is_none())
            .count()
    }

    /// Blocks and bytes waiting in the orphan pool for a missing parent.
    pub async fn orphan_pool_size(&self) -> (usize, usize) {
        (
            self.orphan_pool.orphan_count().await,
            self.orphan_pool.stored_bytes().await,
        )
    }

    /// Returns the number of currently banned peers.
    pub async fn banned_count(&self) -> usize {
        let scores = self.peer_scores.read().await;
        scores.values().filter(|s| s.is_banned()).count()
    }

    /// Returns peer latency information for metrics.
    /// Returns a Vec of (peer_address, latency_ms) tuples.
    pub async fn get_peer_latencies_for_metrics(&self) -> Vec<(String, f64)> {
        let peers = self.peers.read().await;
        let scores = self.peer_scores.read().await;

        peers
            .iter()
            .filter_map(|&addr| {
                scores
                    .get(&addr)
                    .and_then(|s| s.latency_ms.map(|l| (addr.to_string(), l as f64)))
            })
            .collect()
    }

    /// Returns the list of connected peer addresses.
    pub async fn get_peers(&self) -> Vec<SocketAddr> {
        self.peers.read().await.iter().copied().collect()
    }

    /// The peers to save for the next start: every peer but those that dialled this
    /// node. An inbound peer dials again itself, and its address may be a NAT port
    /// that will not answer.
    pub async fn peers_to_save(&self) -> Vec<SocketAddr> {
        let types = self.connection_types.read().await;
        self.peers
            .read()
            .await
            .iter()
            .filter(|a| types.get(a) != Some(&ConnectionType::Inbound))
            .copied()
            .collect()
    }

    /// Ask the node's sync task to sync from this peer soon (D3b-5).
    pub async fn request_sync(&self, peer_addr: SocketAddr) {
        self.sync_wanted.lock().await.insert(peer_addr);
    }

    /// Peers whose sync was asked for since the last call (D3b-5).
    pub async fn take_sync_wanted(&self) -> Vec<SocketAddr> {
        self.sync_wanted.lock().await.drain().collect()
    }

    /// Sends a ping to a specific peer for latency measurement.
    pub async fn send_ping_to_peer(
        &self,
        peer_addr: SocketAddr,
    ) -> crate::error::BlockchainResult<()> {
        // Generate a random nonce for this ping
        let nonce: u64 = rand::random();

        // Record the ping timestamp in the peer's score
        {
            let mut scores = self.peer_scores.write().await;
            if let Some(score) = scores.get_mut(&peer_addr) {
                score.ping_sent_at = Some(Instant::now());
                score.pending_ping_nonce = Some(nonce);
            } else {
                // Peer not in scores - this shouldn't happen but handle gracefully
                return Ok(());
            }
        }

        // Send authenticated ping message
        let ping = NetworkMessage::Ping { nonce };
        let authenticated = timestamped(ping);
        let data = bincode::serialize(&authenticated)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;

        write_gossip(
            &self.peer_gossip_streams,
            peer_addr,
            MSG_FRAME_PLAINTEXT,
            &data,
        )
        .await
        .map_err(|e| {
            crate::error::BlockchainError::Network(format!(
                "Failed to write ping to {}: {}",
                peer_addr, e
            ))
        })?;

        Ok(())
    }

    /// Sends pings to all connected peers for latency measurement.
    pub async fn send_ping_to_all_peers(&self) {
        let peers: Vec<SocketAddr> = self.peers.read().await.iter().copied().collect();

        for peer_addr in peers {
            if let Err(e) = self.send_ping_to_peer(peer_addr).await {
                warn!("Failed to send ping to {}: {}", peer_addr, e);
            }
        }
    }

    /// Returns peer latency information for RPC/debugging.
    pub async fn get_peer_latencies(&self) -> HashMap<SocketAddr, Option<u64>> {
        let peers = self.peers.read().await;
        let scores = self.peer_scores.read().await;

        peers
            .iter()
            .map(|&addr| {
                let latency = scores.get(&addr).and_then(|s| s.latency_ms);
                (addr, latency)
            })
            .collect()
    }

    /// Selects peers for fanout relay using latency-aware selection.
    /// Uses a 5-second cache to avoid sorting peers on every call.
    pub async fn select_peers_for_fanout(&self, k: usize) -> Vec<SocketAddr> {
        // Check cache first
        {
            let cache = self.cached_fanout_peers.read().await;
            if let Some((timestamp, cached_peers)) = cache.as_ref() {
                if timestamp.elapsed() < std::time::Duration::from_secs(5) {
                    // Cache is fresh, return up to k peers
                    return cached_peers.iter().take(k).copied().collect();
                }
            }
        }

        let peers: Vec<SocketAddr> = self.peers.read().await.iter().copied().collect();

        if peers.len() <= k {
            // Not enough peers to be selective - return all
            return peers;
        }

        // Get latency and bandwidth data for all peers
        let mut scores = self.peer_scores.write().await;
        let mut peers_with_metrics: Vec<(SocketAddr, Option<u64>, f64)> = peers
            .iter()
            .map(|&addr| {
                let (latency, bandwidth_eff) = if let Some(s) = scores.get_mut(&addr) {
                    // Reset bandwidth counters if needed
                    if s.should_reset_bandwidth() {
                        s.reset_bandwidth_counters();
                    }
                    let lat = if s.latency_samples.is_empty() {
                        s.latency_ms
                    } else {
                        // Use average of samples
                        Some(s.latency_samples.iter().sum::<u64>() / s.latency_samples.len() as u64)
                    };
                    (lat, s.bandwidth_efficiency())
                } else {
                    (None, 0.5) // Default values for unknown peers
                };
                (addr, latency, bandwidth_eff)
            })
            .collect();
        drop(scores);

        // Sort by latency (primary) and bandwidth efficiency (secondary)
        // None = unknown latency, treat as high value for sorting
        peers_with_metrics.sort_by(|a, b| {
            match (&a.1, &b.1) {
                (Some(la), Some(lb)) => {
                    // Same latency group (within 10ms) - use bandwidth efficiency as tiebreaker
                    if la.abs_diff(*lb) <= 10 {
                        // Higher bandwidth efficiency is better (reverse sort)
                        b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal)
                    } else {
                        la.cmp(lb)
                    }
                }
                (Some(_), None) => std::cmp::Ordering::Less, // Known latency first
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => {
                    // Both unknown - use bandwidth efficiency
                    b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal)
                }
            }
        });

        // Find median latency (for splitting into fast/slow)
        let known_latencies: Vec<u64> = peers_with_metrics
            .iter()
            .filter_map(|(_, l, _)| *l)
            .collect();

        let median_latency = if known_latencies.is_empty() {
            None
        } else {
            // Use median of known latencies
            let mut sorted = known_latencies.clone();
            sorted.sort();
            Some(sorted[sorted.len() / 2])
        };

        // Split into fast and slow based on median
        let (fast_peers, slow_peers): (Vec<_>, Vec<_>) =
            peers_with_metrics.into_iter().partition(|(_, latency, _)| {
                match (latency, median_latency) {
                    (Some(l), Some(m)) => *l <= m,
                    // Unknown latency peers go to slow group (for diversity)
                    _ => false,
                }
            });

        // Calculate how many to take from each group
        let from_fast = (k as f64 * 0.7).ceil() as usize;
        let from_slow = k.saturating_sub(from_fast);

        // Fast peers are already sorted by latency + bandwidth efficiency
        // Take top peers from each group (they're already in optimal order)
        let fast_peers: Vec<SocketAddr> = fast_peers.into_iter().map(|(a, _, _)| a).collect();
        let slow_peers: Vec<SocketAddr> = slow_peers.into_iter().map(|(a, _, _)| a).collect();

        // Select from each group
        let mut selected: Vec<SocketAddr> = Vec::with_capacity(k);
        selected.extend(fast_peers.into_iter().take(from_fast));
        selected.extend(slow_peers.into_iter().take(from_slow));

        // If we didn't get enough (e.g., not enough slow peers), fill from remaining
        if selected.len() < k {
            // This shouldn't normally happen, but handle edge case
            let remaining: Vec<SocketAddr> = self
                .peers
                .read()
                .await
                .iter()
                .copied()
                .filter(|p| !selected.contains(p))
                .collect();
            selected.extend(remaining.into_iter().take(k - selected.len()));
        }

        // Cache the sorted peer list for future calls
        // Store all peers in sorted order (not just selected)
        let sorted_all: Vec<SocketAddr> = {
            let mut all = selected.clone();
            // Add any remaining peers not in selected
            let remaining: Vec<SocketAddr> = self
                .peers
                .read()
                .await
                .iter()
                .copied()
                .filter(|p| !all.contains(p))
                .collect();
            all.extend(remaining);
            all
        };
        *self.cached_fanout_peers.write().await = Some((Instant::now(), sorted_all));

        selected
    }

    /// Requests the peer list from a specific peer.
    pub async fn request_peers_from(
        &self,
        peer_addr: SocketAddr,
    ) -> crate::error::BlockchainResult<()> {
        note_peers_asked(&self.ctx.peers_asked, &self.peers, peer_addr).await;
        let request = NetworkMessage::RequestPeers;
        let authenticated = timestamped(request);
        let data = bincode::serialize(&authenticated)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;

        match write_gossip(
            &self.peer_gossip_streams,
            peer_addr,
            MSG_FRAME_PLAINTEXT,
            &data,
        )
        .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(crate::error::BlockchainError::Network(format!(
                "No QUIC stream to peer {}",
                peer_addr
            ))),
            Err(e) => Err(crate::error::BlockchainError::Network(format!(
                "Failed to write to {}: {}",
                peer_addr, e
            ))),
        }
    }

    // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
    // Headers-first sync removed as dead code — DAG block structure makes
    // header-only validation insufficient.

    /// Broadcasts a block using compact format (BIP 152 style).
    ///
    /// # Arguments
    /// * `block` - The block to broadcast
    /// * `use_compact` - Whether to attempt compact block broadcast
    /// * `is_own_block` - If true, broadcasts to all peers; if false, uses fanout relay
    pub async fn broadcast_block_compact(
        &self,
        block: &Block,
        use_compact: bool,
        is_own_block: bool,
    ) -> crate::error::BlockchainResult<()> {
        // If compact is disabled or we don't have mining manager, fall back to full block
        if !use_compact {
            return self.broadcast_block(block, is_own_block).await;
        }

        // Get mempool hashes for compact block creation
        let mempool_hashes =
            if let Some(mining_mgr) = self.mining_manager.as_ref().and_then(Weak::upgrade) {
                mining_mgr
                    .pooled_among(block.transactions.iter().map(|tx| tx.hash))
                    .await
            } else {
                // No mining manager - fall back to full block
                return self.broadcast_block(block, is_own_block).await;
            };

        // Create compact block
        let compact_block = sync::CompactBlock::from_block(block, &mempool_hashes);

        // Mark block as seen before broadcasting (atomic insert + cleanup)
        {
            let mut block_seen = self.block_seen.write().await;
            block_seen.insert(block.hash, Instant::now());
            // Evict old entries if cache is full
            evict_seen_cache(&mut block_seen, 10_000);
        }

        let peers = self.peers.read().await;
        let peer_count = peers.len();

        if peers.is_empty() {
            return Ok(());
        }

        // Determine which peers to broadcast to based on is_own_block
        let selected_peers: Vec<SocketAddr> = if is_own_block {
            // Own-mined blocks: broadcast to ALL peers (critical path)
            debug!(
                "[COMPACT_BLOCK] Broadcasting own-mined block #{} to ALL {} peers",
                block.header.block_number, peer_count
            );
            peers.iter().copied().collect()
        } else {
            // Relayed blocks: use higher fanout
            let fanout = std::cmp::max(3, 2 * (peer_count as f64).sqrt() as usize);
            let mut peer_list: Vec<SocketAddr> = peers.iter().copied().collect();
            peer_list.sort_by_cached_key(|_| rand::random::<u64>());
            let selected: Vec<SocketAddr> = peer_list.into_iter().take(fanout).collect();
            debug!(
                "[COMPACT_BLOCK] Relaying block #{} to {}/{} peers (fanout)",
                block.header.block_number,
                selected.len(),
                peer_count
            );
            selected
        };
        // Release the peers lock before the writes and the full-block fallback
        // (see `broadcast_block`).
        drop(peers);

        // Create the compact block message
        let message = NetworkMessage::NewCompactBlock { compact_block };
        let authenticated = timestamped(message);
        let data = bincode::serialize(&authenticated)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;

        // Check message size
        if data.len() > MAX_MESSAGE_SIZE {
            // Compact block too large - fall back to full block
            warn!(
                "Compact block size {} exceeds maximum, falling back to full block",
                data.len()
            );
            return self.broadcast_block(block, is_own_block).await;
        }

        // Send to selected peers
        for (peer_addr, result) in write_gossip_to_all(
            &self.peer_gossip_streams,
            &selected_peers,
            MSG_FRAME_PLAINTEXT,
            &data,
        )
        .await
        {
            match result {
                Ok(true) => self.record_send_success(peer_addr).await,
                Ok(false) => {}
                Err(e) => {
                    self.record_send_failure(peer_addr).await;
                    warn!("Failed to send compact block to {}: {}", peer_addr, e);
                }
            }
        }

        Ok(())
    }

    /// Send data to a peer using stored connection (BPR-003: connection reuse)
    ///
    /// Tries to use an existing connection from peer_connections first.
    /// If no stored connection exists, skips sending with a warning.
    async fn send_to_peer(
        &self,
        addr: &SocketAddr,
        data: &[u8],
    ) -> crate::error::BlockchainResult<()> {
        let (frame_byte, payload) = (MSG_FRAME_PLAINTEXT, data);

        // Try to use existing QUIC gossip stream
        // Send via stored stream: length (4 bytes) + frame byte (1 byte) + payload
        match write_gossip(&self.peer_gossip_streams, *addr, frame_byte, &payload).await {
            Ok(true) => {
                self.record_send_success(*addr).await;
                return Ok(());
            }
            Ok(false) => {}
            Err(e) => {
                self.record_send_failure(*addr).await;
                warn!("Failed to send via QUIC stream to {}: {}", addr, e);
                return Ok(());
            }
        }
        warn!("No stored QUIC stream for peer {}, skipping send", addr);
        Ok(())
    }
}

#[cfg(test)]
mod read_buffer_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod peer_block_check_tests;
