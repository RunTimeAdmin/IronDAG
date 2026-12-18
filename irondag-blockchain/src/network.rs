//! P2P Network layer for multi-node communication
//!
//! Features:
//! - Peer discovery
//! - Block propagation (with compact blocks)
//! - Transaction propagation
//! - Chain synchronization (headers-first sync)
//! - Orphan pool for out-of-order BlockDAG blocks

pub mod stun;
pub mod sync;
mod tx_relay;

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

/// Every bit defined above. A peer that sends another runs newer software.
const KNOWN_CAPABILITIES: u32 = (CAP_FORK5 << 1) - 1;

/// Bitmask of capabilities this node advertises. Update when new features ship.
pub const LOCAL_CAPABILITIES: u32 = CAP_BLAKE3_POW
    | CAP_ARGON2D_POW
    | CAP_DILITHIUM3
    | CAP_SPHINCS_PLUS
    | CAP_COMPACT_BLOCKS
    | CAP_NETWORK_ERA_4;

/// Minimum capability set a peer MUST advertise to be accepted.
/// Peers missing these bits cannot validate IronDAG blocks and are rejected
/// during the handshake: the two PoW algorithms required for Stream A/B/C
/// validation, and the current network era (D-1).
pub const REQUIRED_CAPABILITIES: u32 = CAP_BLAKE3_POW | CAP_ARGON2D_POW | CAP_NETWORK_ERA_4;

/// Returns true if `peer_caps` satisfies `REQUIRED_CAPABILITIES`.
pub fn meets_required_capabilities(peer_caps: u32) -> bool {
    peer_caps & REQUIRED_CAPABILITIES == REQUIRED_CAPABILITIES
}

/// The capabilities a node with this fork schedule advertises.
fn local_capabilities(forks: &ForkSchedule) -> u32 {
    if forks.fork5_height().is_some() {
        LOCAL_CAPABILITIES | CAP_FORK5
    } else {
        LOCAL_CAPABILITIES
    }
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
    if ctx.forks.fork5_height().is_some() && capabilities & CAP_FORK5 == 0 {
        let tip = ctx.blockchain.read().await.latest_block_number();
        if ctx.forks.is_fork5(tip) {
            return Err("it runs outdated software without the rules of Fork 5".to_string());
        }
    }
    // Only a warning: any peer can claim any bit.
    if capabilities & !KNOWN_CAPABILITIES != 0 {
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

/// Monotonic nonce counter for replay protection — each signed message gets a unique nonce.
/// This ensures that even if a timestamp is within the 5-minute window, a replayed message
/// with the same nonce from the same peer will be rejected.
#[allow(dead_code)]
static MESSAGE_NONCE: AtomicU64 = AtomicU64::new(0);

/// Sled key prefix for persisting known peers
const PEER_PREFIX: &[u8] = b"peer:";

/// Connection type for tracking inbound vs outbound peers
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConnectionType {
    Inbound,
    Outbound,
}

/// Evict old entries from a seen cache (HashMap<Hash, Instant>) when it exceeds max_size.
/// First removes entries older than 2 hours, then removes oldest entries if still over limit.
fn evict_seen_cache(cache: &mut HashMap<Hash, Instant>, max_size: usize) {
    if cache.len() > max_size {
        let now = Instant::now();
        let two_hours = std::time::Duration::from_secs(2 * 60 * 60);
        cache.retain(|_, &mut timestamp| now.duration_since(timestamp) < two_hours);
        // If still over limit, remove oldest entries
        if cache.len() > max_size {
            let mut entries: Vec<(Hash, Instant)> = cache.iter().map(|(k, v)| (*k, *v)).collect();
            entries.sort_by_key(|(_, t)| *t);
            let to_remove = cache.len() - max_size + 1000;
            for (hash, _) in entries.into_iter().take(to_remove) {
                cache.remove(&hash);
            }
        }
    }
}

/// Extract /16 prefix from a socket address (first two octets of IPv4)
/// Returns None for IPv6 addresses (exempt from /16 bucketing)
fn subnet_prefix_16(addr: &SocketAddr) -> Option<[u8; 2]> {
    match addr.ip() {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            // Localhost (127.0.0.0/8) is exempt from subnet limits for testing
            if octets[0] == 127 {
                return None;
            }
            Some([octets[0], octets[1]])
        }
        IpAddr::V6(_) => None, // IPv6 peers exempt from /16 bucketing
    }
}

/// Whether `ip` can be reached across the internet: not loopback, private, link-local,
/// carrier-grade NAT (100.64.0.0/10), unspecified, broadcast or documentation space.
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_ip(IpAddr::V4(v4)),
            None => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local())
            }
        },
    }
}

/// The address that per-IP limits (bans, budgets, the orphan pool's per-peer cap)
/// are kept under (D-3). IPv4 as is, IPv4-mapped IPv6 as its IPv4 address, other
/// IPv6 as its /64: a single host is usually handed a whole /64 and can send from
/// any address in it, so keying by the full address would give it 2^64 budgets.
pub(crate) fn peer_ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from_bits(
                v6.to_bits() & !(u64::MAX as u128),
            )),
        },
    }
}

/// Whether peer exchange may pass `addr` to, or take it from, the peer at `via`.
/// Public addresses always. A private or loopback address only between peers that
/// are themselves private: a node behind NAT advertises an address (such as its
/// Docker address) that peers across the internet cannot reach, and dialling it
/// only times out. Local networks, all on private addresses, keep peer exchange.
/// An address no node can be dialled at (unspecified, broadcast, multicast, port 0)
/// never: a dial to 0.0.0.0 reaches this host itself on Linux.
fn peer_exchange_allows(addr: &SocketAddr, via: &SocketAddr) -> bool {
    let dialable = addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && !matches!(addr.ip(), IpAddr::V4(v4) if v4.is_broadcast());
    dialable && (is_public_ip(addr.ip()) || !is_public_ip(via.ip()))
}

/// Log peer diversity statistics
/// Called periodically or on peer count changes to monitor subnet diversity
fn log_peer_diversity(peer_count: usize, subnet_counts: &HashMap<[u8; 2], usize>) {
    let unique_subnets = subnet_counts.len();
    info!(
        "Peer diversity: {} peers across {} /16 subnets",
        peer_count, unique_subnets
    );

    if peer_count > 0 && !subnet_counts.is_empty() {
        // Find the most common subnet
        let (most_common_prefix, most_common_count) = subnet_counts
            .iter()
            .max_by_key(|(_, count)| *count)
            .map(|(prefix, count)| (*prefix, *count))
            .unwrap_or(([0, 0], 0));

        let percentage = (most_common_count as f64 / peer_count as f64) * 100.0;

        if most_common_count > peer_count / 2 {
            warn!(
                "Low peer diversity: {:.1}% of peers from subnet {}.{}.0.0/16",
                percentage, most_common_prefix[0], most_common_prefix[1]
            );
        }
    }
}

/// Persist a peer address to sled storage for reconnection on restart, with the
/// node ID it proved, so the reconnection is pinned to that ID (D5-4).
async fn persist_peer(
    blockchain: &Arc<RwLock<Blockchain>>,
    addr: &SocketAddr,
    node_id: &crate::quic_transport::NodeId,
) {
    if let Some(db) = blockchain.read().await.database() {
        let key = [PEER_PREFIX, addr.to_string().as_bytes()].concat();
        if let Err(e) = db.insert_raw(key, node_id.0.to_vec()) {
            warn!("Failed to persist peer {}: {}", addr, e);
        } else {
            debug!("Persisted peer {} to sled storage", addr);
        }
    }
}

/// Remove a peer address from sled storage.
async fn remove_persisted_peer(blockchain: &Arc<RwLock<Blockchain>>, addr: &SocketAddr) {
    if let Some(db) = blockchain.read().await.database() {
        let key = [PEER_PREFIX, addr.to_string().as_bytes()].concat();
        if let Err(e) = db.remove_raw(&key) {
            warn!("Failed to remove persisted peer {}: {}", addr, e);
        } else {
            debug!("Removed persisted peer {} from sled storage", addr);
        }
    }
}

/// Load persisted peers from sled storage, each with the node ID it proved when
/// it was saved (none for peers saved before D5-4).
async fn load_persisted_peers(
    blockchain: &Arc<RwLock<Blockchain>>,
) -> Vec<(SocketAddr, Option<crate::quic_transport::NodeId>)> {
    let mut peers = Vec::new();
    if let Some(db) = blockchain.read().await.database() {
        for (key, value) in db.scan_prefix_bytes(PEER_PREFIX) {
            let key_str = String::from_utf8_lossy(&key);
            let addr_str = key_str.strip_prefix("peer:").unwrap_or(&key_str);
            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                let node_id = <[u8; 32]>::try_from(value.as_ref())
                    .ok()
                    .map(crate::types::Hash);
                peers.push((addr, node_id));
            }
        }
        if !peers.is_empty() {
            info!("Loaded {} persisted peers from sled storage", peers.len());
        }
    }
    peers
}

/// Parse a peer as `IP:PORT` or, pinned to a node ID (D5-4), as
/// `<node ID, 64 hex digits>@IP:PORT`.
pub fn parse_peer(
    peer: &str,
) -> Result<(SocketAddr, Option<crate::quic_transport::NodeId>), String> {
    let (node_id, addr) = match peer.split_once('@') {
        Some((id, addr)) => {
            let bytes = hex::decode(id.strip_prefix("0x").unwrap_or(id))
                .map_err(|_| format!("node ID '{}' is not hex", id))?;
            let bytes = <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| format!("node ID '{}' is not 32 bytes", id))?;
            (Some(crate::types::Hash(bytes)), addr)
        }
        None => (None, peer),
    };
    let addr = addr
        .parse::<SocketAddr>()
        .map_err(|_| format!("'{}' is not IP:PORT", addr))?;
    Ok((addr, node_id))
}

/// Write a peer the way `parse_peer` reads it.
pub fn format_peer(addr: SocketAddr, node_id: Option<crate::quic_transport::NodeId>) -> String {
    match node_id {
        Some(id) => format!("{}@{}", hex::encode(id.0), addr),
        None => addr.to_string(),
    }
}

/// QUIC close code for a dialled peer that proved a node ID other than its pin.
const PIN_MISMATCH_CLOSE: u32 = 5;

/// Calculate Jaccard similarity between two peer address sets.
/// Returns a value between 0.0 (disjoint sets) and 1.0 (identical sets).
/// Used for Sybil detection: high similarity between peers from different subnets
/// suggests a single operator puppeting multiple nodes.
fn jaccard_similarity(a: &HashSet<SocketAddr>, b: &HashSet<SocketAddr>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.union(b).count();
    if union == 0 {
        return 0.0;
    }
    intersection as f64 / union as f64
}

/// Per-peer quality metrics for eviction when at max_peers.
#[derive(Debug, Clone)]
pub struct PeerScore {
    pub connected_at: Instant, // when peer connected
    pub last_seen: Instant,
    pub success_count: u32,
    pub failure_count: u32,
    // Rate limiting fields
    pub messages_this_window: u64, // messages received in current window
    pub window_start: Instant,     // when current rate window started
    pub banned_until: Option<Instant>, // if set, peer is temporarily banned
    pub ban_reason: Option<String>, // reason for ban
    pub invalid_blocks: u64,       // count of invalid blocks sent
    pub blocks_delivered: u64,     // count of valid blocks delivered
    pub invalid_txs: u64,          // count of invalid transactions sent
    pub invalid_messages: u32,     // count of invalid messages (bad timestamp, malformed, etc.)
    // Latency measurement fields
    pub latency_ms: Option<u64>,         // measured RTT in milliseconds
    pub ping_sent_at: Option<Instant>,   // when last ping was sent
    pub pending_ping_nonce: Option<u64>, // nonce for matching pong to ping
    pub latency_samples: Vec<u64>,       // last N RTT samples for averaging
    pub last_pong_time: Option<Instant>, // for rate-limiting pong responses
    // Ban tracking
    pub offense_count: u32, // number of times peer has been banned
    // Freshness scoring fields
    pub stale_blocks: u32, // Blocks received >STALE_THRESHOLD behind tip
    pub fresh_blocks: u32, // Blocks received within STALE_THRESHOLD of tip
    pub last_block_height_delta: i64, // Last observed delta from our tip
    // Novelty tracking fields
    pub novel_blocks: u32,     // Blocks we hadn't seen before
    pub duplicate_blocks: u32, // Blocks we already had in DAG
    // Bandwidth tracking fields
    pub bytes_sent: u64,               // Bytes sent to this peer
    pub bytes_received: u64,           // Bytes received from this peer
    pub last_bandwidth_reset: Instant, // When bandwidth counters were last reset
    // Clock drift tracking
    pub clock_drift_penalties: f64, // Accumulated reputation penalty from timestamp drift
    pub last_clock_drift_check: Option<Instant>, // Last time clock drift penalty was applied (rate-limited)
    // Gossiped transactions this peer may still send, refilled at TX_GOSSIP_PER_SEC
    pub tx_gossip_budget: f64,
    pub tx_gossip_budget_at: Instant,
    /// CAP_* bits of the peer's handshake, once it arrived
    pub capabilities: Option<u32>,
    /// The peer sent a block made under other rules than its number requires, so
    /// one of the two nodes is outdated. The connection is closed, without a ban.
    pub wrong_rules: bool,
}

impl Default for PeerScore {
    fn default() -> Self {
        Self {
            connected_at: Instant::now(),
            last_seen: Instant::now(),
            success_count: 0,
            failure_count: 0,
            messages_this_window: 0,
            window_start: Instant::now(),
            banned_until: None,
            ban_reason: None,
            invalid_blocks: 0,
            blocks_delivered: 0,
            invalid_txs: 0,
            invalid_messages: 0,
            latency_ms: None,
            ping_sent_at: None,
            pending_ping_nonce: None,
            latency_samples: Vec::new(),
            last_pong_time: None,
            offense_count: 0,
            stale_blocks: 0,
            fresh_blocks: 0,
            last_block_height_delta: 0,
            novel_blocks: 0,
            duplicate_blocks: 0,
            bytes_sent: 0,
            bytes_received: 0,
            last_bandwidth_reset: Instant::now(),
            clock_drift_penalties: 0.0,
            last_clock_drift_check: None,
            tx_gossip_budget: TX_GOSSIP_MAX,
            tx_gossip_budget_at: Instant::now(),
            capabilities: None,
            wrong_rules: false,
        }
    }
}

/// Peer scores by connection (`ip:port`), and the abuse limits that must outlast a
/// connection, by IP address. A connection's score is dropped when it closes, and
/// a peer can reconnect from any source port, so the ban, its offense count and
/// the Stream B verify budget are kept per IP (N-4), an IPv6 peer's per /64
/// (`peer_ip_key`, D-3). Derefs to the map of per-connection scores.
#[derive(Debug, Default)]
pub struct PeerScores {
    by_addr: HashMap<SocketAddr, PeerScore>,
    by_ip: HashMap<IpAddr, IpLimits>,
}

impl std::ops::Deref for PeerScores {
    type Target = HashMap<SocketAddr, PeerScore>;

    fn deref(&self) -> &Self::Target {
        &self.by_addr
    }
}

impl std::ops::DerefMut for PeerScores {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.by_addr
    }
}

/// The abuse limits of one IP address (`PeerScores`).
#[derive(Debug, Clone)]
struct IpLimits {
    banned_until: Option<Instant>,
    /// Bans so far, which set the length of the next (`ban_duration_for_offense`)
    offense_count: u32,
    /// Stream B pre-checks the address may still cause (H-2), and when it was
    /// last refilled
    verify_budget: f64,
    verify_budget_at: Instant,
    /// Gas of costly signature checks (`blockchain::signature_surcharge`) the
    /// address's gossiped transactions may still cause, and when it was last refilled
    signature_budget: f64,
    signature_budget_at: Instant,
}

impl Default for IpLimits {
    fn default() -> Self {
        Self {
            banned_until: None,
            offense_count: 0,
            verify_budget: VERIFY_BUDGET_MAX,
            verify_budget_at: Instant::now(),
            signature_budget: SIGNATURE_BUDGET_MAX_GAS,
            signature_budget_at: Instant::now(),
        }
    }
}

impl IpLimits {
    /// The budget at `now`, refilled at `VERIFY_BUDGET_PER_SEC` up to
    /// `VERIFY_BUDGET_MAX`.
    fn budget_at(&self, now: Instant) -> f64 {
        let refill = now
            .saturating_duration_since(self.verify_budget_at)
            .as_secs_f64()
            * VERIFY_BUDGET_PER_SEC;
        (self.verify_budget + refill).min(VERIFY_BUDGET_MAX)
    }

    /// Spend one Stream B pre-check from the budget. False if it is empty.
    fn spend_verify_budget(&mut self, now: Instant) -> bool {
        self.verify_budget = self.budget_at(now);
        self.verify_budget_at = now;
        if self.verify_budget < 1.0 {
            return false;
        }
        self.verify_budget -= 1.0;
        true
    }

    /// The signature budget at `now`, refilled at `SIGNATURE_BUDGET_GAS_PER_SEC` up
    /// to `SIGNATURE_BUDGET_MAX_GAS`.
    fn signature_budget_at(&self, now: Instant) -> f64 {
        let refill = now
            .saturating_duration_since(self.signature_budget_at)
            .as_secs_f64()
            * SIGNATURE_BUDGET_GAS_PER_SEC;
        (self.signature_budget + refill).min(SIGNATURE_BUDGET_MAX_GAS)
    }

    /// Spend `gas` of signature checks from the budget. False if it does not hold
    /// that much.
    fn spend_signature_budget(&mut self, gas: u64, now: Instant) -> bool {
        self.signature_budget = self.signature_budget_at(now);
        self.signature_budget_at = now;
        let gas = gas as f64;
        if self.signature_budget < gas {
            return false;
        }
        self.signature_budget -= gas;
        true
    }

    /// Whether there is still something to remember: a ban, an offense count
    /// within `OFFENSE_MEMORY` of the last ban's end, or a budget not yet full.
    fn worth_keeping(&self, now: Instant) -> bool {
        self.banned_until
            .is_some_and(|until| now < until + OFFENSE_MEMORY)
            || self.budget_at(now) < VERIFY_BUDGET_MAX
            || self.signature_budget_at(now) < SIGNATURE_BUDGET_MAX_GAS
    }
}

impl PeerScores {
    /// Whether the connection or its IP address is banned.
    fn is_banned(&self, addr: &SocketAddr) -> bool {
        let now = Instant::now();
        self.by_ip
            .get(&peer_ip_key(addr.ip()))
            .is_some_and(|limits| limits.banned_until.is_some_and(|until| until > now))
            || self.by_addr.get(addr).is_some_and(PeerScore::is_banned)
    }

    /// Ban the connection and its IP address, for longer with each offense of the
    /// address. Returns the ban's length and the offense number.
    fn ban(
        &mut self,
        addr: &SocketAddr,
        reason: String,
        now: Instant,
    ) -> (std::time::Duration, u32) {
        let limits = self.by_ip.entry(peer_ip_key(addr.ip())).or_default();
        limits.offense_count = limits.offense_count.saturating_add(1);
        let duration = ban_duration_for_offense(limits.offense_count);
        limits.banned_until = Some(now + duration);
        let offense = limits.offense_count;
        let score = self.by_addr.entry(*addr).or_default();
        score.offense_count = offense;
        score.banned_until = Some(now + duration);
        score.ban_reason = Some(reason);
        (duration, offense)
    }

    /// Spend one Stream B pre-check from the budget of the peer's IP address.
    /// False if it is empty.
    fn spend_verify_budget(&mut self, addr: &SocketAddr, now: Instant) -> bool {
        self.by_ip
            .entry(peer_ip_key(addr.ip()))
            .or_default()
            .spend_verify_budget(now)
    }

    /// Spend `gas` of signature checks from the budget of the peer's IP address.
    /// False if it does not hold that much.
    fn spend_signature_budget(&mut self, addr: &SocketAddr, gas: u64, now: Instant) -> bool {
        self.by_ip
            .entry(peer_ip_key(addr.ip()))
            .or_default()
            .spend_signature_budget(gas, now)
    }

    /// Forget IP addresses with nothing left to remember.
    fn prune_ips(&mut self, now: Instant) {
        self.by_ip.retain(|_, limits| limits.worth_keeping(now));
    }
}

// Rate limiting and reputation constants
const MAX_MESSAGES_PER_MINUTE: u64 = 3000; // ~50 messages/sec per peer (increased for sync)
/// Gossiped transactions one peer may send at once, and how many it regains per
/// second. They do not count toward `MAX_MESSAGES_PER_MINUTE`: each travels as its
/// own message, so a node relaying more than about 50 a second got banned by its
/// peer. 300 a second is about twice what blocks can carry (a 4 MiB block holds
/// about 566 ML-DSA-87 transfers, at about 0.23 blocks a second). One over the
/// budget is dropped, without a ban: the sender still holds it in its own pool.
const TX_GOSSIP_MAX: f64 = 6_000.0;
const TX_GOSSIP_PER_SEC: f64 = 300.0;
const MAX_INVALID_MESSAGES: u32 = 5; // ban after 5 invalid messages
const MAX_INVALID_BLOCKS: u64 = 3; // ban after 3 invalid blocks
/// Stream B blocks a peer may have pre-checked at once, and how many it regains per
/// second (H-2). Recomputing a Stream B (Argon2d) hash takes about 30 ms on one core
/// of a testnet node (`docs/STREAM_B_ARGON2D.md`); the whole network
/// makes one Stream B block every 5 s, so an honest peer stays far below this.
const VERIFY_BUDGET_MAX: f64 = 64.0;
const VERIFY_BUDGET_PER_SEC: f64 = 1.0;
/// Signature checks above the base (`blockchain::signature_surcharge`, in gas) the
/// transactions gossiped from one IP address may cost before admission, and how much
/// that regains per second. Gas is priced at 60 per microsecond of verification, so
/// the refill is about 0.13 s of one core per second: ten SQIsign checks, or about
/// 150 SLH-DSA ones. ML-DSA-65 transactions have no surcharge and spend nothing;
/// ML-DSA-87 ones spend their small surcharge.
const SIGNATURE_BUDGET_MAX_GAS: f64 = 40_000_000.0;
const SIGNATURE_BUDGET_GAS_PER_SEC: f64 = 8_000_000.0;
/// How long an IP address's offense count is kept after its last ban ends, so a
/// repeat offender gets a longer ban (`ban_duration_for_offense`).
const OFFENSE_MEMORY: std::time::Duration = std::time::Duration::from_secs(86_400);
const MAX_INVALID_TXS: u64 = 50; // ban after 50 invalid txs
const RATE_WINDOW_SECS: u64 = 60; // 1-minute rate window
const PONG_RATE_LIMIT_SECS: u64 = 1; // minimum seconds between pongs
const LATENCY_MIN_MS: u64 = 1; // minimum valid latency (1ms)
const LATENCY_MAX_MS: u64 = 10_000; // maximum valid latency (10s)

/// Calculate ban duration based on number of offenses (exponential backoff)
fn ban_duration_for_offense(offense_count: u32) -> std::time::Duration {
    match offense_count {
        0 | 1 => std::time::Duration::from_secs(600), // 10 minutes
        2 => std::time::Duration::from_secs(3600),    // 1 hour
        3 => std::time::Duration::from_secs(21600),   // 6 hours
        _ => std::time::Duration::from_secs(86400),   // 24 hours (cap)
    }
}

/// Format duration in human-readable form
fn format_duration(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    if secs >= 3600 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{}s", secs)
    }
}

// Partition detection constants
const PARTITION_DETECTION_THRESHOLD_SECS: u64 = 60; // No new blocks for 60s = potential partition
const PARTITION_PEER_DIVERGENCE_BLOCKS: u64 = 10; // Peers 10+ blocks ahead = likely partitioned

// Freshness scoring constants
const STALE_BLOCK_THRESHOLD: u64 = 100; // Blocks behind tip to consider "stale"
const STALE_PENALTY_SCORE: f64 = 0.5; // Reputation penalty per stale block
const FRESHNESS_MIN_SAMPLE_SIZE: u32 = 10; // Minimum blocks before applying freshness penalty
const NOVELTY_MIN_SAMPLE_SIZE: u32 = 10; // Minimum blocks before applying novelty adjustment

impl PeerScore {
    /// Composite score for ordering (higher = better). Evict lowest first.
    fn eviction_score(&self) -> i64 {
        let success = self.success_count as i64;
        let failure = self.failure_count as i64 * 2;
        success.saturating_sub(failure)
    }

    /// Calculate reputation score (higher is better, 0-100 scale).
    /// Penalizes invalid blocks heavily. New peers start at neutral (50).
    fn reputation(&self) -> f64 {
        // Calculate valid block ratio
        let valid_ratio = if self.blocks_delivered > 0 {
            1.0 - (self.invalid_blocks as f64 / self.blocks_delivered as f64)
        } else {
            0.5 // neutral for new peers with no blocks delivered
        };

        // Base score from block validity (0-50 points)
        let block_score = valid_ratio * 50.0;

        // Bonus for total blocks delivered (up to 20 points, diminishing returns)
        let delivery_bonus = if self.blocks_delivered > 0 {
            let log_blocks = (self.blocks_delivered as f64).ln().max(0.0);
            (log_blocks * 2.0).min(20.0)
        } else {
            0.0
        };

        // Penalty for invalid transactions (up to -10 points)
        let tx_penalty = (self.invalid_txs as f64 * 0.2).min(10.0);

        // Latency factor (up to 20 points bonus for low latency)
        let latency_bonus = if let Some(latency) = self.latency_ms {
            if latency <= 50 {
                20.0 // Excellent latency
            } else if latency <= 100 {
                15.0 // Good latency
            } else if latency <= 200 {
                10.0 // Acceptable latency
            } else if latency <= 500 {
                5.0 // Poor latency
            } else {
                0.0 // Very poor latency
            }
        } else {
            10.0 // Neutral if no latency data yet
        };

        // Connection time bonus (up to 10 points for long-lived connections)
        let connection_bonus = {
            let uptime_secs = self.connected_at.elapsed().as_secs();
            if uptime_secs >= 3600 {
                10.0 // Connected for 1+ hour
            } else if uptime_secs >= 300 {
                5.0 // Connected for 5+ minutes
            } else {
                0.0 // New connection
            }
        };

        // Freshness penalty - peers sending stale blocks lose reputation
        let freshness_adjustment = {
            let total_blocks = self.stale_blocks.saturating_add(self.fresh_blocks);
            if total_blocks >= FRESHNESS_MIN_SAMPLE_SIZE {
                let stale_ratio = self.stale_blocks as f64 / total_blocks as f64;
                // Progressive penalty based on stale ratio (max -15 points)
                let penalty = stale_ratio * STALE_PENALTY_SCORE * 30.0;
                -penalty.min(15.0)
            } else {
                0.0 // Neutral until we have enough samples
            }
        };

        // Novelty bonus - peers that give us first-look data are more valuable
        let novelty_adjustment = {
            let total_received = self.novel_blocks.saturating_add(self.duplicate_blocks);
            if total_received >= NOVELTY_MIN_SAMPLE_SIZE {
                let novelty_ratio = self.novel_blocks as f64 / total_received as f64;
                // High novelty (>50%) = positive, low novelty (<30%) = negative
                // Scale: -10 to +10 points based on novelty ratio
                let adjustment = (novelty_ratio - 0.3) * 25.0;
                adjustment.clamp(-10.0, 10.0)
            } else {
                0.0 // Neutral until we have enough samples
            }
        };

        // Final score: base + bonuses - penalties + adjustments
        // Clock drift penalty — peers with consistent timestamp drift lose reputation
        // Accumulated from drift > 2 minutes on received messages
        let drift_penalty = self.clock_drift_penalties.min(20.0); // cap at -20 points
        let score = block_score + delivery_bonus + latency_bonus + connection_bonus - tx_penalty
            + freshness_adjustment
            + novelty_adjustment
            - drift_penalty;

        // Clamp to 0-100
        score.clamp(0.0, 100.0)
    }

    /// Calculate freshness ratio (fresh / total) for logging/monitoring
    #[allow(dead_code)]
    fn freshness_ratio(&self) -> f64 {
        let total = self.stale_blocks.saturating_add(self.fresh_blocks);
        if total == 0 {
            0.5 // neutral
        } else {
            self.fresh_blocks as f64 / total as f64
        }
    }

    /// Calculate novelty ratio (novel / total) for logging/monitoring
    fn novelty_ratio(&self) -> f64 {
        let total = self.novel_blocks.saturating_add(self.duplicate_blocks);
        if total == 0 {
            0.5 // neutral
        } else {
            self.novel_blocks as f64 / total as f64
        }
    }

    /// Check if peer has concerning stale block ratio (>50%)
    #[allow(dead_code)]
    fn has_high_stale_ratio(&self) -> bool {
        let total = self.stale_blocks.saturating_add(self.fresh_blocks);
        if total < FRESHNESS_MIN_SAMPLE_SIZE {
            return false; // Not enough data
        }
        let stale_ratio = self.stale_blocks as f64 / total as f64;
        stale_ratio > 0.5
    }

    /// Check if peer has low novelty ratio (<10%)
    #[allow(dead_code)]
    fn has_low_novelty_ratio(&self) -> bool {
        let total = self.novel_blocks.saturating_add(self.duplicate_blocks);
        if total < NOVELTY_MIN_SAMPLE_SIZE {
            return false; // Not enough data
        }
        let novelty_ratio = self.novel_blocks as f64 / total as f64;
        novelty_ratio < 0.1
    }

    /// Calculate bandwidth efficiency score
    /// Higher score = better efficiency (high novelty, low bandwidth consumption)
    /// Formula: novelty_ratio * bytes_received / (bytes_sent + 1)
    fn bandwidth_efficiency(&self) -> f64 {
        let novelty_ratio = self.novelty_ratio();
        let bytes_sent = self.bytes_sent.max(1); // Avoid division by zero
        (novelty_ratio * self.bytes_received as f64) / bytes_sent as f64
    }

    /// Check if bandwidth counters need reset (every 10 minutes)
    fn should_reset_bandwidth(&self) -> bool {
        self.last_bandwidth_reset.elapsed().as_secs() >= 600 // 10 minutes
    }

    /// Reset bandwidth counters
    fn reset_bandwidth_counters(&mut self) {
        self.bytes_sent = 0;
        self.bytes_received = 0;
        self.last_bandwidth_reset = Instant::now();
    }

    /// Check if peer is currently banned
    fn is_banned(&self) -> bool {
        if let Some(banned_until) = self.banned_until {
            banned_until > Instant::now()
        } else {
            false
        }
    }
}

/// Evict lowest-scoring peer (for use from accept loop which doesn't have &self).
///
/// LOCK ORDERING CONVENTION: To prevent deadlocks, always acquire locks in this order:
///   1. peers (write)
///   2. gossip_streams (lock)
///   3. connection_types (write)
///   4. subnet_peer_counts (write)
///   5. peer_scores (write)
///
/// This function correctly drops all read locks before acquiring any write locks.
async fn evict_lowest_peer(
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    peer_scores: &Arc<RwLock<PeerScores>>,
    peer_count_atomic: &Arc<AtomicUsize>,
    connection_types: &Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    subnet_peer_counts: &Arc<RwLock<HashMap<[u8; 2], usize>>>,
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
) -> Option<SocketAddr> {
    let peers_set = peers.read().await;
    if peers_set.is_empty() {
        return None;
    }
    let conn_types = connection_types.read().await;
    let scores = peer_scores.read().await;
    let mut worst: Option<(SocketAddr, i64, Instant)> = None;
    for &addr in peers_set.iter() {
        // This node chose the peers it dialled. If others could push them out, they
        // could surround it.
        if conn_types.get(&addr) == Some(&ConnectionType::Outbound) {
            continue;
        }
        let score = scores.get(&addr).map(|s| s.eviction_score()).unwrap_or(0);
        let last_seen = scores
            .get(&addr)
            .map(|s| s.last_seen)
            .unwrap_or(Instant::now());
        let replace = match &worst {
            None => true,
            Some((_, s, t)) => score < *s || (score == *s && last_seen < *t),
        };
        if replace {
            worst = Some((addr, score, last_seen));
        }
    }
    drop(scores);
    drop(conn_types);
    drop(peers_set);
    let evict_addr = worst.map(|(a, _, _)| a)?;
    // Closed first: its next message would register the peer again.
    if let Some(connection) = quic_connections.lock().await.remove(&evict_addr) {
        connection.close(PEER_DROPPED_CLOSE.into(), b"evicted");
    }
    let was_present = peers.write().await.remove(&evict_addr);
    // TODO: Peer persistence - pass Database reference to remove from sled storage.
    // This function doesn't have database access, so evicted peers remain in persistence
    // and will be reconnected on restart (acceptable for eviction scenario).
    if was_present {
        let prev = peer_count_atomic.load(Ordering::Relaxed);
        if prev > 0 {
            peer_count_atomic.fetch_sub(1, Ordering::Relaxed);
        } else {
            warn!("[P2P] Attempted to decrement peer count below zero during eviction, skipping");
        }
    }
    if let Some(stream_arc) = gossip_streams.lock().await.remove(&evict_addr) {
        drop(stream_arc);
    }
    peer_scores.write().await.remove(&evict_addr);
    connection_types.write().await.remove(&evict_addr);
    // Decrement subnet counter on eviction
    if let Some(prefix) = subnet_prefix_16(&evict_addr) {
        let mut subnet_counts = subnet_peer_counts.write().await;
        if let Some(count) = subnet_counts.get_mut(&prefix) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                subnet_counts.remove(&prefix);
            }
        }
    }
    debug!(
        "Evicted lowest-scoring peer {} to make room (incoming)",
        evict_addr
    );
    Some(evict_addr)
}

/// Check peer rate limit. Returns true if message is allowed, false if rate-limited.
/// Updates message count and bans peers that exceed the rate limit.
fn check_peer_rate_limit(peer_scores: &mut PeerScores, addr: &SocketAddr) -> bool {
    let now = Instant::now();
    let window_duration = std::time::Duration::from_secs(RATE_WINDOW_SECS);

    // Check if the peer or its IP address is currently banned
    if peer_scores.is_banned(addr) {
        return false;
    }

    let score = peer_scores.entry(*addr).or_insert_with(PeerScore::default);

    // Reset window if expired
    if now.duration_since(score.window_start) >= window_duration {
        score.messages_this_window = 0;
        score.window_start = now;
    }

    // Increment message count
    score.messages_this_window += 1;

    // Check if rate limit exceeded
    if score.messages_this_window > MAX_MESSAGES_PER_MINUTE {
        let messages = score.messages_this_window;
        let (ban_duration, offense) = peer_scores.ban(
            addr,
            format!("rate limit exceeded ({} msgs/min)", messages),
            now,
        );
        warn!(
            "Banned peer {} for {} (offense #{}): rate limit exceeded ({} msgs/min)",
            addr,
            format_duration(ban_duration),
            offense,
            messages
        );
        return false;
    }

    true
}

/// Whether to process a message from the peer (BPR-005). A gossiped transaction
/// takes from the peer's transaction budget, anything else counts toward the
/// message limit, which bans past `MAX_MESSAGES_PER_MINUTE`.
fn admit_message(
    peer_scores: &mut PeerScores,
    addr: &SocketAddr,
    message: &NetworkMessage,
    now: Instant,
) -> bool {
    match message {
        NetworkMessage::NewTransaction { .. } => take_gossiped_transaction(peer_scores, addr, now),
        _ => check_peer_rate_limit(peer_scores, addr),
    }
}

/// Take a gossiped transaction from the peer's budget (`TX_GOSSIP_MAX`, refilled at
/// `TX_GOSSIP_PER_SEC`). False if the peer is banned or the budget is spent, and
/// then the transaction is dropped. Transactions never count toward the message
/// limit and never get the peer banned.
fn take_gossiped_transaction(
    peer_scores: &mut PeerScores,
    addr: &SocketAddr,
    now: Instant,
) -> bool {
    if peer_scores.is_banned(addr) {
        return false;
    }
    let score = peer_scores.entry(*addr).or_insert_with(PeerScore::default);
    let refill = now
        .saturating_duration_since(score.tx_gossip_budget_at)
        .as_secs_f64()
        * TX_GOSSIP_PER_SEC;
    score.tx_gossip_budget = (score.tx_gossip_budget + refill).min(TX_GOSSIP_MAX);
    score.tx_gossip_budget_at = now;
    if score.tx_gossip_budget < 1.0 {
        return false;
    }
    score.tx_gossip_budget -= 1.0;
    true
}

/// The penalty for sending a block that fails `Blockchain::check_block`: a bad
/// proof of work bans at once (H-2), anything else counts as one invalid block.
fn block_penalty(error: &crate::error::BlockValidationError) -> PenaltyReason {
    use crate::error::BlockValidationError as E;
    match error {
        E::InvalidBlockHash { .. }
        | E::InsufficientProofOfWork { .. }
        | E::UnexpectedDifficulty { .. } => PenaltyReason::InvalidProofOfWork,
        _ => PenaltyReason::InvalidBlock,
    }
}

/// Whether a block was refused because its sender runs other consensus rules. An
/// outdated node sends such blocks in good faith, so the sender is disconnected and
/// not banned: a ban is by IP address and would outlast its update.
fn is_wrong_rules(error: &crate::error::BlockValidationError) -> bool {
    matches!(
        error,
        crate::error::BlockValidationError::WrongRulesVersion { .. }
    )
}

/// Check if a peer is currently banned (for use before accepting connections)
fn is_peer_banned(peer_scores: &PeerScores, addr: &SocketAddr) -> bool {
    peer_scores.is_banned(addr)
}

/// Reason for penalizing a peer
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
enum PenaltyReason {
    InvalidBlock,
    /// A hash that is not the block's, or that misses its difficulty or the floor.
    /// An honest relay never sends one, so it counts as `MAX_INVALID_BLOCKS` (H-2).
    InvalidProofOfWork,
    InvalidTransaction,
    InvalidMessage,
    Spam,
    Timeout,
    MalformedMessage,
}

impl PenaltyReason {
    fn as_str(&self) -> &'static str {
        match self {
            PenaltyReason::InvalidBlock => "invalid_block",
            PenaltyReason::InvalidProofOfWork => "invalid_proof_of_work",
            PenaltyReason::InvalidTransaction => "invalid_transaction",
            PenaltyReason::InvalidMessage => "invalid_message",
            PenaltyReason::Spam => "spam",
            PenaltyReason::Timeout => "timeout",
            PenaltyReason::MalformedMessage => "malformed_message",
        }
    }
}

/// Penalize a peer for sending invalid data. May result in temporary ban.
fn penalize_peer(peer_scores: &mut PeerScores, addr: &SocketAddr, reason: PenaltyReason) {
    let now = Instant::now();
    let score = peer_scores.entry(*addr).or_insert_with(PeerScore::default);

    // Increment the appropriate counter based on reason; a full counter bans the
    // connection and its IP address (`PeerScores::ban`)
    let reason_str = reason.as_str();
    let (detail, ban) = match reason {
        PenaltyReason::InvalidMessage | PenaltyReason::MalformedMessage => {
            // Invalid message (timestamp out of range, malformed, etc.)
            score.invalid_messages = score.invalid_messages.saturating_add(1);
            (
                Some(format!("{} invalid messages", score.invalid_messages)),
                score.invalid_messages >= MAX_INVALID_MESSAGES,
            )
        }
        PenaltyReason::InvalidBlock | PenaltyReason::InvalidProofOfWork => {
            score.invalid_blocks += if matches!(reason, PenaltyReason::InvalidProofOfWork) {
                MAX_INVALID_BLOCKS
            } else {
                1
            };
            (
                Some(format!("{} invalid blocks", score.invalid_blocks)),
                score.invalid_blocks >= MAX_INVALID_BLOCKS,
            )
        }
        PenaltyReason::InvalidTransaction => {
            score.invalid_txs += 1;
            (
                Some(format!("{} invalid transactions", score.invalid_txs)),
                score.invalid_txs >= MAX_INVALID_TXS,
            )
        }
        _ => {
            // Generic penalty - increment failure count
            score.failure_count = score.failure_count.saturating_add(1);
            (None, false)
        }
    };
    match (detail, ban) {
        (Some(detail), true) => {
            let (ban_duration, offense) = peer_scores.ban(addr, detail.clone(), now);
            warn!(
                "Banned peer {} for {} (offense #{}): {} ({})",
                addr,
                format_duration(ban_duration),
                offense,
                reason_str,
                detail
            );
        }
        (Some(detail), false) => {
            warn!("Peer {} penalized for: {} ({})", addr, reason_str, detail);
        }
        (None, _) => warn!("Peer {} penalized for: {}", addr, reason_str),
    }
}

/// Maximum network message size (10MB - DoS protection)
pub const MAX_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

/// How often a peer's reader, waiting for a message, checks whether the node stopped.
const IDLE_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// How long the rest of an announced message may take. The sender gives up on its
/// write sooner (`GOSSIP_WRITE_TIMEOUT`).
const MESSAGE_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Most addresses in one peer exchange message, sent or read.
const MAX_PEERS_SHARED: usize = 20;

/// Most saved peers loaded at startup.
const MAX_SAVED_PEERS: usize = 64;

/// Most bytes of blocks or transactions in one reply. Leaves room for the rest of the
/// message: a peer drops a frame over `MAX_MESSAGE_SIZE`.
const MAX_REPLY_BYTES: usize = MAX_MESSAGE_SIZE - 1024;

/// Largest gossip handshake read from a peer. A real one is an address and a few
/// integers.
const MAX_HANDSHAKE_SIZE: usize = 4 * 1024;

// Protocol v2: All messages use frame byte prefix
// v1 peers (without framing) will fail to connect - this is intentional
// as we're pre-mainnet and can break wire format

/// Frame byte for messages. Encryption is the QUIC TLS session (hybrid key
/// exchange, D5-3); 0x01, the frame of the removed ML-KEM layer, is refused.
const MSG_FRAME_PLAINTEXT: u8 = 0x00;

/// A network message with the sender's clock time.
///
/// Carries no signature: the QUIC connection it arrives on is the authentication
/// (TLS 1.3 with hybrid ML-KEM key exchange, then the peer's ML-DSA-87 identity
/// proof, D5-2). The timestamp feeds the receiver's clock-drift scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimestampedMessage {
    /// The actual message payload
    pub message: NetworkMessage,
    /// Sender's clock (Unix epoch seconds)
    pub timestamp: u64,
}

/// Wrap a message with this node's clock time.
fn timestamped(message: NetworkMessage) -> TimestampedMessage {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    TimestampedMessage { message, timestamp }
}

/// How far a message's timestamp may be from this node's clock, in seconds.
const MESSAGE_TIME_WINDOW_SECS: u64 = 300;

/// Seconds since the Unix epoch by this node's clock.
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where a gossip message's timestamp falls against this node's clock.
#[derive(Debug, PartialEq, Eq)]
enum GossipTime {
    /// Within the window.
    InWindow,
    /// Older than the window. A node that fell behind reads its queued messages
    /// late, so this says as much about this node as about the sender: the message
    /// is dropped, and the sender is not penalized. On 2026-12-09 a node starved of
    /// CPU penalized its peers for exactly this, banned them and split the testnet.
    Stale,
    /// Ahead of the window: the sender's clock is fast. Falling behind cannot cause
    /// this, so the sender is penalized.
    Ahead,
}

fn gossip_time(timestamp: u64, now: u64) -> GossipTime {
    if timestamp > now + MESSAGE_TIME_WINDOW_SECS {
        GossipTime::Ahead
    } else if timestamp < now.saturating_sub(MESSAGE_TIME_WINDOW_SECS) {
        GossipTime::Stale
    } else {
        GossipTime::InWindow
    }
}

/// Reputation docked for a gossip timestamp ahead of this node's clock by more than
/// 2 minutes. Timestamps behind it are not docked, for the reason under
/// `GossipTime::Stale`; the handshake still refuses a peer whose clock is more
/// than 5 minutes off either way.
fn clock_drift_penalty(timestamp: u64, now: u64) -> Option<f64> {
    let ahead = timestamp.saturating_sub(now);
    if ahead > 240 {
        Some(15.0)
    } else if ahead > 180 {
        Some(10.0)
    } else if ahead > 120 {
        Some(5.0)
    } else {
        None
    }
}

/// Refuse a message whose timestamp is more than 5 minutes from this node's clock.
/// Used for the handshake, which is read as soon as the peer connects.
fn check_message_time(msg: &TimestampedMessage) -> crate::error::BlockchainResult<()> {
    if gossip_time(msg.timestamp, unix_now_secs()) != GossipTime::InWindow {
        return Err(crate::error::BlockchainError::Network(
            "Message timestamp out of acceptable range".to_string(),
        ));
    }
    Ok(())
}

/// Network message types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkMessage {
    /// Handshake - announce listen address and capability bitmask
    Handshake {
        listen_addr: String,
        /// Bitmask of CAP_* flags this peer supports. Peers MUST tolerate
        /// unknown bits (forward compatibility). Missing field = 0 (legacy peer).
        #[serde(default)]
        capabilities: u32,
    },
    /// Announce a new block (full block)
    NewBlock { block: Block },
    /// Announce a new block using compact format (BIP 152 style)
    NewCompactBlock { compact_block: sync::CompactBlock },
    /// Announce a new transaction
    NewTransaction { transaction: Transaction },
    // Sync by block number (RequestBlocks) was removed in D3b-5: block numbers do
    // not order a DAG. Catching up uses locator sync on the QUIC sync stream.
    /// Request full blocks by hash (for sync)
    RequestBlocksByHash { hashes: Vec<Hash> },
    /// Request missing parent blocks (for orphan pool)
    RequestMissingParents { hashes: Vec<Hash> },
    /// Send blocks (response to RequestBlocksByHash and RequestMissingParents)
    Blocks { blocks: Vec<Block> },
    /// Ping (keepalive with nonce for latency measurement)
    Ping { nonce: u64 },
    /// Pong (response to ping, echoes back nonce)
    Pong { nonce: u64 },
    /// Peer list request
    RequestPeers,
    /// Peer list response
    Peers { addresses: Vec<String> },
    /// Not sent, and ignored when received: a node that cannot rebuild a compact
    /// block asks for the full one. Kept, with `MissingTransactions`, because nodes
    /// up to testnet33 send it.
    GetMissingTransactions {
        block_hash: Hash,
        short_ids: Vec<[u8; 6]>,
        nonce: u64,
    },
    /// Not sent, and ignored when received
    MissingTransactions {
        block_hash: Hash,
        transactions: Vec<Transaction>,
    },
}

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
    /// QUIC connections map
    pub quic_connections: Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    /// Cached sorted peer list for fanout (timestamp, peer list)
    pub cached_fanout_peers: Arc<RwLock<Option<(Instant, Vec<SocketAddr>)>>>,
    /// Peers to sync from soon: they sent a block whose parents this node lacks
    /// (D3b-5). The node's sync task drains it (`NetworkManager::take_sync_wanted`).
    pub sync_wanted: Arc<Mutex<HashSet<SocketAddr>>>,
    /// Sends transactions received from a peer on to the others
    tx_relay: Arc<tx_relay::TxRelay>,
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
            quic_connections: peer_quic_connections.clone(),
            cached_fanout_peers: cached_fanout_peers.clone(),
            sync_wanted: sync_wanted.clone(),
            tx_relay: Arc::new(tx_relay::TxRelay::new(peer_gossip_streams.clone())),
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
        let expected = local_capabilities(&self.ctx.forks) & CAP_FORK5;
        let scores = self.peer_scores.read().await;
        let capabilities = || scores.values().filter_map(|s| s.capabilities);
        (
            capabilities().filter(|c| c & expected != expected).count(),
            capabilities()
                .filter(|c| c & !KNOWN_CAPABILITIES != 0)
                .count(),
        )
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

        info!(
            "Starting P2P network on {} (QUIC transport)",
            self.listen_addr
        );

        // Load persisted peers from sled storage and queue for reconnection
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
        let forks = self.ctx.forks;
        // Shutdown signal for graceful shutdown
        let mut shutdown_rx = self.shutdown_rx.clone();

        // Settles which connection to keep when a peer is connected twice.
        let own_id = self.node_id();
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
                                    let peer_count = peers.read().await.len();
                                    let subnet_counts = subnet_peer_counts.read().await;
                                    log_peer_diversity(peer_count, &subnet_counts);
                                }

                                info!("Peer {} authenticated as node {}", addr, hex::encode(peer_node_id));
                                peer_identities.write().await.insert(addr, peer_node_id);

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
                                    quic_connections: quic_connections.clone(),
                                    cached_fanout_peers: cached_fanout_peers.clone(),
                                    sync_wanted: sync_wanted.clone(),
                                    tx_relay: tx_relay.clone(),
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
        // here, before the handshake, so nothing it sends is read.
        if let Some(pinned) = self.pinned_node_id(addr).await {
            if pinned != peer_node_id {
                warn!(
                    "Peer {} proved node {} but is pinned to node {}; dropping it",
                    addr,
                    hex::encode(peer_node_id.0),
                    hex::encode(pinned.0)
                );
                connection.close(PIN_MISMATCH_CLOSE.into(), b"node ID does not match the pin");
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
                    "{} proved node {}, not the pinned node {}",
                    addr,
                    hex::encode(peer_node_id.0),
                    hex::encode(pinned.0)
                )));
            }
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
        self.peer_identities
            .write()
            .await
            .insert(addr, peer_node_id);

        // Log peer diversity after connecting to new peer
        {
            let peer_count = self.peers.read().await.len();
            let subnet_counts = self.subnet_peer_counts.read().await;
            log_peer_diversity(peer_count, &subnet_counts);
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
            return Err(crate::error::BlockchainError::Network(msg));
        }

        debug!("Sent handshake to {}", addr);

        // Send RequestPeers to discover more peers from this new connection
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

/// A peer's read buffer starts at this size.
const READ_BUF_INITIAL: usize = 8 * 1024;
/// A buffer grown past this by a large message is released before the next read,
/// so one 10 MB message does not pin 10 MB for the life of the connection.
const READ_BUF_KEEP: usize = 256 * 1024;

/// Drop a buffer that a large message grew past `READ_BUF_KEEP`.
fn release_large_buffer(buffer: &mut Vec<u8>) {
    if buffer.len() > READ_BUF_KEEP {
        *buffer = vec![0u8; READ_BUF_INITIAL];
    }
}

/// Handle a peer connection over QUIC
async fn handle_peer(
    send_stream: Arc<Mutex<quinn::SendStream>>,
    recv_stream: quinn::RecvStream,
    addr: SocketAddr,
    ctx: Arc<NetworkContext>,
    // `stable_id` of the connection these streams belong to.
    conn_id: usize,
) {
    // Handler logging disabled to reduce console noise
    // Starts small and grows to the largest message read; see `release_large_buffer`.
    let mut buffer = vec![0u8; READ_BUF_INITIAL];

    // The send_stream is already stored in gossip_streams by the caller
    // Connection stored - logging disabled to reduce console noise

    let mut recv_stream = recv_stream;

    // Debug: Track first message for diagnostic purposes
    let mut first_message = true;

    while *ctx.is_running.read().await {
        release_large_buffer(&mut buffer);
        // One read for the whole wait: a read dropped part way through the length loses
        // the bytes it took, and every later frame is read from the wrong place.
        let len_result = {
            let read = recv_stream.read_u32();
            tokio::pin!(read);
            loop {
                match tokio::time::timeout(IDLE_CHECK_INTERVAL, &mut read).await {
                    Ok(result) => break Some(result),
                    Err(_) if *ctx.is_running.read().await => {}
                    Err(_) => break None,
                }
            }
        };

        let len = match len_result {
            Some(Ok(len)) => len as usize,
            Some(Err(_)) => {
                cleanup_peer_state_on_error(
                    &ctx.peers,
                    &ctx.peer_scores,
                    &ctx.peer_count_atomic,
                    &ctx.connection_types,
                    &ctx.subnet_peer_counts,
                    &ctx.quic_connections,
                    &ctx.gossip_streams,
                    &ctx.peer_advertised_addrs,
                    &ctx.peer_request_peers_time,
                    &ctx.peer_exchange_lists,
                    &ctx.cached_fanout_peers,
                    addr,
                    conn_id,
                )
                .await;
                break;
            }
            None => break,
        };

        // No honest node sends a longer frame, and there is no way to find the next one
        // without reading this one, so the peer is dropped (DoS protection).
        if len > MAX_MESSAGE_SIZE {
            warn!(
                "Message from {} exceeds maximum size: {} bytes, dropping connection",
                addr, len
            );
            cleanup_peer_state_on_error(
                &ctx.peers,
                &ctx.peer_scores,
                &ctx.peer_count_atomic,
                &ctx.connection_types,
                &ctx.subnet_peer_counts,
                &ctx.quic_connections,
                &ctx.gossip_streams,
                &ctx.peer_advertised_addrs,
                &ctx.peer_request_peers_time,
                &ctx.peer_exchange_lists,
                &ctx.cached_fanout_peers,
                addr,
                conn_id,
            )
            .await;
            break;
        }

        // Protocol v2: Read frame byte + payload
        // total_len includes the frame byte, so payload_len = total_len - 1
        if len < 1 {
            warn!("Message from {} too short for frame byte", addr);
            continue;
        }
        let payload_len = len - 1;

        // Resize buffer if needed
        if payload_len > buffer.len() {
            buffer.resize(payload_len, 0);
        }

        // The peer announced the frame, so the rest of it must follow: a peer that stops
        // part way would keep the buffer.
        let body = async {
            let frame = recv_stream.read_u8().await.map_err(|e| e.to_string())?;
            recv_stream
                .read_exact(&mut buffer[..payload_len])
                .await
                .map_err(|e| e.to_string())?;
            Ok(frame)
        };
        let read_result = tokio::time::timeout(MESSAGE_BODY_TIMEOUT, body)
            .await
            .unwrap_or_else(|_| Err("the rest of a message did not arrive in time".to_string()));

        // Read message data
        match read_result {
            Ok(frame_byte) => {
                if first_message {
                    info!(
                        "[FRAME DEBUG] First message from {}: len={}, frame_byte=0x{:02x}",
                        addr, len, frame_byte
                    );
                    first_message = false;
                }
                // VULN-007: Only rate-limit known peers. A peer with a registered QUIC
                // connection proved its ML-DSA identity on connect (D5-2).
                let is_known = ctx.peers.read().await.contains(&addr);
                if !is_known {
                    let has_quic_connection = ctx.quic_connections.lock().await.contains_key(&addr);
                    if has_quic_connection {
                        info!(
                            "Auto-registering peer {} with an authenticated connection",
                            addr
                        );
                        ctx.peers.write().await.insert(addr);
                        ctx.peer_scores
                            .write()
                            .await
                            .entry(addr)
                            .or_insert_with(PeerScore::default);
                        ctx.peer_count_atomic
                            .fetch_add(1, std::sync::atomic::Ordering::Release);
                    } else {
                        warn!(
                            "Message from unknown peer {} (no authenticated connection), rejecting",
                            addr
                        );
                        continue; // Drop message from unknown peer
                    }
                }

                // Nothing from a banned peer is decoded, and it is disconnected
                if is_peer_banned(&*ctx.peer_scores.read().await, &addr) {
                    drop_peer(&ctx, addr, conn_id).await;
                    warn!("Disconnected banned peer {}", addr);
                    break;
                }

                // Process message based on frame byte
                let message_bytes = match frame_byte {
                    MSG_FRAME_PLAINTEXT => &buffer[..payload_len],
                    unknown => {
                        warn!("Unknown message frame byte 0x{:02x} from {}", unknown, addr);
                        continue; // Skip unknown frame types for forward compatibility
                    }
                };

                if let Ok(authenticated) = bincode::deserialize::<TimestampedMessage>(message_bytes)
                {
                    crate::metrics::PEER_TRAFFIC
                        .messages_received
                        .fetch_add(1, Ordering::Relaxed);
                    if let NetworkMessage::Handshake { capabilities, .. } = &authenticated.message {
                        if let Err(reason) = admit_handshake(&ctx, addr, *capabilities).await {
                            warn!("Disconnecting peer {}: {}", addr, reason);
                            drop_peer(&ctx, addr, conn_id).await;
                            break;
                        }
                    }
                    // BPR-005: rate limit before processing. A gossiped transaction
                    // takes from its own budget and is dropped, not banned, past it.
                    if !admit_message(
                        &mut *ctx.peer_scores.write().await,
                        &addr,
                        &authenticated.message,
                        Instant::now(),
                    ) {
                        debug!("Rate limit triggered for peer {}", addr);
                        continue; // Drop message and wait for next
                    }
                    let current_time = unix_now_secs();
                    match gossip_time(authenticated.timestamp, current_time) {
                        GossipTime::InWindow => {}
                        GossipTime::Stale => {
                            debug!(
                                "Dropping a message from {} sent {}s ago",
                                addr,
                                current_time - authenticated.timestamp
                            );
                            continue;
                        }
                        GossipTime::Ahead => {
                            warn!(
                                "Message from {} is {}s ahead of this node's clock",
                                addr,
                                authenticated.timestamp - current_time
                            );
                            // BPR-008: Penalize peer for invalid message (may result in ban)
                            if penalize_and_disconnect_if_banned(
                                &ctx,
                                addr,
                                conn_id,
                                PenaltyReason::InvalidMessage,
                            )
                            .await
                            {
                                break;
                            }
                            continue;
                        }
                    }

                    // Clock drift reputation docking (P2P Hardening Priority 1)
                    {
                        let drift_secs = authenticated.timestamp.abs_diff(current_time);
                        if let Some(penalty) =
                            clock_drift_penalty(authenticated.timestamp, current_time)
                        {
                            let mut scores = ctx.peer_scores.write().await;
                            if let Some(score) = scores.get_mut(&addr) {
                                // Rate-limit clock drift penalties to once per 60-second window
                                let should_apply = score
                                    .last_clock_drift_check
                                    .is_none_or(|last| last.elapsed().as_secs() >= 60);

                                if should_apply {
                                    score.clock_drift_penalties += penalty;
                                    score.last_clock_drift_check = Some(Instant::now());

                                    if score.clock_drift_penalties >= 50.0
                                        && (score.clock_drift_penalties - penalty) < 50.0
                                    {
                                        // First time crossing threshold — log with both timestamps
                                        warn!("Peer {} clock drift {}s (peer_time={}, local_time={}) — consider NTP synchronization",
                                            addr, drift_secs, authenticated.timestamp, current_time);
                                    }
                                }
                            }
                            drop(scores);
                        }
                    }

                    // Process the verified message (this may need to write responses)
                    let mining_manager = ctx.mining_manager.as_ref().and_then(Weak::upgrade);
                    if let Err(e) = process_message_with_arc(
                        authenticated.message,
                        &ctx.blockchain,
                        &ctx.peers,
                        &send_stream,
                        addr,
                        &ctx.orphan_pool,
                        mining_manager.as_ref(),
                        &ctx.gossip_streams,
                        ctx.peer_connect_tx.as_ref(),
                        ctx.listen_addr,
                        ctx.max_peers,
                        &ctx.tx_seen,
                        &ctx.block_seen,
                        &ctx.peer_scores,
                        &ctx.partition_detected,
                        &ctx.partition_start,
                        &ctx.last_block_received,
                        &ctx.local_tip_height,
                        &ctx.peer_advertised_addrs,
                        &ctx.peer_request_peers_time,
                        &ctx.peer_exchange_lists,
                        &ctx.sync_wanted,
                        &ctx.tx_relay,
                        &ctx.forks,
                    )
                    .await
                    {
                        warn!("Error processing message from {}: {}", addr, e);
                    } else {
                        let mut wrong_rules = false;
                        if let Some(s) = ctx.peer_scores.write().await.get_mut(&addr) {
                            s.last_seen = Instant::now();
                            s.success_count = s.success_count.saturating_add(1);
                            wrong_rules = s.wrong_rules;
                        }
                        if wrong_rules {
                            warn!(
                                "Disconnecting peer {}: it follows other consensus rules",
                                addr
                            );
                            drop_peer(&ctx, addr, conn_id).await;
                            break;
                        }
                    }
                } else {
                    // Reject unsigned messages - signature verification is mandatory
                    warn!("Rejected unsigned/invalid message from {} - all P2P messages must be signed", addr);
                    // BPR-008: Penalize peer for invalid message (may result in ban)
                    if penalize_and_disconnect_if_banned(
                        &ctx,
                        addr,
                        conn_id,
                        PenaltyReason::MalformedMessage,
                    )
                    .await
                    {
                        break;
                    }
                }
            }
            Err(e) => {
                warn!("Error reading from {}: {}", addr, e);
                cleanup_peer_state_on_error(
                    &ctx.peers,
                    &ctx.peer_scores,
                    &ctx.peer_count_atomic,
                    &ctx.connection_types,
                    &ctx.subnet_peer_counts,
                    &ctx.quic_connections,
                    &ctx.gossip_streams,
                    &ctx.peer_advertised_addrs,
                    &ctx.peer_request_peers_time,
                    &ctx.peer_exchange_lists,
                    &ctx.cached_fanout_peers,
                    addr,
                    conn_id,
                )
                .await;
                break;
            }
        }
    }
}

/// Handle incoming streams opened by the peer
/// This handles sync streams (type 0x02) and potentially other stream types
/// Handle all streams for a QUIC connection (gossip, sync)
/// This is the single entry point for all streams on a connection to avoid race conditions.
async fn handle_connection_streams(
    connection: quinn::Connection,
    peer_addr: SocketAddr,
    ctx: Arc<NetworkContext>,
) {
    use std::sync::atomic::Ordering;
    let conn_id = connection.stable_id();

    debug!("Starting connection stream handler for {}", peer_addr);

    // Track whether we've completed the gossip handshake
    let gossip_handshake_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    loop {
        // Accept incoming bidirectional streams
        match connection.accept_bi().await {
            Ok((mut send_stream, mut recv_stream)) => {
                // Read stream type byte
                let mut stream_type = [0u8; 1];
                match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    recv_stream.read_exact(&mut stream_type),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        match stream_type[0] {
                            STREAM_TYPE_GOSSIP => {
                                debug!("Received gossip stream from {}", peer_addr);

                                // Only process the first gossip stream
                                if gossip_handshake_done.load(Ordering::Relaxed) {
                                    warn!("Duplicate gossip stream from {}, ignoring", peer_addr);
                                    continue;
                                }

                                // Process gossip handshake inline
                                match process_gossip_handshake(
                                    send_stream,
                                    recv_stream,
                                    peer_addr,
                                    &ctx,
                                )
                                .await
                                {
                                    Ok((gossip_send, gossip_recv)) => {
                                        // Mark handshake as done
                                        gossip_handshake_done.store(true, Ordering::Relaxed);

                                        // Spawn handle_peer for gossip message processing
                                        let ctx_clone = ctx.clone();
                                        tokio::spawn(async move {
                                            handle_peer(
                                                gossip_send,
                                                gossip_recv,
                                                peer_addr,
                                                ctx_clone,
                                                conn_id,
                                            )
                                            .await;
                                        });
                                    }
                                    Err(e) => {
                                        warn!("Gossip handshake failed for {}: {}", peer_addr, e);
                                        // Clean up peer state
                                        cleanup_peer_state_on_error(
                                            &ctx.peers,
                                            &ctx.peer_scores,
                                            &ctx.peer_count_atomic,
                                            &ctx.connection_types,
                                            &ctx.subnet_peer_counts,
                                            &ctx.quic_connections,
                                            &ctx.gossip_streams,
                                            &ctx.peer_advertised_addrs,
                                            &ctx.peer_request_peers_time,
                                            &ctx.peer_exchange_lists,
                                            &ctx.cached_fanout_peers,
                                            peer_addr,
                                            conn_id,
                                        )
                                        .await;
                                        return;
                                    }
                                }
                            }
                            STREAM_TYPE_SYNC => {
                                debug!("Received sync stream from {}", peer_addr);
                                // Counts toward the message limit, like gossip.
                                let admitted = check_peer_rate_limit(
                                    &mut *ctx.peer_scores.write().await,
                                    &peer_addr,
                                );
                                if !admitted {
                                    drop_peer(&ctx, peer_addr, conn_id).await;
                                    warn!("Disconnected banned peer {}", peer_addr);
                                    return;
                                }
                                // Handle sync request in a spawned task
                                let blockchain_clone = ctx.blockchain.clone();
                                let peer_addr_clone = peer_addr;
                                tokio::spawn(async move {
                                    let served = tokio::time::timeout(
                                        SYNC_SERVE_TIMEOUT,
                                        handle_sync_stream(
                                            &mut send_stream,
                                            &mut recv_stream,
                                            peer_addr_clone,
                                            blockchain_clone,
                                        ),
                                    )
                                    .await;
                                    match served {
                                        Ok(Ok(())) => {}
                                        Ok(Err(e)) => warn!(
                                            "Sync stream handling failed for {}: {}",
                                            peer_addr_clone, e
                                        ),
                                        Err(_) => warn!(
                                            "Sync request from {} took too long, dropped",
                                            peer_addr_clone
                                        ),
                                    }
                                });
                            }
                            _ => {
                                warn!(
                                    "Unknown stream type 0x{:02x} from {}",
                                    stream_type[0], peer_addr
                                );
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        debug!("Failed to read stream type from {}: {}", peer_addr, e);
                    }
                    Err(_) => {
                        debug!("Timeout reading stream type from {}", peer_addr);
                    }
                }
            }
            Err(e) => {
                debug!("Connection closed or error for {}: {}", peer_addr, e);
                break;
            }
        }
    }

    debug!("Connection stream handler exiting for {}", peer_addr);
}

/// Process gossip handshake for an incoming stream
async fn process_gossip_handshake(
    send_stream: quinn::SendStream,
    recv_stream: quinn::RecvStream,
    peer_addr: SocketAddr,
    ctx: &NetworkContext,
) -> Result<(GossipStream, quinn::RecvStream), String> {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // We need mut references for reading/writing
    let mut send_stream = send_stream;
    let mut recv_stream = recv_stream;

    // Read handshake from the peer (they sent it when they opened the stream)
    // Protocol v2: [4-byte len][1-byte frame][payload]
    let handshake_len =
        match tokio::time::timeout(Duration::from_secs(10), recv_stream.read_u32()).await {
            Ok(Ok(len)) => len as usize,
            Ok(Err(e)) => return Err(format!("Failed to read handshake length: {}", e)),
            Err(_) => return Err("Timeout reading handshake length".to_string()),
        };

    // Protocol v2: len includes frame byte, so payload_len = len - 1
    if handshake_len < 1 {
        return Err("Handshake too short for frame byte".to_string());
    }
    if handshake_len > MAX_HANDSHAKE_SIZE {
        return Err(format!("handshake of {} bytes is too large", handshake_len));
    }
    let handshake_payload_len = handshake_len - 1;

    // Read frame byte and handshake data
    let mut handshake_frame_buf = [0u8; 1];
    if let Err(_) = tokio::time::timeout(
        Duration::from_secs(10),
        recv_stream.read_exact(&mut handshake_frame_buf),
    )
    .await
    {
        return Err("Timeout reading handshake frame byte".to_string());
    }

    // Verify frame byte is plaintext (0x00) for handshake
    if handshake_frame_buf[0] != MSG_FRAME_PLAINTEXT {
        warn!(
            "Unexpected handshake frame byte 0x{:02x} from {}",
            handshake_frame_buf[0], peer_addr
        );
        // Continue anyway - might be a future protocol version
    }

    // Read handshake payload data
    let mut handshake_buf = vec![0u8; handshake_payload_len];
    match tokio::time::timeout(
        Duration::from_secs(10),
        recv_stream.read_exact(&mut handshake_buf),
    )
    .await
    {
        Ok(Ok(_)) => {
            // Deserialize and verify handshake
            match bincode::deserialize::<TimestampedMessage>(&handshake_buf) {
                Ok(auth_msg) => {
                    debug!("Received handshake from inbound peer {}", peer_addr);

                    check_message_time(&auth_msg)
                        .map_err(|e| format!("Handshake refused: {}", e))?;
                    // Anything else first would skip the capability check
                    let NetworkMessage::Handshake {
                        listen_addr: peer_listen_addr,
                        capabilities: peer_caps,
                    } = auth_msg.message
                    else {
                        return Err("the first message is not a handshake".to_string());
                    };
                    // Reject peers that cannot validate IronDAG blocks
                    admit_handshake(ctx, peer_addr, peer_caps)
                        .await
                        .map_err(|reason| format!("Peer {} rejected: {}", peer_addr, reason))?;
                    debug!(
                        "Peer {} advertises address: {}, capabilities: {:#010x}",
                        peer_addr, peer_listen_addr, peer_caps
                    );
                    ctx.peer_advertised_addrs
                        .write()
                        .await
                        .insert(peer_addr, peer_listen_addr);
                }
                Err(e) => return Err(format!("Failed to deserialize handshake: {}", e)),
            }
        }
        Ok(Err(e)) => return Err(format!("Failed to read handshake: {}", e)),
        Err(_) => return Err("Timeout reading handshake".to_string()),
    }

    // Send our handshake response
    let handshake = NetworkMessage::Handshake {
        listen_addr: ctx.listen_addr.to_string(),
        capabilities: local_capabilities(&ctx.forks),
    };

    let auth_msg = timestamped(handshake);
    let handshake_data = bincode::serialize(&auth_msg)
        .map_err(|e| format!("Failed to serialize handshake: {}", e))?;

    // Protocol v2: [4-byte len][1-byte frame][payload]
    let mut response = Vec::with_capacity(4 + 1 + handshake_data.len());
    response.extend_from_slice(&((1 + handshake_data.len()) as u32).to_be_bytes());
    response.push(MSG_FRAME_PLAINTEXT);
    response.extend_from_slice(&handshake_data);

    if let Err(e) =
        tokio::time::timeout(Duration::from_secs(10), send_stream.write_all(&response)).await
    {
        return Err(format!("Failed to send handshake response: {}", e));
    }
    if let Err(e) = send_stream.flush().await {
        return Err(format!("Failed to flush handshake response: {}", e));
    }

    debug!("Sent handshake response to {}", peer_addr);

    // Wrap send stream for storage
    let gossip_stream: GossipStream = Arc::new(Mutex::new(send_stream));

    // Store the gossip stream
    ctx.gossip_streams
        .lock()
        .await
        .insert(peer_addr, gossip_stream.clone());

    Ok((gossip_stream, recv_stream))
}

/// Close code for a connection dropped because another connection to the same
/// peer is kept.
const DUPLICATE_CONNECTION_CLOSE: u32 = 2;
/// QUIC close code for a peer banned while connected (N-7).
const BANNED_PEER_CLOSE: u32 = 3;
/// QUIC close code sent to every peer when this node shuts down.
const SHUTDOWN_CLOSE: u32 = 4;
/// QUIC close code for a connection that lost its gossip stream
/// (`close_gossipless_connections`).
const GOSSIP_LOST_CLOSE: u32 = 6;
/// QUIC close code for a peer this node dropped: evicted, banned, refused at the
/// handshake, or after an error on its gossip stream.
const PEER_DROPPED_CLOSE: u32 = 7;

/// Of two live connections to one peer, whether to keep the new one. Both nodes
/// must keep the same connection, or each closes the one the other kept and both
/// are lost.
///
/// - The same node dialled both: keep the new one. The peer restarted or redialled,
///   and the old connection is stale; it may not have timed out yet.
/// - Each node dialled one (both dialled at once): keep the one dialled by the
///   lower node ID. Each side sees the same two IDs, so each keeps the same one.
fn keep_new_connection(
    own: &crate::quic_transport::NodeId,
    peer: &crate::quic_transport::NodeId,
    new_outbound: bool,
    existing_outbound: bool,
) -> bool {
    if new_outbound == existing_outbound {
        return true;
    }
    if new_outbound {
        own < peer
    } else {
        peer < own
    }
}

/// What `register_connection` did with a new connection.
enum Registration {
    /// No connection to the peer was recorded: this one is.
    New,
    /// It took the place of a recorded connection, which is returned if it was still
    /// open (the caller closes it). The peer is already counted.
    Replaced(Option<quinn::Connection>),
    /// An open connection to the peer, returned, is kept instead (the caller closes
    /// this one).
    Refused(quinn::Connection),
}

/// How long a refused connection's peer gets to show that the kept connection is
/// stale (`probe_kept_connection`).
const STALE_PROBE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// A peer that restarts dials again while this node still holds the connection to
/// its old process, which looks open until the idle timeout. When
/// `keep_new_connection` keeps that old connection, send a datagram on it. The
/// peer's new process answers a connection it does not know with a stateless reset
/// (its reset key survives restarts, `quic_transport::stateless_reset_key`), so a
/// stale connection closes within a round trip, and the peer, whose own dial was
/// just refused, is redialled. On a live connection the datagram is ignored.
fn probe_kept_connection(
    kept: quinn::Connection,
    addr: SocketAddr,
    redial: Option<mpsc::Sender<SocketAddr>>,
) {
    if kept.send_datagram(vec![0u8; 64].into()).is_err() {
        return;
    }
    tokio::spawn(async move {
        if tokio::time::timeout(STALE_PROBE_WAIT, kept.closed())
            .await
            .is_ok()
        {
            info!("Kept connection to {} was stale; redialling the peer", addr);
            if let Some(tx) = redial {
                let _ = tx.send(addr).await;
            }
        }
    });
}

/// Record an authenticated connection to `addr` and its direction, keeping one
/// connection per peer (`keep_new_connection`). The check and the writes happen
/// under the connection map's lock, so two connections that finish authenticating
/// at the same moment cannot both be kept, and the direction read for the
/// recorded connection is never stale.
async fn register_connection(
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    connection_types: &Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    addr: SocketAddr,
    connection: &quinn::Connection,
    outbound: bool,
    own: &crate::quic_transport::NodeId,
    peer: &crate::quic_transport::NodeId,
) -> Registration {
    let mut connections = quic_connections.lock().await;
    let registration = match connections.get(&addr) {
        None => Registration::New,
        Some(existing) if existing.stable_id() == connection.stable_id() => Registration::New,
        Some(existing) if existing.close_reason().is_some() => Registration::Replaced(None),
        Some(existing) => {
            let existing_outbound =
                connection_types.read().await.get(&addr) == Some(&ConnectionType::Outbound);
            if keep_new_connection(own, peer, outbound, existing_outbound) {
                Registration::Replaced(Some(existing.clone()))
            } else {
                return Registration::Refused(existing.clone());
            }
        }
    };
    connections.insert(addr, connection.clone());
    let direction = if outbound {
        ConnectionType::Outbound
    } else {
        ConnectionType::Inbound
    };
    connection_types.write().await.insert(addr, direction);
    registration
}

/// Undo `register_connection` for a connection refused afterwards, if it is still
/// the one recorded.
async fn unregister_connection(
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    connection_types: &Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    addr: SocketAddr,
    connection: &quinn::Connection,
) {
    let mut connections = quic_connections.lock().await;
    if connections
        .get(&addr)
        .is_some_and(|c| c.stable_id() == connection.stable_id())
    {
        connections.remove(&addr);
        connection_types.write().await.remove(&addr);
    }
}

/// Whether another connection to `addr` has taken this one's place. Its peer
/// state then belongs to that connection and must be left alone.
async fn connection_replaced(
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    addr: SocketAddr,
    connection: &quinn::Connection,
) -> bool {
    quic_connections
        .lock()
        .await
        .get(&addr)
        .is_some_and(|c| c.stable_id() != connection.stable_id())
}

/// Penalize a peer for a bad message and, if that bans it, disconnect it. Returns
/// whether the peer is banned. The score lock is released before the disconnect,
/// which takes it again: holding it there made the task wait on itself, and with
/// the lock held forever every block broadcast waited too (the testnet stall of
/// 2026-12-09).
async fn penalize_and_disconnect_if_banned(
    ctx: &NetworkContext,
    addr: SocketAddr,
    conn_id: usize,
    reason: PenaltyReason,
) -> bool {
    let banned = {
        let mut scores = ctx.peer_scores.write().await;
        penalize_peer(&mut scores, &addr, reason);
        scores.get(&addr).is_some_and(|score| score.is_banned())
    };
    if banned {
        drop_peer(ctx, addr, conn_id).await;
        warn!("Disconnected banned peer {}", addr);
    }
    banned
}

/// Close a peer's connection and clear its state (`cleanup_peer_state_on_error`).
async fn drop_peer(ctx: &NetworkContext, addr: SocketAddr, conn_id: usize) {
    cleanup_peer_state_on_error(
        &ctx.peers,
        &ctx.peer_scores,
        &ctx.peer_count_atomic,
        &ctx.connection_types,
        &ctx.subnet_peer_counts,
        &ctx.quic_connections,
        &ctx.gossip_streams,
        &ctx.peer_advertised_addrs,
        &ctx.peer_request_peers_time,
        &ctx.peer_exchange_lists,
        &ctx.cached_fanout_peers,
        addr,
        conn_id,
    )
    .await;
}

/// Cleanup peer state on error
/// Returns true if the peer was present and cleaned up, false otherwise
async fn cleanup_peer_state_on_error(
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    peer_scores: &Arc<RwLock<PeerScores>>,
    peer_count_atomic: &Arc<AtomicUsize>,
    connection_types: &Arc<RwLock<HashMap<SocketAddr, ConnectionType>>>,
    subnet_peer_counts: &Arc<RwLock<HashMap<[u8; 2], usize>>>,
    quic_connections: &Arc<Mutex<HashMap<SocketAddr, quinn::Connection>>>,
    gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    peer_advertised_addrs: &Arc<RwLock<HashMap<SocketAddr, String>>>,
    peer_request_peers_time: &Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    peer_exchange_lists: &Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    cached_fanout_peers: &Arc<RwLock<Option<(Instant, Vec<SocketAddr>)>>>,
    peer_addr: SocketAddr,
    conn_id: usize,
) -> bool {
    use std::sync::atomic::Ordering;

    // A connection that another one to the same peer replaced (`register_connection`)
    // must not clear the state that now belongs to its replacement. Checked and
    // removed under one lock, so a replacement recorded in between keeps its entry.
    {
        let mut connections = quic_connections.lock().await;
        if connections
            .get(&peer_addr)
            .is_some_and(|c| c.stable_id() != conn_id)
        {
            debug!(
                "Not clearing {}: its state belongs to a newer connection",
                peer_addr
            );
            return false;
        }
        // Left open, the connection would go on serving a peer no limit counts.
        if let Some(connection) = connections.remove(&peer_addr) {
            connection.close(PEER_DROPPED_CLOSE.into(), b"dropped");
        }
    }

    let was_present = peers.write().await.remove(&peer_addr);
    peer_scores.write().await.remove(&peer_addr);
    if was_present {
        let prev = peer_count_atomic.load(Ordering::Relaxed);
        if prev > 0 {
            peer_count_atomic.fetch_sub(1, Ordering::Relaxed);
        }
    }
    connection_types.write().await.remove(&peer_addr);
    gossip_streams.lock().await.remove(&peer_addr);
    peer_advertised_addrs.write().await.remove(&peer_addr);
    peer_request_peers_time.write().await.remove(&peer_addr);
    peer_exchange_lists.write().await.remove(&peer_addr);
    // An evicted peer's place was already given back (`evict_lowest_peer`).
    if let Some(prefix) = subnet_prefix_16(&peer_addr).filter(|_| was_present) {
        let mut subnet_counts = subnet_peer_counts.write().await;
        if let Some(count) = subnet_counts.get_mut(&prefix) {
            *count = count.saturating_sub(1);
        }
    }
    // Invalidate fanout cache since peer list changed
    *cached_fanout_peers.write().await = None;
    was_present
}

/// Longest a reply on the gossip stream may take to write. Replies can carry blocks,
/// up to `MAX_MESSAGE_SIZE`, so they get longer than a push. Without a limit, a peer
/// that stops reading would hold the stream for good.
const REPLY_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Write framed data to a send stream (length-prefixed with frame byte)
async fn write_framed(send_stream: &mut quinn::SendStream, data: &[u8]) -> Result<(), String> {
    let write = write_frame(send_stream, MSG_FRAME_PLAINTEXT, data);
    tokio::time::timeout(REPLY_WRITE_TIMEOUT, write)
        .await
        .unwrap_or_else(|_| Err(format!("write timed out after {:?}", REPLY_WRITE_TIMEOUT)))
}

/// Longest one gossip write may take, mostly waiting on the peer's flow control, and
/// longest it may wait for its turn before that.
const GOSSIP_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Write one frame to a peer's gossip stream. Returns `Ok(false)` when there is
/// no stream for the peer.
///
/// The map is locked only to look the stream up, never during the write: a peer
/// that stops reading must not hold up gossip to every other peer, nor the miner
/// that broadcasts through here. A write that takes longer than
/// `GOSSIP_WRITE_TIMEOUT` is abandoned and the stream dropped, since a frame cut
/// off part way leaves it unreadable. Sync still reaches that peer. A write that
/// waits that long for its turn behind others is skipped and the stream kept: it is
/// busy, not stalled.
async fn write_gossip(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    addr: SocketAddr,
    frame_byte: u8,
    data: &[u8],
) -> Result<bool, String> {
    write_gossip_within(streams, addr, frame_byte, data, GOSSIP_WRITE_TIMEOUT).await
}

/// `write_gossip` with the timeout given.
async fn write_gossip_within(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    addr: SocketAddr,
    frame_byte: u8,
    data: &[u8],
    timeout: std::time::Duration,
) -> Result<bool, String> {
    let Some(stream) = streams.lock().await.get(&addr).cloned() else {
        return Ok(false);
    };
    let Ok(mut send_stream) = tokio::time::timeout(timeout, stream.lock()).await else {
        return Err(format!(
            "gossip stream busy for {:?}; message not sent",
            timeout
        ));
    };
    let write = write_frame(&mut send_stream, frame_byte, data);
    let result = tokio::time::timeout(timeout, write)
        .await
        .unwrap_or_else(|_| Err(format!("write timed out after {:?}", timeout)));
    drop(send_stream);
    let Err(e) = result else {
        return Ok(true);
    };
    let mut map = streams.lock().await;
    if map.get(&addr).is_some_and(|s| Arc::ptr_eq(s, &stream)) {
        map.remove(&addr);
    }
    Err(format!("{}; gossip stream dropped", e))
}

/// Write one frame to several peers at once. A stalled peer can take up to
/// `GOSSIP_WRITE_TIMEOUT` to give up on; written one after another, every peer
/// after it in the list waited that long too. Results are in `peers` order.
async fn write_gossip_to_all(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    peers: &[SocketAddr],
    frame_byte: u8,
    data: &[u8],
) -> Vec<(SocketAddr, Result<bool, String>)> {
    write_gossip_to_all_within(streams, peers, frame_byte, data, GOSSIP_WRITE_TIMEOUT).await
}

async fn write_gossip_to_all_within(
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    peers: &[SocketAddr],
    frame_byte: u8,
    data: &[u8],
    timeout: std::time::Duration,
) -> Vec<(SocketAddr, Result<bool, String>)> {
    futures::future::join_all(peers.iter().map(|&addr| async move {
        let result = write_gossip_within(streams, addr, frame_byte, data, timeout).await;
        (addr, result)
    }))
    .await
}

/// Whether `connection` is a connection that has not closed. A known peer with no
/// connection has no gossip stream either, which is normal: the known peers can
/// include addresses this node is not connected to, such as a peer's old ports.
/// Only a live connection without a stream is worth a warning (testnet26 logged
/// 16 warnings a block for old addresses, 2026-12-14).
fn is_live(connection: Option<&quinn::Connection>) -> bool {
    connection.is_some_and(|c| c.close_reason().is_none())
}

/// Close the connection to each peer in `connected` that had no gossip stream on
/// this check and the one before (`missing`, kept between calls). A write that
/// times out drops the peer's stream (`write_gossip_within`), and a connection
/// takes only its first gossip stream, so nothing replaces it: the peer stays
/// connected and syncs, but gets no blocks or transactions pushed from this node.
/// Node A sent node B none for almost six hours on the testnet (2026-12-13).
/// Closing the connection lets the peer that dialled it dial again
/// (`Node::sync_with_peers`), which sets up new streams. Two checks in a row
/// spare a connection whose stream is still being set up. Returns the peers whose
/// connection was closed.
async fn close_gossipless_connections(
    connections: &Mutex<HashMap<SocketAddr, quinn::Connection>>,
    streams: &Mutex<HashMap<SocketAddr, GossipStream>>,
    connected: &[SocketAddr],
    missing: &mut HashSet<SocketAddr>,
) -> Vec<SocketAddr> {
    let now_missing: HashSet<SocketAddr> = {
        let streams = streams.lock().await;
        connected
            .iter()
            .copied()
            .filter(|addr| !streams.contains_key(addr))
            .collect()
    };
    let mut closed = Vec::new();
    for &addr in now_missing.intersection(missing) {
        let connection = connections.lock().await.get(&addr).cloned();
        if let Some(connection) = connection.filter(|c| is_live(Some(c))) {
            warn!(
                "No gossip stream to {} on two checks: closing its connection so it is set up again",
                addr
            );
            connection.close(GOSSIP_LOST_CLOSE.into(), b"gossip stream lost");
            closed.push(addr);
        }
    }
    *missing = now_missing;
    closed
}

/// Resets its stream when dropped before the frame is `whole`.
struct FrameInProgress<'a> {
    stream: &'a mut quinn::SendStream,
    whole: bool,
}

impl Drop for FrameInProgress<'_> {
    fn drop(&mut self) {
        if !self.whole {
            // Fails only if the stream is already closed.
            let _ = self.stream.reset(GOSSIP_LOST_CLOSE.into());
        }
    }
}

/// Write one length-prefixed frame with the given frame byte. If the frame is cut
/// off, by an error, a timeout or a caller that goes away, the stream is reset:
/// whatever is written next would be read as the rest of this frame.
async fn write_frame(
    send_stream: &mut quinn::SendStream,
    frame_byte: u8,
    data: &[u8],
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let total_len = 1 + data.len();
    let mut frame = FrameInProgress {
        stream: send_stream,
        whole: false,
    };
    frame
        .stream
        .write_u32(total_len as u32)
        .await
        .map_err(|e| format!("Failed to write length: {}", e))?;
    frame
        .stream
        .write_u8(frame_byte)
        .await
        .map_err(|e| format!("Failed to write frame byte: {}", e))?;
    frame
        .stream
        .write_all(data)
        .await
        .map_err(|e| format!("Failed to write data: {}", e))?;
    frame.whole = true;
    crate::metrics::PEER_TRAFFIC
        .messages_sent
        .fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Longest one sync request may take to serve. The asking node waits half this for
/// each of the reply's two parts (`SYNC_TIMEOUT_SECS`). Without a limit, a peer that
/// stops reading would hold the reply in memory for good.
const SYNC_SERVE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(2 * sync::SYNC_TIMEOUT_SECS);

/// Handle a sync protocol stream
async fn handle_sync_stream(
    send_stream: &mut quinn::SendStream,
    recv_stream: &mut quinn::RecvStream,
    peer_addr: SocketAddr,
    blockchain: Arc<RwLock<Blockchain>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use crate::network::sync::{
        MAX_BLOCKS_PER_REQUEST, SYNC_MAGIC, SYNC_TIMEOUT_SECS, SYNC_VERSION,
    };
    use std::time::Duration;

    // Read magic + version + request type
    let mut header = [0u8; 10];
    tokio::time::timeout(
        Duration::from_secs(SYNC_TIMEOUT_SECS),
        recv_stream.read_exact(&mut header),
    )
    .await??;

    // Verify magic
    if &header[0..8] != SYNC_MAGIC {
        warn!("Invalid magic from {} - possible attack", peer_addr);
        return Ok(());
    }

    let version = header[8];
    let request_type = header[9];

    // Only the current protocol: tip and locator requests (D3b-5).
    if version != SYNC_VERSION {
        warn!("Unsupported sync version {} from {}", version, peer_addr);
        return Ok(());
    }

    match request_type {
        2 => {
            // GetTip (D3b-5): the applied tip and its cumulative work.
            let tip = blockchain.read().await.sync_tip();
            let payload = crate::network::sync::encode_tip(tip);
            send_stream
                .write_all(&(payload.len() as u32).to_le_bytes())
                .await?;
            send_stream.write_all(&payload).await?;
            send_stream.flush().await?;
        }
        3 => {
            // GetBlocksAfter (D3b-5): the applied order after the newest block both
            // selected chains share, found from the peer's locator.
            use crate::network::sync::{decode_blocks_after, MAX_LOCATOR_HASHES};
            let mut len_bytes = [0u8; 4];
            tokio::time::timeout(
                Duration::from_secs(SYNC_TIMEOUT_SECS),
                recv_stream.read_exact(&mut len_bytes),
            )
            .await??;
            let locator_len = u32::from_le_bytes(len_bytes);
            if locator_len as usize > MAX_LOCATOR_HASHES {
                warn!(
                    "{} sent a locator of {} hashes, refused",
                    peer_addr, locator_len
                );
                return Ok(());
            }
            let mut rest = vec![0u8; 32 * locator_len as usize + 12];
            tokio::time::timeout(
                Duration::from_secs(SYNC_TIMEOUT_SECS),
                recv_stream.read_exact(&mut rest),
            )
            .await??;
            let (locator, offset, max) = match decode_blocks_after(locator_len, &rest) {
                Ok(request) => request,
                Err(e) => {
                    warn!("{} sent a bad GetBlocksAfter request: {}", peer_addr, e);
                    return Ok(());
                }
            };
            let max = (max as u64).min(MAX_BLOCKS_PER_REQUEST) as usize;
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            // Keeps the reply under the client's response limit, with some room spare.
            const BUDGET: usize = crate::network::sync::MAX_SYNC_RESPONSE_SIZE as usize - 64 * 1024;
            let blocks = blockchain
                .read()
                .await
                .blocks_after(&locator, offset, max, BUDGET);
            info!(
                "Sending {} blocks after the fork point (offset {}) to {}",
                blocks.len(),
                offset,
                peer_addr
            );

            let mut payload = Vec::new();
            payload.extend_from_slice(&(blocks.len() as u64).to_le_bytes());
            payload.extend_from_slice(&bincode::serialize(&blocks)?);
            send_stream
                .write_all(&(payload.len() as u32).to_le_bytes())
                .await?;
            send_stream.write_all(&payload).await?;
            send_stream.flush().await?;
        }
        _ => {
            warn!(
                "Unknown request type {} from {} - possible attack",
                request_type, peer_addr
            );
        }
    }

    Ok(())
}

/// The blocks of `hashes` this node holds, in that order, up to the first that would
/// take them past `max_bytes`. The peer gets the rest through sync.
fn blocks_for_reply(chain: &Blockchain, hashes: &[Hash], max_bytes: usize) -> Vec<Block> {
    let mut size = 0;
    hashes
        .iter()
        .filter_map(|hash| chain.get_block_by_hash(hash))
        .take_while(|block| {
            size += block.encoded_size();
            size <= max_bytes
        })
        .collect()
}

/// Process incoming network message with QUIC send stream
async fn process_message_with_arc(
    message: NetworkMessage,
    blockchain: &Arc<RwLock<Blockchain>>,
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    send_stream: &Arc<Mutex<quinn::SendStream>>,
    from_addr: SocketAddr,
    // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
    orphan_pool: &Arc<sync::OrphanPool>,
    mining_manager: Option<&Arc<crate::mining::MiningManager>>,
    gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    peer_connect_tx: Option<&mpsc::Sender<SocketAddr>>,
    listen_addr: SocketAddr,
    max_peers: Option<u32>,
    tx_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    block_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    peer_scores: &Arc<RwLock<PeerScores>>,
    // Partition detection fields
    partition_detected: &Arc<AtomicBool>,
    partition_start: &Arc<RwLock<Option<Instant>>>,
    last_block_received: &Arc<RwLock<Instant>>,
    local_tip_height: &Arc<AtomicU64>,
    // Peer exchange fields
    peer_advertised_addrs: &Arc<RwLock<HashMap<SocketAddr, String>>>,
    peer_request_peers_time: &Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    // Jaccard Sybil detection
    peer_exchange_lists: &Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    // Peers to sync from soon (D3b-5)
    sync_wanted: &Arc<Mutex<HashSet<SocketAddr>>>,
    tx_relay: &Arc<tx_relay::TxRelay>,
    forks: &ForkSchedule,
) -> crate::error::BlockchainResult<()> {
    process_message(
        message,
        blockchain,
        peers,
        send_stream,
        from_addr,
        orphan_pool,
        mining_manager,
        gossip_streams,
        peer_connect_tx,
        listen_addr,
        max_peers,
        tx_seen,
        block_seen,
        peer_scores,
        partition_detected,
        partition_start,
        last_block_received,
        local_tip_height,
        peer_advertised_addrs,
        peer_request_peers_time,
        peer_exchange_lists,
        sync_wanted,
        tx_relay,
        forks,
    )
    .await
}

/// Store a checked block whose parents are missing in the orphan pool. Orphans it
/// pushes out are forgotten as seen, so a relay of one is not dropped as a
/// duplicate. A block outside the window around the local `tip` is not stored
/// (N-5). Returns the block's parents, to request from the sender, or nothing if
/// it was not stored.
async fn store_orphan(
    orphan_pool: &sync::OrphanPool,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    block: CheckedBlock,
    from_addr: SocketAddr,
    tip: u64,
) -> Vec<Hash> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if !sync::orphan_in_window(block.block(), tip, now) {
        debug!(
            "Orphan #{} from {} is outside the window around tip {}; not stored",
            block.block().header.block_number,
            from_addr,
            tip
        );
        return Vec::new();
    }
    let added = orphan_pool.add_orphan(block, from_addr).await;
    if !added.parents.is_empty() {
        crate::metrics::PEER_BLOCK_COUNTERS.orphan_stored(added.evicted.len());
    }
    if !added.evicted.is_empty() {
        let mut seen = block_seen.write().await;
        for hash in &added.evicted {
            seen.remove(hash);
        }
    }
    added.parents
}

/// Add every orphan whose parents are all in the chain, again while that makes
/// more ready (N-2). Orphans still missing a parent stay in the pool. The chain is
/// taken once per orphan, not for the whole pass. An orphan the chain refuses has
/// its hash forgotten as seen, so the genuine block with that hash is still
/// accepted (N-6), and its sender is penalized. Returns how many were added.
async fn resolve_orphans(
    blockchain: &RwLock<Blockchain>,
    orphan_pool: &sync::OrphanPool,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    peer_scores: &RwLock<PeerScores>,
) -> usize {
    let mut added = 0;
    loop {
        let ready = {
            let bc = blockchain.read().await;
            orphan_pool
                .take_ready(|hash| bc.has_block_hash(hash) || bc.get_block_by_hash(hash).is_some())
                .await
        };
        if ready.is_empty() {
            return added;
        }
        for (orphan, peer) in ready {
            let hash = orphan.block().hash;
            let number = orphan.block().header.block_number;
            let result = blockchain.write().await.add_checked_block(orphan).await;
            match result {
                Ok(true) => added += 1,
                Ok(false) => {}
                Err(crate::error::BlockchainError::ReorgRefused(reason)) => {
                    warn!("Orphan #{} from {} refused: {}", number, peer, reason);
                }
                Err(e) => {
                    warn!("Orphan #{} from {} refused: {}", number, peer, e);
                    block_seen.write().await.remove(&hash);
                    penalize_peer(
                        &mut *peer_scores.write().await,
                        &peer,
                        PenaltyReason::InvalidBlock,
                    );
                }
            }
            tokio::task::yield_now().await;
        }
    }
}

/// Check a block from a peer before it takes the chain lock or enters the orphan
/// pool (H-1, H-2). `Blockchain::check_block` runs on a blocking thread, so an
/// invalid block never holds the chain. A Stream B block first spends one unit of
/// the peer's verification budget, then needs a free Stream B pool permit, so all
/// peers together queue at most one hash per pool worker. Returns None if the
/// block is refused: over budget or no permit free (dropped without penalty), or
/// invalid (penalized; a bad proof of work bans, and a block made under other rules
/// marks the peer `wrong_rules` instead). Either way its declared hash is forgotten, so the genuine block with that
/// hash is still accepted later (L-4).
async fn check_peer_block(
    block: &Block,
    forks: &ForkSchedule,
    from_addr: SocketAddr,
    block_seen: &RwLock<HashMap<Hash, Instant>>,
    peer_scores: &RwLock<PeerScores>,
) -> Option<CheckedBlock> {
    let mut permit = None;
    if block.header.stream_type == crate::types::StreamType::StreamB {
        let within_budget = peer_scores
            .write()
            .await
            .spend_verify_budget(&from_addr, Instant::now());
        if !within_budget {
            debug!(
                "Dropping Stream B block #{} from {}: verification budget spent",
                block.header.block_number, from_addr
            );
            crate::metrics::PEER_BLOCK_COUNTERS
                .refused(crate::metrics::BlockRefusal::StreamBUnchecked);
            block_seen.write().await.remove(&block.hash);
            return None;
        }
        permit = crate::pow::stream_b_pool().try_permit();
        if permit.is_none() {
            debug!(
                "Dropping Stream B block #{} from {}: Stream B pool is full",
                block.header.block_number, from_addr
            );
            crate::metrics::PEER_BLOCK_COUNTERS
                .refused(crate::metrics::BlockRefusal::StreamBUnchecked);
            block_seen.write().await.remove(&block.hash);
            return None;
        }
    }
    let candidate = block.clone();
    let forks = *forks;
    let checked = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Blockchain::check_block(candidate, &forks)
    })
    .await
    .unwrap_or(Err(crate::error::BlockValidationError::UnsupportedStream));
    match checked {
        Ok(checked) => Some(checked),
        Err(e) => {
            warn!(
                "Block #{} from {} refused: {}",
                block.header.block_number, from_addr, e
            );
            crate::metrics::PEER_BLOCK_COUNTERS.refused(
                crate::metrics::BlockRefusal::from_validation(&e, block.header.stream_type),
            );
            block_seen.write().await.remove(&block.hash);
            let mut scores = peer_scores.write().await;
            if is_wrong_rules(&e) {
                scores.entry(from_addr).or_default().wrong_rules = true;
            } else {
                penalize_peer(&mut scores, &from_addr, block_penalty(&e));
            }
            None
        }
    }
}

async fn process_message(
    message: NetworkMessage,
    blockchain: &Arc<RwLock<Blockchain>>,
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    send_stream: &Arc<Mutex<quinn::SendStream>>,
    from_addr: SocketAddr,
    // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
    orphan_pool: &Arc<sync::OrphanPool>,
    mining_manager: Option<&Arc<crate::mining::MiningManager>>,
    _gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    peer_connect_tx: Option<&mpsc::Sender<SocketAddr>>,
    listen_addr: SocketAddr,
    max_peers: Option<u32>,
    tx_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    block_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    peer_scores: &Arc<RwLock<PeerScores>>,
    // Partition detection fields
    partition_detected: &Arc<AtomicBool>,
    partition_start: &Arc<RwLock<Option<Instant>>>,
    last_block_received: &Arc<RwLock<Instant>>,
    local_tip_height: &Arc<AtomicU64>,
    // Peer exchange fields
    peer_advertised_addrs: &Arc<RwLock<HashMap<SocketAddr, String>>>,
    peer_request_peers_time: &Arc<RwLock<HashMap<SocketAddr, Instant>>>,
    // Jaccard Sybil detection
    peer_exchange_lists: &Arc<RwLock<HashMap<SocketAddr, HashSet<SocketAddr>>>>,
    // Peers to sync from soon (D3b-5)
    sync_wanted: &Arc<Mutex<HashSet<SocketAddr>>>,
    tx_relay: &Arc<tx_relay::TxRelay>,
    forks: &ForkSchedule,
) -> crate::error::BlockchainResult<()> {
    match message {
        NetworkMessage::Handshake {
            listen_addr: peer_listen_addr,
            capabilities: peer_caps,
        } => {
            debug!(
                "Received handshake from {}, listen address: {}, capabilities: {:#010x}",
                from_addr, peer_listen_addr, peer_caps
            );
            // Keep peer keyed by actual remote address (from_addr) only. Do NOT insert
            // listen_sock_addr into peers or remap the connection: multiple sync nodes
            // often advertise the same address (e.g. 127.0.0.1:8080), which would collapse
            // to one entry and cause "only syncs to one device". Keying by from_addr
            // gives one entry per TCP connection so broadcast and sync work for all peers.
            if peer_listen_addr.parse::<SocketAddr>().is_err() {
                warn!("Invalid listen address in handshake: {}", peer_listen_addr);
            } else {
                // Store the advertised address for peer exchange
                peer_advertised_addrs
                    .write()
                    .await
                    .insert(from_addr, peer_listen_addr);
            }
            // Peer already in peers (inserted on accept). Connection already stored under from_addr.
        }
        NetworkMessage::NewBlock { block } => {
            // Check if we've already seen this block (for novelty tracking)
            let is_novel = {
                let block_seen_read = block_seen.read().await;
                !block_seen_read.contains_key(&block.hash)
            };

            // Update novelty tracking before deduplication check
            {
                let mut scores = peer_scores.write().await;
                if let Some(score) = scores.get_mut(&from_addr) {
                    if is_novel {
                        score.novel_blocks = score.novel_blocks.saturating_add(1);
                    } else {
                        score.duplicate_blocks = score.duplicate_blocks.saturating_add(1);
                    }
                }
            }

            // Check if we've already seen this block (deduplication)
            {
                let mut block_seen = block_seen.write().await;
                if block_seen.contains_key(&block.hash) {
                    debug!(
                        "[DEDUP] Block 0x{} already seen, skipping",
                        hex::encode(&block.hash.0[..8])
                    );
                    return Ok(());
                }
                // Mark as seen before processing (atomic insert + cleanup)
                block_seen.insert(block.hash, Instant::now());
                // Evict old entries if cache is full
                evict_seen_cache(&mut block_seen, 10_000);
            }

            // Partition detection: Check peer divergence (peer ahead of us)
            let local_height = local_tip_height.load(Ordering::Relaxed);
            let peer_height = block.header.block_number;
            if peer_height > local_height + PARTITION_PEER_DIVERGENCE_BLOCKS {
                let diff = peer_height.saturating_sub(local_height);
                warn!(
                    "[PARTITION] Peer {} is {} blocks ahead (local: {}, peer: {}) - syncing",
                    from_addr, diff, local_height, peer_height
                );
            }

            // Calculate freshness (delta from local tip)
            let height_delta = if local_height > peer_height {
                local_height - peer_height
            } else {
                0
            };

            // Checked off the chain lock (H-2): an invalid block never takes it.
            let Some(checked) =
                check_peer_block(&block, forks, from_addr, block_seen, peer_scores).await
            else {
                return Ok(());
            };

            let mut bc = blockchain.write().await;

            // Check if block is orphan (missing parents)
            let mut is_orphan = false;
            let mut _missing_parent: Option<crate::types::Hash> = None;
            for parent_hash in &block.header.parent_hashes {
                if bc.get_block_by_hash(parent_hash).is_none() {
                    is_orphan = true;
                    _missing_parent = Some(*parent_hash);
                    break;
                }
            }

            if is_orphan {
                // Not while holding the chain: the reply below waits on the
                // peer's flow control, and a stalled peer would stall this node.
                let tip = bc.latest_block_number();
                drop(bc);
                let missing_parents =
                    store_orphan(orphan_pool, block_seen, checked, from_addr, tip).await;
                if !missing_parents.is_empty() {
                    let request = NetworkMessage::RequestMissingParents {
                        hashes: missing_parents,
                    };
                    let data = bincode::serialize(&timestamped(request))?;
                    let _ = write_framed(&mut *send_stream.lock().await, &data).await;
                }
                // The direct parents may not be enough: the sender is on a branch
                // this node lacks. Sync from it (D3b-5).
                sync_wanted.lock().await.insert(from_addr);
            } else {
                match bc.add_checked_block(checked).await {
                    Ok(true) => {
                        // Update local tip height
                        local_tip_height.store(block.header.block_number, Ordering::Relaxed);

                        // Partition recovery: Check if we were in a partition
                        let was_partitioned = partition_detected.swap(false, Ordering::Relaxed);
                        if was_partitioned {
                            let partition_start_time = *partition_start.read().await;
                            if let Some(start) = partition_start_time {
                                let duration_secs = start.elapsed().as_secs();
                                warn!("[PARTITION] Recovery detected after {}s partition - resuming normal operation", duration_secs);
                            }
                            *partition_start.write().await = None;
                        }

                        // Update last_block_received timestamp
                        *last_block_received.write().await = Instant::now();

                        // Track valid block delivered from this peer with freshness scoring
                        {
                            let mut scores = peer_scores.write().await;
                            if let Some(score) = scores.get_mut(&from_addr) {
                                score.blocks_delivered += 1;
                                score.last_block_height_delta = height_delta as i64;

                                // Freshness scoring: compare block height to local tip
                                if height_delta > STALE_BLOCK_THRESHOLD {
                                    score.stale_blocks = score.stale_blocks.saturating_add(1);

                                    // Check if stale ratio exceeds 50% and warn
                                    let total_blocks =
                                        score.stale_blocks.saturating_add(score.fresh_blocks);
                                    if total_blocks >= FRESHNESS_MIN_SAMPLE_SIZE {
                                        let stale_pct = (score.stale_blocks as f64
                                            / total_blocks as f64)
                                            * 100.0;
                                        if stale_pct > 50.0 {
                                            warn!("Peer {} has {:.0}% stale blocks ({}/{}), possible eclipse or dead fork",
                                                  from_addr, stale_pct, score.stale_blocks, total_blocks);
                                        }
                                    }
                                } else {
                                    score.fresh_blocks = score.fresh_blocks.saturating_add(1);
                                }
                            }
                        }

                        // Relay block to random subset of peers (fanout)
                        // Don't relay to the peer we received it from
                        drop(bc); // Release blockchain lock before relay
                        relay_block_to_peers(
                            &block,
                            from_addr,
                            peers,
                            _gossip_streams,
                            block_seen,
                            mining_manager,
                        )
                        .await;

                        // Then the orphans this block unblocks.
                        resolve_orphans(blockchain, orphan_pool, block_seen, peer_scores).await;
                    }
                    Ok(false) => { /* duplicate, already had block */ }
                    Err(crate::error::BlockchainError::ReorgRefused(reason)) => {
                        // A valid block on a branch forked deeper than this node will
                        // switch. An honest peer on the other side sends these: no
                        // penalty (D3b-5).
                        warn!(
                            "Block #{} from {} refused: {}",
                            block.header.block_number, from_addr, reason
                        );
                    }
                    Err(e) => {
                        error!("Failed to add block #{}: {}", block.header.block_number, e);
                        // The seen-set is keyed on a hash the block itself declared. Forget it
                        // so a mangled copy cannot make us drop the genuine block.
                        block_seen.write().await.remove(&block.hash);
                        // Penalize peer for sending invalid block
                        let mut scores = peer_scores.write().await;
                        penalize_peer(&mut scores, &from_addr, PenaltyReason::InvalidBlock);
                    }
                }
            }
        }
        NetworkMessage::NewCompactBlock { compact_block } => {
            // No block holds more transactions than this; checked before the block
            // is marked seen, so a padded copy cannot shadow the real one.
            let tx_count = compact_block.short_ids.len() + compact_block.prefilled_txs.len();
            if tx_count > sync::MAX_BLOCK_TXS {
                warn!(
                    "Ignoring compact block from {} with {} transactions (max {})",
                    from_addr,
                    tx_count,
                    sync::MAX_BLOCK_TXS
                );
                return Ok(());
            }

            // Calculate the block hash from the header
            // The declared proof-of-work hash, as for a full block. The check after
            // rebuilding recomputes it and refuses the block if it differs.
            let block_hash = compact_block.block_hash();

            // Check if we've already seen this block (deduplication)
            {
                let mut block_seen = block_seen.write().await;
                if block_seen.contains_key(&block_hash) {
                    debug!(
                        "[DEDUP] Compact block 0x{} already seen, skipping",
                        hex::encode(&block_hash.0[..8])
                    );
                    return Ok(());
                }
                // Mark as seen before processing (atomic insert + cleanup)
                block_seen.insert(block_hash, Instant::now());
                // Evict old entries if cache is full
                evict_seen_cache(&mut block_seen, 10_000);
            }

            // Partition detection: Check peer divergence (peer ahead of us)
            let local_height = local_tip_height.load(Ordering::Relaxed);
            let peer_height = compact_block.header.block_number;
            if peer_height > local_height + PARTITION_PEER_DIVERGENCE_BLOCKS {
                let diff = peer_height.saturating_sub(local_height);
                warn!(
                    "[PARTITION] Peer {} is {} blocks ahead (local: {}, peer: {}) - syncing",
                    from_addr, diff, local_height, peer_height
                );
            }

            let mut rebuilt = false;
            let mut reconstructed_block: Option<Block> = None;

            if let Some(mining_mgr) = mining_manager {
                // Try to reconstruct the block with the pooled transactions it names
                let known = mining_mgr
                    .transactions_by_short_id(&compact_block.short_ids, compact_block.nonce)
                    .await;
                if let Some(block) = compact_block.to_block(known) {
                    rebuilt = true;
                    // Checked off the chain lock, as for a full block (H-2).
                    let Some(checked) =
                        check_peer_block(&block, forks, from_addr, block_seen, peer_scores).await
                    else {
                        return Ok(());
                    };

                    let mut bc = blockchain.write().await;

                    // Check if block is orphan (missing parents)
                    let mut is_orphan = false;
                    for parent_hash in &block.header.parent_hashes {
                        if bc.get_block_by_hash(parent_hash).is_none() {
                            is_orphan = true;
                            break;
                        }
                    }

                    if is_orphan {
                        // Not while holding the chain (see the full-block case).
                        let tip = bc.latest_block_number();
                        drop(bc);
                        let missing_parents =
                            store_orphan(orphan_pool, block_seen, checked, from_addr, tip).await;
                        if !missing_parents.is_empty() {
                            let request = NetworkMessage::RequestMissingParents {
                                hashes: missing_parents,
                            };
                            let data = bincode::serialize(&timestamped(request))?;
                            let _ = write_framed(&mut *send_stream.lock().await, &data).await;
                        }
                        // As for a full block: sync from the sender (D3b-5).
                        sync_wanted.lock().await.insert(from_addr);
                    } else {
                        match bc.add_checked_block(checked).await {
                            Ok(true) => {
                                reconstructed_block = Some(block.clone());

                                // Update local tip height
                                local_tip_height
                                    .store(block.header.block_number, Ordering::Relaxed);

                                // Partition recovery: Check if we were in a partition
                                let was_partitioned =
                                    partition_detected.swap(false, Ordering::Relaxed);
                                if was_partitioned {
                                    let partition_start_time = *partition_start.read().await;
                                    if let Some(start) = partition_start_time {
                                        let duration_secs = start.elapsed().as_secs();
                                        warn!("[PARTITION] Recovery detected after {}s partition - resuming normal operation", duration_secs);
                                    }
                                    *partition_start.write().await = None;
                                }

                                // Update last_block_received timestamp
                                *last_block_received.write().await = Instant::now();

                                // Then the orphans this block unblocks.
                                drop(bc);
                                resolve_orphans(blockchain, orphan_pool, block_seen, peer_scores)
                                    .await;
                            }
                            Ok(false) => { /* duplicate, already had block */ }
                            Err(e) => warn!("Failed to add reconstructed block: {}", e),
                        }
                    }
                }
            }

            // If reconstruction succeeded, relay the block
            if let Some(block) = reconstructed_block {
                // Relay block to random subset of peers (fanout)
                // Don't relay to the peer we received it from
                relay_block_to_peers(
                    &block,
                    from_addr,
                    peers,
                    _gossip_streams,
                    block_seen,
                    mining_manager,
                )
                .await;
            }

            // If reconstruction failed, request full block
            if !rebuilt {
                // Nothing received so far is tied to the hash, so it is not seen yet: a
                // made-up compact block must not hide the real one from another peer.
                // shortcut: each peer that announces it is asked for the full block,
                // until requests in flight are tracked (compact relay).
                block_seen.write().await.remove(&block_hash);
                debug!(
                    "[COMPACT_MISS] Requesting full block 0x{} from peer {}",
                    hex::encode(&block_hash.0[..8]),
                    from_addr
                );
                let request = NetworkMessage::RequestBlocksByHash {
                    hashes: vec![block_hash],
                };
                let data = bincode::serialize(&timestamped(request))?;
                write_framed(&mut *send_stream.lock().await, &data)
                    .await
                    .map_err(crate::error::BlockchainError::Network)?;
            }
        }
        NetworkMessage::NewTransaction { transaction } => {
            // QUA-005: Transaction deduplication guard
            // Check if we've already seen this transaction (deduplication)
            // 1. Check tx_seen cache (tracks all seen tx hashes)
            // 2. Note: Pool deduplication handled by tx_seen mirroring pool contents
            // 3. Note: Recent block history check would require blockchain.recent_tx_hashes access
            {
                let mut tx_seen = tx_seen.write().await;
                if tx_seen.contains_key(&transaction.hash) {
                    debug!(
                        "Duplicate transaction {} rejected",
                        hex::encode(&transaction.hash.0[..8])
                    );
                    return Ok(());
                }
                // Mark as seen before processing (atomic insert + cleanup)
                tx_seen.insert(transaction.hash, Instant::now());
                // Evict old entries if cache is full
                evict_seen_cache(&mut tx_seen, 10_000);
            }

            debug!(
                "Received transaction 0x{} from {}",
                hex::encode(&transaction.hash.0[..8]),
                from_addr
            );

            // Add transaction to mining pool if mining manager is available
            if let Some(mining_mgr) = mining_manager {
                let claimed_hash = transaction.hash;
                // A costly signature (SQIsign, SLH-DSA) is checked only within the
                // sender's per-IP budget. Over budget is dropped without a penalty and
                // forgotten, so the transaction can still arrive from another peer.
                let surcharge = crate::blockchain::signature_surcharge(&transaction);
                if surcharge > 0
                    && !peer_scores.write().await.spend_signature_budget(
                        &from_addr,
                        surcharge,
                        Instant::now(),
                    )
                {
                    debug!(
                        "Dropping transaction 0x{} from {}: signature budget spent",
                        hex::encode(&claimed_hash.0[..8]),
                        from_addr
                    );
                    tx_seen.write().await.remove(&claimed_hash);
                    return Ok(());
                }
                match mining_mgr.add_transaction(transaction.clone()).await {
                    // A valid transaction the pool cannot take now (already held,
                    // already mined, nonce too far ahead): drop it, no penalty.
                    Err(crate::error::BlockchainError::PoolRejected(reason)) => {
                        debug!(
                            "Dropping relayed transaction 0x{} from {}: {}",
                            hex::encode(&claimed_hash.0[..8]),
                            from_addr,
                            reason
                        );
                        tx_seen.write().await.remove(&claimed_hash);
                    }
                    Err(e) => {
                        warn!("Failed to add received transaction to pool: {}", e);
                        // The hash was claimed by the sender, not verified. Forget it so
                        // an invalid copy cannot block the genuine transaction with that hash.
                        tx_seen.write().await.remove(&claimed_hash);
                        // Penalize peer for sending invalid transaction
                        let mut scores = peer_scores.write().await;
                        penalize_peer(&mut scores, &from_addr, PenaltyReason::InvalidTransaction);
                    }
                    Ok(()) => {
                        debug!("Transaction added to pool");
                        tx_relay.forward(transaction, from_addr).await;
                    }
                }
            } else {
                warn!("No mining manager available - transaction not added to pool");
            }
        }
        // Sync strategy: block-range sync chosen over headers-first for DAG compatibility.
        // Headers-first sync removed as dead code — DAG block structure makes
        // header-only validation insufficient.
        NetworkMessage::RequestBlocksByHash { hashes }
        | NetworkMessage::RequestMissingParents { hashes } => {
            // A node asks for one block, or for the missing parents of one.
            if hashes.len() > crate::blockchain::MAX_PARENT_HASHES {
                warn!(
                    "Ignoring request from {} for {} blocks by hash (max {})",
                    from_addr,
                    hashes.len(),
                    crate::blockchain::MAX_PARENT_HASHES
                );
                return Ok(());
            }
            let blocks = blocks_for_reply(&*blockchain.read().await, &hashes, MAX_REPLY_BYTES);
            debug!(
                "SYNC: Sending {} of {} requested blocks to {}",
                blocks.len(),
                hashes.len(),
                from_addr
            );
            let data = bincode::serialize(&timestamped(NetworkMessage::Blocks { blocks }))?;

            write_framed(&mut *send_stream.lock().await, &data)
                .await
                .map_err(crate::error::BlockchainError::Network)?;
        }
        NetworkMessage::Blocks { blocks } => {
            debug!(
                "SYNC: Received {} blocks from {} for sync",
                blocks.len(),
                from_addr
            );
            // A reply holds at most the blocks one request can name.
            if blocks.len() > crate::blockchain::MAX_PARENT_HASHES {
                warn!(
                    "Ignoring {} blocks in one message from {} (max {})",
                    blocks.len(),
                    from_addr,
                    crate::blockchain::MAX_PARENT_HASHES
                );
                return Ok(());
            }

            // Partition detection: Check peer divergence (peer ahead of us)
            if let Some(highest_block) = blocks.iter().max_by_key(|b| b.header.block_number) {
                let local_height = local_tip_height.load(Ordering::Relaxed);
                let peer_height = highest_block.header.block_number;
                if peer_height > local_height + PARTITION_PEER_DIVERGENCE_BLOCKS {
                    let diff = peer_height.saturating_sub(local_height);
                    warn!(
                        "[PARTITION] Peer {} is {} blocks ahead (local: {}, peer: {}) - syncing",
                        from_addr, diff, local_height, peer_height
                    );
                }
            }

            // CRITICAL FIX: Don't hold write lock for entire sync operation
            // Sort blocks first WITHOUT holding any lock
            let mut sorted_blocks = blocks;
            sorted_blocks.sort_by_key(|b| b.header.block_number);

            let mut blocks_added = 0;
            let mut blocks_failed = 0;
            let mut blocks_orphaned = 0;

            // Track the highest block added for partition recovery
            let mut highest_added: Option<u64> = None;

            // Track the highest block number in the received batch for sync advancement
            // Used when all blocks are orphaned to advance past current batch

            // Process blocks ONE AT A TIME, releasing lock between each
            // This allows mining to interleave and prevents lock starvation
            for block in sorted_blocks {
                // A block already held costs nothing to skip; anything else is checked
                // off the chain lock (H-2).
                if blockchain
                    .read()
                    .await
                    .get_block_by_hash(&block.hash)
                    .is_some()
                {
                    continue;
                }
                let Some(checked) =
                    check_peer_block(&block, forks, from_addr, block_seen, peer_scores).await
                else {
                    blocks_failed += 1;
                    if is_peer_banned(&*peer_scores.read().await, &from_addr) {
                        break;
                    }
                    continue;
                };
                let mut orphan = None;
                // Acquire lock, check, add, release - for EACH block
                let result = {
                    let mut bc = blockchain.write().await;

                    // Check if we already have this block
                    if bc.get_block_by_hash(&block.hash).is_some() {
                        continue; // Already have it - lock released here
                    }

                    // Check if all parents are available
                    let all_parents_available = block
                        .header
                        .parent_hashes
                        .iter()
                        .all(|parent_hash| bc.get_block_by_hash(parent_hash).is_some());

                    if all_parents_available {
                        match bc.add_checked_block(checked).await {
                            Ok(true) => Ok(Some(true)),
                            Ok(false) => Ok(Some(false)), // duplicate
                            Err(e) => Err(e),
                        }
                    } else {
                        orphan = Some((checked, bc.latest_block_number()));
                        Ok(None) // Missing parents
                    }
                    // Lock released here at end of scope
                };

                match result {
                    Ok(Some(true)) => {
                        blocks_added += 1;
                        let mut seen = block_seen.write().await;
                        seen.insert(block.hash, Instant::now());
                        evict_seen_cache(&mut seen, 10_000);
                        drop(seen);
                        // Track highest block for partition recovery
                        highest_added =
                            Some(highest_added.map_or(block.header.block_number, |h| {
                                h.max(block.header.block_number)
                            }));
                    }
                    Ok(Some(false)) => { /* duplicate */ }
                    Ok(None) => {
                        if let Some((checked, tip)) = orphan {
                            store_orphan(orphan_pool, block_seen, checked, from_addr, tip).await;
                            blocks_orphaned += 1;
                        }
                    }
                    Err(e) => {
                        warn!("Failed to add block #{}: {}", block.header.block_number, e);
                        blocks_failed += 1;
                    }
                }

                // Yield to allow mining and other tasks to run
                tokio::task::yield_now().await;
            }

            // Partition recovery: Update state after batch processing
            if let Some(highest) = highest_added {
                // Update local tip height
                local_tip_height.store(highest, Ordering::Relaxed);

                // Check if we were in a partition
                let was_partitioned = partition_detected.swap(false, Ordering::Relaxed);
                if was_partitioned {
                    let partition_start_time = *partition_start.read().await;
                    if let Some(start) = partition_start_time {
                        let duration_secs = start.elapsed().as_secs();
                        warn!("[PARTITION] Recovery detected after {}s partition - resuming normal operation", duration_secs);
                    }
                    *partition_start.write().await = None;
                }

                // Update last_block_received timestamp
                *last_block_received.write().await = Instant::now();
            }

            if blocks_added > 0 || blocks_failed > 0 {
                debug!(
                    "SYNC: +{} added, {} orphaned, {} failed",
                    blocks_added, blocks_orphaned, blocks_failed
                );
            }

            // Track blocks delivered from this peer for reputation scoring
            if blocks_added > 0 {
                let mut scores = peer_scores.write().await;
                if let Some(score) = scores.get_mut(&from_addr) {
                    score.blocks_delivered += blocks_added as u64;
                }
            }

            // After adding blocks, add the orphans they unblock.
            if blocks_added > 0 {
                resolve_orphans(blockchain, orphan_pool, block_seen, peer_scores).await;
            }

            // Blocks whose parents are still missing mean the peer has a branch this
            // node lacks: the sync task fetches it by locator (D3b-5).
            if blocks_orphaned > 0 {
                sync_wanted.lock().await.insert(from_addr);
            }
        }
        NetworkMessage::Ping { nonce } => {
            // Respond with authenticated Pong echoing the nonce back
            let response = NetworkMessage::Pong { nonce };
            let authenticated = timestamped(response);
            let data = bincode::serialize(&authenticated)?;
            write_framed(&mut *send_stream.lock().await, &data)
                .await
                .map_err(crate::error::BlockchainError::Network)?;
        }
        NetworkMessage::Pong { nonce } => {
            // Latency measurement: calculate RTT from ping timestamp
            let mut scores = peer_scores.write().await;
            if let Some(score) = scores.get_mut(&from_addr) {
                // Rate-limit pong responses: reject if less than 1 second since last pong
                let now = Instant::now();
                if let Some(last_pong) = score.last_pong_time {
                    if now.duration_since(last_pong).as_secs() < PONG_RATE_LIMIT_SECS {
                        debug!("Rate-limited pong from peer {}", from_addr);
                        return Ok(());
                    }
                }

                // Verify this pong matches our pending ping
                if score.pending_ping_nonce == Some(nonce) {
                    if let Some(ping_sent) = score.ping_sent_at {
                        let mut rtt_ms =
                            Instant::now().duration_since(ping_sent).as_millis() as u64;

                        // Clamp latency to reasonable bounds
                        if rtt_ms < LATENCY_MIN_MS {
                            warn!(
                                "Suspiciously low latency {}ms from peer {}, clamping",
                                rtt_ms, from_addr
                            );
                            rtt_ms = LATENCY_MIN_MS;
                        }
                        if rtt_ms > LATENCY_MAX_MS {
                            rtt_ms = LATENCY_MAX_MS;
                        }

                        // Update latency measurement
                        score.latency_ms = Some(rtt_ms);

                        // Add to samples (keep last 5)
                        score.latency_samples.push(rtt_ms);
                        if score.latency_samples.len() > 5 {
                            score.latency_samples.remove(0);
                        }

                        // Calculate median (more resistant to gaming than average)
                        let mut sorted = score.latency_samples.clone();
                        sorted.sort();
                        let median_ms = sorted[sorted.len() / 2];

                        // Update last pong time for rate limiting
                        score.last_pong_time = Some(now);

                        // Clear pending ping state
                        score.ping_sent_at = None;
                        score.pending_ping_nonce = None;

                        debug!(
                            "Peer {} RTT: {}ms (median: {}ms)",
                            from_addr, rtt_ms, median_ms
                        );
                    }
                }
            }
        }
        NetworkMessage::RequestPeers => {
            // Rate limiting: don't process RequestPeers more than once per minute from the same peer
            let now = Instant::now();
            let mut should_process = true;
            {
                let mut request_times = peer_request_peers_time.write().await;
                if let Some(last_time) = request_times.get(&from_addr) {
                    if now.duration_since(*last_time) < std::time::Duration::from_secs(60) {
                        should_process = false;
                        debug!(
                            "Rate limiting RequestPeers from {} (last request was < 60s ago)",
                            from_addr
                        );
                    }
                }
                if should_process {
                    request_times.insert(from_addr, now);
                }
            }

            if should_process {
                // Collect up to 20 known peer addresses from advertised addresses
                // Exclude the requester and any banned peers
                // Prefer peers from diverse /16 subnets to help prevent eclipse attacks
                let advertised = peer_advertised_addrs.read().await;
                let scores = peer_scores.read().await;

                // First, collect all eligible peers with their connection addresses
                let eligible_peers: Vec<(SocketAddr, String)> = advertised
                    .iter()
                    .filter(|(conn_addr, _)| {
                        // Exclude the requester
                        if **conn_addr == from_addr {
                            return false;
                        }
                        // Exclude banned peers
                        if let Some(score) = scores.get(*conn_addr) {
                            if score.is_banned() {
                                return false;
                            }
                        }
                        true
                    })
                    // Only addresses the requester could reach
                    .filter(|(_, adv_addr)| {
                        adv_addr
                            .parse::<SocketAddr>()
                            .is_ok_and(|a| peer_exchange_allows(&a, &from_addr))
                    })
                    .map(|(conn_addr, adv_addr)| (*conn_addr, adv_addr.clone()))
                    .collect();

                drop(scores);

                // Group peers by /16 subnet for diversity selection
                let mut peers_by_subnet: HashMap<Option<[u8; 2]>, Vec<String>> = HashMap::new();
                for (conn_addr, adv_addr) in eligible_peers {
                    let subnet = subnet_prefix_16(&conn_addr);
                    peers_by_subnet.entry(subnet).or_default().push(adv_addr);
                }

                // Select peers to maximize subnet diversity:
                // Take one peer from each subnet first, then cycle through subnets
                let mut peer_list: Vec<String> = Vec::new();

                // Separate IPv6/localhost (None subnet) from IPv4 subnets
                let special_peers = peers_by_subnet.remove(&None).unwrap_or_default();
                let special_peers_count = special_peers.len();
                let mut subnet_entries: Vec<(Option<[u8; 2]>, Vec<String>)> =
                    peers_by_subnet.into_iter().collect();

                // Add IPv6/localhost peers first (they're exempt from subnet limits)
                for peer in special_peers {
                    if peer_list.len() >= MAX_PEERS_SHARED {
                        break;
                    }
                    peer_list.push(peer);
                }

                // Round-robin through subnets to maximize diversity
                let mut round = 0;
                while peer_list.len() < MAX_PEERS_SHARED {
                    let mut added_in_round = 0;
                    for (_, peers_in_subnet) in &mut subnet_entries {
                        if peer_list.len() >= MAX_PEERS_SHARED {
                            break;
                        }
                        if round < peers_in_subnet.len() {
                            peer_list.push(peers_in_subnet[round].clone());
                            added_in_round += 1;
                        }
                    }
                    if added_in_round == 0 {
                        break; // No more peers to add
                    }
                    round += 1;
                }

                drop(advertised);

                if !peer_list.is_empty() {
                    info!(
                        "Sharing {} peers with {} (from {} different subnets)",
                        peer_list.len(),
                        from_addr,
                        subnet_entries.len() + if special_peers_count == 0 { 0 } else { 1 }
                    );
                }

                let response = NetworkMessage::Peers {
                    addresses: peer_list,
                };
                let authenticated = timestamped(response);
                let data = bincode::serialize(&authenticated)?;
                write_framed(&mut *send_stream.lock().await, &data)
                    .await
                    .map_err(crate::error::BlockchainError::Network)?;
            }
        }
        NetworkMessage::Peers { addresses } => {
            // Get our advertise address to filter self-connections
            let self_advertise = peer_advertised_addrs
                .read()
                .await
                .get(&listen_addr)
                .cloned()
                .unwrap_or_else(|| listen_addr.to_string());

            // Parse and filter addresses
            let mut received_peers: Vec<SocketAddr> = addresses
                .iter()
                .take(MAX_PEERS_SHARED)
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .filter(|&a| a != listen_addr) // Filter listen_addr
                .filter(|a| a.to_string() != self_advertise) // Filter self-advertise address
                .filter(|a| peer_exchange_allows(a, &from_addr)) // No private addresses from public peers
                .collect();

            // Get current subnet counts for diversity checking
            let subnet_counts = {
                // We need to access subnet_peer_counts from the NetworkManager
                // Since it's not directly passed to process_message, we'll use peers to estimate
                // For now, we'll check against already-connected peers' subnets
                let peers_guard = peers.read().await;
                let mut counts: HashMap<[u8; 2], usize> = HashMap::new();
                for peer_addr in peers_guard.iter() {
                    if let Some(prefix) = subnet_prefix_16(peer_addr) {
                        *counts.entry(prefix).or_insert(0) += 1;
                    }
                }
                counts
            };

            // Detect Sybil signal: >50% of addresses from same /16 subnet
            if !received_peers.is_empty() {
                let mut response_subnets: HashMap<[u8; 2], usize> = HashMap::new();
                for addr in &received_peers {
                    if let Some(prefix) = subnet_prefix_16(addr) {
                        *response_subnets.entry(prefix).or_insert(0) += 1;
                    }
                }
                for (prefix, count) in &response_subnets {
                    if *count > received_peers.len() / 2 {
                        warn!(
                            "Sybil signal: peer {} sent {}% of addresses from subnet {}.{}.0.0/16",
                            from_addr,
                            count * 100 / received_peers.len(),
                            prefix[0],
                            prefix[1]
                        );
                    }
                }
            }

            // Jaccard similarity Sybil detection
            // Store the peer list received from this peer and compare against other peers
            {
                let peer_set: HashSet<SocketAddr> = received_peers.iter().cloned().collect();

                // Compare against stored lists from other peers (cross-subnet only)
                let sender_subnet = subnet_prefix_16(&from_addr);
                let lists = peer_exchange_lists.read().await;

                for (other_addr, other_set) in lists.iter() {
                    if other_addr == &from_addr {
                        continue; // Skip self-comparison
                    }

                    // Only compare peers from DIFFERENT /16 subnets
                    // Same-subnet peers naturally share similar views
                    let other_subnet = subnet_prefix_16(other_addr);
                    if sender_subnet == other_subnet {
                        continue;
                    }

                    let similarity = jaccard_similarity(&peer_set, other_set);

                    if similarity > JACCARD_SYBIL_THRESHOLD {
                        warn!("Strong Sybil signal: peers {} and {} have {:.0}% peer list overlap (cross-subnet)",
                              from_addr, other_addr, similarity * 100.0);

                        // Logged only. In a small network honest peers know the same
                        // addresses, and a peer can copy another's list to frame it.
                    } else if similarity > JACCARD_WARNING_THRESHOLD {
                        warn!("Sybil warning: peers {} and {} have {:.0}% peer list overlap (cross-subnet)",
                              from_addr, other_addr, similarity * 100.0);
                    }
                }
                drop(lists);

                // Store this peer's list for future comparisons
                peer_exchange_lists
                    .write()
                    .await
                    .insert(from_addr, peer_set);
            }

            // Sort peers by diversity preference:
            // 1. Peers from new /16 subnets (not in subnet_counts) get highest priority
            // 2. Peers from subnets with fewer existing connections get next priority
            // 3. Peers from saturated subnets (>= MAX_PEERS_PER_SUBNET_16) are skipped
            received_peers.sort_by_cached_key(|addr| {
                if let Some(prefix) = subnet_prefix_16(addr) {
                    let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
                    if count >= MAX_PEERS_PER_SUBNET_16 {
                        // Saturated subnet - lowest priority (sort to end)
                        usize::MAX
                    } else {
                        // Lower count = higher priority
                        count
                    }
                } else {
                    // IPv6 or localhost - exempt from subnet limits, highest priority
                    0
                }
            });

            // Filter out already-connected peers
            // Keep as HashSet reference for O(1) contains check instead of collecting to Vec
            let already = peers.read().await;
            let to_connect: Vec<SocketAddr> = received_peers
                .into_iter()
                .filter(|a| !already.contains(a))
                .filter(|addr| {
                    // Skip peers from saturated subnets
                    if let Some(prefix) = subnet_prefix_16(addr) {
                        let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
                        if count >= MAX_PEERS_PER_SUBNET_16 {
                            debug!(
                                "Skipping peer {} from saturated subnet {}.{}.0.0/16",
                                addr, prefix[0], prefix[1]
                            );
                            return false;
                        }
                    }
                    true
                })
                .collect();
            drop(already); // Release lock before next peers.read() in loop

            if !to_connect.is_empty() {
                info!(
                    "Peer exchange: received {} peer address(es) from {}, connecting to {} new",
                    addresses.len(),
                    from_addr,
                    to_connect.len()
                );
            }

            if let Some(tx) = peer_connect_tx {
                for addr in to_connect {
                    // Check max_peers capacity (re-check each iteration since we're connecting)
                    let current_peer_count = peers.read().await.len();
                    let max_allowed = max_peers.map(|m| m as usize).unwrap_or(usize::MAX);

                    if current_peer_count >= max_allowed {
                        info!(
                            "At max peers ({}/{}), skipping peer exchange connections",
                            current_peer_count, max_allowed
                        );
                        break; // Break instead of continue since we're at capacity
                    }

                    info!("Peer exchange: connecting to discovered peer {}", addr);
                    if let Err(e) = tx.try_send(addr) {
                        debug!(
                            "Peer exchange: failed to queue connection to {}: {}",
                            addr, e
                        );
                    }
                }
            }
        }
        NetworkMessage::GetMissingTransactions { .. }
        | NetworkMessage::MissingTransactions { .. } => {
            debug!("Ignoring a missing-transactions message from {}", from_addr);
        }
    }

    Ok(())
}

/// Relay a block to a random subset of peers (fanout-based propagation with compact blocks)
///
/// Uses k = max(3, sqrt(peer_count)) for block relay fanout.
/// Excludes the source peer (the one we received the block from).
/// Sends compact block format for bandwidth efficiency.
async fn relay_block_to_peers(
    block: &Block,
    source_peer: SocketAddr,
    peers: &Arc<RwLock<HashSet<SocketAddr>>>,
    gossip_streams: &Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
    _block_seen: &Arc<RwLock<HashMap<Hash, Instant>>>,
    mining_manager: Option<&Arc<crate::mining::MiningManager>>,
) {
    let peers_guard = peers.read().await;
    let peer_count = peers_guard.len();

    if peer_count <= 1 {
        // No other peers to relay to
        return;
    }

    // Calculate fanout: k = max(3, sqrt(peer_count))
    let fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);

    // Collect peers excluding the source
    let mut peer_list: Vec<SocketAddr> = peers_guard
        .iter()
        .copied()
        .filter(|&p| p != source_peer)
        .collect();

    drop(peers_guard); // Release read lock

    if peer_list.is_empty() {
        return;
    }

    // Shuffle for random selection using thread-safe random
    peer_list.sort_by_cached_key(|_| rand::random::<u64>());

    // Select random subset
    let selected_peers: Vec<SocketAddr> = peer_list.into_iter().take(fanout).collect();

    debug!(
        "[RELAY] Relaying block #{} to {}/{} peers (excluded sender {})",
        block.header.block_number,
        selected_peers.len(),
        peer_count,
        source_peer
    );

    // Create the relay message - use compact block if mining_manager is available
    let message = if let Some(mining_mgr) = mining_manager {
        // Get mempool hashes for compact block creation
        let mempool_hashes = mining_mgr
            .pooled_among(block.transactions.iter().map(|tx| tx.hash))
            .await;
        let compact_block = sync::CompactBlock::from_block(block, &mempool_hashes);
        NetworkMessage::NewCompactBlock { compact_block }
    } else {
        // Fall back to full block if no mining manager
        NetworkMessage::NewBlock {
            block: block.clone(),
        }
    };

    let data = match bincode::serialize(&timestamped(message)) {
        Ok(d) => d,
        Err(e) => {
            warn!("[RELAY] Failed to serialize message: {}", e);
            return;
        }
    };

    // Send to selected peers using stored connections
    for (peer_addr, result) in
        write_gossip_to_all(gossip_streams, &selected_peers, MSG_FRAME_PLAINTEXT, &data).await
    {
        match result {
            Ok(true) => debug!(
                "[RELAY] Block #{} relayed to {}",
                block.header.block_number, peer_addr
            ),
            Ok(false) => {}
            Err(e) => warn!("[RELAY] Failed to send block to {}: {}", peer_addr, e),
        }
    }
}

#[cfg(test)]
mod read_buffer_tests {
    use super::*;

    #[test]
    fn a_buffer_grown_by_a_large_message_is_released() {
        let mut buffer = vec![0u8; READ_BUF_INITIAL];
        buffer.resize(MAX_MESSAGE_SIZE, 0);
        release_large_buffer(&mut buffer);
        assert_eq!(buffer.len(), READ_BUF_INITIAL);
        assert!(buffer.capacity() < READ_BUF_KEEP);

        // Up to the keep size it stays, so ordinary traffic does not reallocate.
        buffer.resize(READ_BUF_KEEP, 0);
        release_large_buffer(&mut buffer);
        assert_eq!(buffer.len(), READ_BUF_KEEP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two nodes that dial each other at once see the same two connections from
    /// opposite ends. Whichever order each side records them in, both must keep the
    /// same one, or each closes the one the other kept.
    #[test]
    fn both_ends_keep_the_same_connection() {
        let (low, high) = (crate::types::Hash([1; 32]), crate::types::Hash([2; 32]));
        // The connection dialled by `low` is outbound on `low` and inbound on `high`.
        // Each call: (own, peer, new is outbound, existing is outbound), and whether
        // the connection kept is the one `low` dialled.
        let views = [
            // On low: its dial arrives second, or the peer's does.
            (low, high, true, false, true),
            (low, high, false, true, false),
            // On high: low's dial (inbound) arrives second, or its own does.
            (high, low, false, true, true),
            (high, low, true, false, false),
        ];
        for (own, peer, new_outbound, existing_outbound, new_is_lows) in views {
            let keep_new = keep_new_connection(&own, &peer, new_outbound, existing_outbound);
            let kept_is_lows = if keep_new { new_is_lows } else { !new_is_lows };
            assert!(kept_is_lows, "own {own:?}, new outbound {new_outbound}");
        }
        // The same node dialled both: the peer reconnected, so the new one is kept.
        for outbound in [true, false] {
            assert!(keep_new_connection(&low, &high, outbound, outbound));
            assert!(keep_new_connection(&high, &low, outbound, outbound));
        }
    }

    /// A peer banned for bad messages is disconnected without deadlocking (testnet
    /// stall, 2026-12-09): the handler held the peer scores lock while the
    /// disconnect took it again, so the task waited on itself, the lock stayed
    /// taken and every block broadcast waited behind it. Now the ban returns, the
    /// peer is gone and the lock is free.
    #[tokio::test]
    async fn test_banning_a_peer_for_bad_messages_frees_the_scores_lock() {
        let chain = Arc::new(RwLock::new(Blockchain::new()));
        let network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
        let ctx = network.ctx.clone();
        let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
        ctx.peers.write().await.insert(peer);
        ctx.peer_count_atomic.store(1, Ordering::Relaxed);

        for n in 1..=MAX_INVALID_MESSAGES {
            let banned = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                penalize_and_disconnect_if_banned(&ctx, peer, 0, PenaltyReason::InvalidMessage),
            )
            .await
            .expect("penalizing a peer must not deadlock");
            assert_eq!(banned, n == MAX_INVALID_MESSAGES, "message {}", n);
        }
        assert!(!ctx.peers.read().await.contains(&peer));
        assert_eq!(ctx.peer_count_atomic.load(Ordering::Relaxed), 0);
        assert!(ctx.peer_scores.try_write().is_ok());
        assert!(is_peer_banned(&*ctx.peer_scores.read().await, &peer));
    }

    /// A peer that stops reading cannot hold gossip up (testnet stall, 2026-12-07):
    /// the map stays free while the write waits, the write gives up after its
    /// timeout, and that peer's stream is dropped. A peer with no stream is `Ok(false)`.
    #[tokio::test]
    async fn test_gossip_to_a_peer_that_stops_reading_gives_up() {
        crate::quic_transport::init_crypto_provider();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let peer = listener.local_addr().unwrap();
        let connecting = dialer
            .connect_with(
                crate::quic_transport::get_or_init_client_config(),
                peer,
                "irondag",
            )
            .unwrap();
        let accepting = async { listener.accept().await.unwrap().await };
        let (dialed, _accepted) = tokio::join!(connecting, accepting);
        // The listener never accepts or reads the stream, so its window fills.
        let (send, _recv) = dialed.unwrap().open_bi().await.unwrap();

        let streams: Arc<Mutex<HashMap<SocketAddr, GossipStream>>> = Arc::new(Mutex::new(
            HashMap::from([(peer, Arc::new(Mutex::new(send)))]),
        ));
        let big = vec![0u8; 16 * 1024 * 1024];
        let write = tokio::spawn({
            let streams = streams.clone();
            async move {
                write_gossip_within(
                    &streams,
                    peer,
                    MSG_FRAME_PLAINTEXT,
                    &big,
                    std::time::Duration::from_millis(500),
                )
                .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            streams.try_lock().is_ok(),
            "the map must not be locked during a write"
        );

        let result = tokio::time::timeout(std::time::Duration::from_secs(10), write)
            .await
            .expect("the write must give up")
            .unwrap();
        assert!(result.unwrap_err().contains("timed out"));
        assert!(!streams.lock().await.contains_key(&peer));

        let unknown: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert_eq!(
            write_gossip(&streams, unknown, MSG_FRAME_PLAINTEXT, b"x").await,
            Ok(false)
        );
    }

    /// A connection whose accepting side reads nothing until told to, with a gossip
    /// stream to it in the map. Returns the map, the peer, its side and both endpoints.
    async fn gossip_stream_to_a_silent_peer() -> (
        Arc<Mutex<HashMap<SocketAddr, GossipStream>>>,
        SocketAddr,
        quinn::Connection,
        [quinn::Endpoint; 2],
    ) {
        let (dialed, accepted, endpoints) = connected_pair().await;
        let peer = dialed.remote_address();
        let (send, _recv) = dialed.open_bi().await.unwrap();
        let streams = Arc::new(Mutex::new(HashMap::from([(
            peer,
            Arc::new(Mutex::new(send)),
        )])));
        (streams, peer, accepted, endpoints)
    }

    /// Both ends of one connection, the dialler's first, and their endpoints.
    async fn connected_pair() -> (quinn::Connection, quinn::Connection, [quinn::Endpoint; 2]) {
        crate::quic_transport::init_crypto_provider();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let peer = listener.local_addr().unwrap();
        let connecting = dialer
            .connect_with(
                crate::quic_transport::get_or_init_client_config(),
                peer,
                "irondag",
            )
            .unwrap();
        let accepting = async { listener.accept().await.unwrap().await.unwrap() };
        let (dialed, accepted) = tokio::join!(connecting, accepting);
        (dialed.unwrap(), accepted, [dialer, listener])
    }

    /// A node with one peer, `peer`, connected by `connection`.
    async fn node_with_peer(
        peer: SocketAddr,
        connection: &quinn::Connection,
    ) -> Arc<NetworkContext> {
        let chain = Arc::new(RwLock::new(Blockchain::new()));
        let ctx = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
            .ctx
            .clone();
        ctx.peers.write().await.insert(peer);
        ctx.peer_count_atomic.store(1, Ordering::Relaxed);
        ctx.quic_connections
            .lock()
            .await
            .insert(peer, connection.clone());
        ctx
    }

    /// An evicted peer is disconnected: left connected, its next message registered
    /// it again, past the peer limit. Clearing up after the closed connection does not
    /// free its subnet place a second time.
    #[tokio::test]
    async fn test_an_evicted_peer_is_disconnected() {
        let (_dialed, accepted, _endpoints) = connected_pair().await;
        let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
        let ctx = node_with_peer(peer, &accepted).await;
        let subnet = subnet_prefix_16(&peer).expect("counted by subnet");
        ctx.subnet_peer_counts.write().await.insert(subnet, 2);
        let evicted = evict_lowest_peer(
            &ctx.peers,
            &ctx.gossip_streams,
            &ctx.peer_scores,
            &ctx.peer_count_atomic,
            &ctx.connection_types,
            &ctx.subnet_peer_counts,
            &ctx.quic_connections,
        )
        .await;
        assert_eq!(evicted, Some(peer));
        assert!(accepted.close_reason().is_some());

        drop_peer(&ctx, peer, accepted.stable_id()).await;
        assert_eq!(ctx.subnet_peer_counts.read().await.get(&subnet), Some(&1));
    }

    /// Inbound connections cannot push out a peer this node dialled, whatever its score.
    #[tokio::test]
    async fn test_a_dialled_peer_is_not_evicted() {
        let (_dialed, accepted, _endpoints) = connected_pair().await;
        let dialled: SocketAddr = "10.0.0.7:30481".parse().unwrap();
        let inbound: SocketAddr = "10.0.0.8:30481".parse().unwrap();
        let ctx = node_with_peer(dialled, &accepted).await;
        ctx.peers.write().await.insert(inbound);
        ctx.connection_types.write().await.extend([
            (dialled, ConnectionType::Outbound),
            (inbound, ConnectionType::Inbound),
        ]);
        let bad = PeerScore {
            failure_count: 100,
            ..Default::default()
        };
        ctx.peer_scores.write().await.insert(dialled, bad);
        for evicted in [Some(inbound), None] {
            let got = evict_lowest_peer(
                &ctx.peers,
                &ctx.gossip_streams,
                &ctx.peer_scores,
                &ctx.peer_count_atomic,
                &ctx.connection_types,
                &ctx.subnet_peer_counts,
                &ctx.quic_connections,
            )
            .await;
            assert_eq!(got, evicted);
        }
    }

    /// A node reading `peer`'s gossip stream, and the peer's ends of that stream.
    async fn node_reading_a_peer(
        peer: SocketAddr,
    ) -> (
        Arc<NetworkContext>,
        quinn::SendStream,
        quinn::RecvStream,
        [quinn::Endpoint; 2],
    ) {
        let (dialed, accepted, endpoints) = connected_pair().await;
        let ctx = node_with_peer(peer, &accepted).await;
        *ctx.is_running.write().await = true;
        let (mut send, recv) = dialed.open_bi().await.unwrap();
        send.write_all(&[STREAM_TYPE_GOSSIP]).await.unwrap();
        let (node_send, mut node_recv) = accepted.accept_bi().await.unwrap();
        assert_eq!(node_recv.read_u8().await.unwrap(), STREAM_TYPE_GOSSIP);
        tokio::spawn(handle_peer(
            Arc::new(Mutex::new(node_send)),
            node_recv,
            peer,
            ctx.clone(),
            accepted.stable_id(),
        ));
        (ctx, send, recv, endpoints)
    }

    /// A message whose length arrives in two parts, with a pause between them longer
    /// than the reader's idle check, is still read from its start.
    #[tokio::test]
    async fn test_a_pause_inside_a_length_does_not_lose_the_frame() {
        let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
        let (_ctx, mut send, mut recv, _endpoints) = node_reading_a_peer(peer).await;
        let ping = bincode::serialize(&timestamped(NetworkMessage::Ping { nonce: 7 })).unwrap();
        let length = (ping.len() as u32 + 1).to_be_bytes();

        send.write_all(&length[..2]).await.unwrap();
        tokio::time::sleep(IDLE_CHECK_INTERVAL * 3 / 2).await;
        send.write_all(&length[2..]).await.unwrap();
        send.write_all(&[MSG_FRAME_PLAINTEXT]).await.unwrap();
        send.write_all(&ping).await.unwrap();

        let reply_length =
            tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_u32()).await;
        assert!(reply_length.expect("the ping is answered").is_ok());
    }

    /// A frame longer than any message drops the peer at once.
    #[tokio::test]
    async fn test_an_oversized_message_drops_the_peer() {
        let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
        let (ctx, mut send, _recv, _endpoints) = node_reading_a_peer(peer).await;
        send.write_all(&(MAX_MESSAGE_SIZE as u32 + 1).to_be_bytes())
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while ctx.peers.read().await.contains(&peer) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the peer is dropped");
    }

    /// No more addresses are read from a peer list than a node sends in one. Two peers
    /// with the same list keep their scores: either may have copied the other's.
    #[tokio::test]
    async fn test_a_long_or_copied_peer_list() {
        let peer: SocketAddr = "10.0.0.7:30481".parse().unwrap();
        let (ctx, mut send, _recv, _endpoints) = node_reading_a_peer(peer).await;
        let addresses: Vec<String> = (0..200).map(|i| format!("8.8.{}.1:30481", i)).collect();
        let listed: HashSet<SocketAddr> = addresses[..MAX_PEERS_SHARED]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let honest: SocketAddr = "10.9.0.7:30481".parse().unwrap();
        for addr in [peer, honest] {
            let mut scores = ctx.peer_scores.write().await;
            scores.insert(addr, PeerScore::default());
        }
        ctx.peer_exchange_lists
            .write()
            .await
            .insert(honest, listed.clone());

        let list = timestamped(NetworkMessage::Peers { addresses });
        write_framed(&mut send, &bincode::serialize(&list).unwrap())
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !ctx.peer_exchange_lists.read().await.contains_key(&peer) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the list is read");
        assert_eq!(ctx.peer_exchange_lists.read().await[&peer], listed);
        for addr in [peer, honest] {
            assert_eq!(
                ctx.peer_scores
                    .read()
                    .await
                    .get(&addr)
                    .unwrap()
                    .failure_count,
                0
            );
        }
    }

    /// Starting does not wait for saved peers to be dialled, and loads a bounded number.
    #[tokio::test]
    async fn test_start_does_not_wait_for_saved_peers() {
        crate::quic_transport::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
        let chain = Arc::new(RwLock::new(Blockchain::with_storage(db).unwrap()));
        let id = crate::types::Hash([7; 32]);
        for port in 1..=MAX_SAVED_PEERS as u16 + 10 {
            persist_peer(&chain, &SocketAddr::from(([203, 0, 113, 9], port)), &id).await;
        }
        let mut network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
        // A dialler that never finishes its first dial.
        let (tx, _rx) = mpsc::channel(1);
        network.set_peer_connect_tx(tx);
        tokio::time::timeout(std::time::Duration::from_secs(10), network.start())
            .await
            .expect("start returns")
            .unwrap();
        assert_eq!(network.get_peers().await.len(), MAX_SAVED_PEERS);
        network.stop().await;
    }

    /// A banned peer's sync request is refused and its connection closed.
    #[tokio::test]
    async fn test_a_banned_peer_cannot_sync() {
        let (dialed, accepted, _endpoints) = connected_pair().await;
        let peer = accepted.remote_address();
        let ctx = node_with_peer(peer, &accepted).await;
        ctx.peer_scores
            .write()
            .await
            .ban(&peer, "test".to_string(), Instant::now());
        tokio::spawn(handle_connection_streams(accepted, peer, ctx.clone()));

        let (mut send, _recv) = dialed.open_bi().await.unwrap();
        send.write_all(&[STREAM_TYPE_SYNC]).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), dialed.closed())
            .await
            .expect("the connection must be closed");
        assert!(!ctx.peers.read().await.contains(&peer));
    }

    /// The network state of a node with an empty chain.
    fn test_context() -> Arc<NetworkContext> {
        let chain = Arc::new(RwLock::new(Blockchain::new()));
        NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
            .ctx
            .clone()
    }

    /// A peer without the Fork 5 bit is welcome until this node's chain reaches the
    /// fork, then refused. Only a node with a height for the fork sends the bit.
    #[tokio::test]
    async fn test_peers_need_the_fork_bit_once_the_chain_reaches_it() {
        assert_eq!(
            local_capabilities(&ForkSchedule::default()),
            LOCAL_CAPABILITIES
        );
        assert_eq!(LOCAL_CAPABILITIES & CAP_FORK5, 0);
        let forks = ForkSchedule::for_chain(1, Some(1)).unwrap();
        assert_eq!(local_capabilities(&forks), LOCAL_CAPABILITIES | CAP_FORK5);

        let chain = Arc::new(RwLock::new(Blockchain::new()));
        let mut node = NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap());
        node.set_forks(forks);
        let peer = |n| SocketAddr::from(([10, 0, 0, n], 9000));
        let newer = LOCAL_CAPABILITIES | CAP_FORK5 | 1 << 20;
        for (n, caps) in [
            (1, LOCAL_CAPABILITIES),
            (2, local_capabilities(&forks)),
            (3, newer),
        ] {
            admit_handshake(&node.ctx, peer(n), caps).await.unwrap();
        }
        // Peer 1 does not know the fork, peer 3 runs rules this node doesn't know.
        assert_eq!(node.peer_readiness().await, (1, 1));
        node.set_forks(ForkSchedule::default());
        assert_eq!(node.peer_readiness().await, (0, 1));
        node.set_forks(forks);

        let header = crate::blockchain::BlockHeader::new(
            vec![],
            0,
            crate::types::StreamType::StreamA,
            4,
            1_000_000_000,
        );
        let genesis = Block::new(header.clone(), vec![]);
        let mut first = header;
        first.parent_hashes = vec![genesis.hash];
        first.block_number = 1;
        // Each block counts its own difficulty and its parent's.
        first.cumulative_work = 8;
        for block in [genesis, Block::new(first, vec![])] {
            chain
                .write()
                .await
                .add_block_unchecked(block)
                .await
                .unwrap();
        }
        assert!(admit_handshake(&node.ctx, peer(1), LOCAL_CAPABILITIES)
            .await
            .is_err());
        assert!(
            admit_handshake(&node.ctx, peer(2), local_capabilities(&forks))
                .await
                .is_ok()
        );
    }

    /// The first message must be a handshake: after any other, the check that the peer
    /// is of this era never ran.
    #[tokio::test]
    async fn test_a_peer_that_skips_the_handshake_is_refused() {
        let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
        let gossip = streams.lock().await[&peer].clone();
        let ping = bincode::serialize(&timestamped(NetworkMessage::Ping { nonce: 1 })).unwrap();
        write_framed(&mut *gossip.lock().await, &ping)
            .await
            .unwrap();
        let (send, recv) = accepted.accept_bi().await.unwrap();

        let refused =
            process_gossip_handshake(send, recv, accepted.remote_address(), &test_context())
                .await
                .err();
        assert_eq!(refused.unwrap(), "the first message is not a handshake");
    }

    /// A handshake that claims to be longer than any real one is refused on its
    /// length, before memory is set aside for it or the read waits for the rest.
    #[tokio::test]
    async fn test_an_oversized_gossip_handshake_is_refused() {
        let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
        let gossip = streams.lock().await[&peer].clone();
        let mut frame = (MAX_HANDSHAKE_SIZE as u32 + 1).to_be_bytes().to_vec();
        frame.push(MSG_FRAME_PLAINTEXT);
        gossip.lock().await.write_all(&frame).await.unwrap();
        let (send, recv) = accepted.accept_bi().await.unwrap();

        let refused =
            process_gossip_handshake(send, recv, accepted.remote_address(), &test_context())
                .await
                .err();
        assert_eq!(refused.unwrap(), "handshake of 4097 bytes is too large");
    }

    /// A reply to a request for blocks holds only the blocks that fit, however often
    /// one is asked for.
    #[tokio::test]
    async fn test_a_reply_with_blocks_stops_at_its_size_limit() {
        use crate::blockchain::BlockHeader;
        use crate::types::StreamType;
        let mut chain = Blockchain::new();
        let header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(header, vec![]);
        let (hash, size) = (block.hash, block.encoded_size());
        chain.add_block_unchecked(block).await.unwrap();

        let unknown = Hash([9; 32]);
        assert_eq!(blocks_for_reply(&chain, &[unknown, hash], size).len(), 1);
        assert_eq!(blocks_for_reply(&chain, &[hash; 10], 4 * size - 1).len(), 3);
    }

    /// A compact block that cannot be rebuilt does not hide the real block: anyone can
    /// send one with a real block's hash and made-up short IDs.
    #[tokio::test]
    async fn test_a_compact_block_not_rebuilt_is_not_seen() {
        use crate::blockchain::BlockHeader;
        use crate::types::StreamType;
        let (streams, peer, _accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
        let stream = streams.lock().await[&peer].clone();
        let chain = Arc::new(RwLock::new(Blockchain::new()));
        let ctx = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap())
            .ctx
            .clone();

        let header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let block = Block::new(header, vec![]);
        let mut compact_block = sync::CompactBlock::from_block(&block, &HashSet::new());
        compact_block.short_ids = vec![[7; 6]];
        process_message_with_arc(
            NetworkMessage::NewCompactBlock { compact_block },
            &ctx.blockchain,
            &ctx.peers,
            &stream,
            peer,
            &ctx.orphan_pool,
            None,
            &ctx.gossip_streams,
            None,
            ctx.listen_addr,
            None,
            &ctx.tx_seen,
            &ctx.block_seen,
            &ctx.peer_scores,
            &ctx.partition_detected,
            &ctx.partition_start,
            &ctx.last_block_received,
            &ctx.local_tip_height,
            &ctx.peer_advertised_addrs,
            &ctx.peer_request_peers_time,
            &ctx.peer_exchange_lists,
            &ctx.sync_wanted,
            &ctx.tx_relay,
            &ctx.forks,
        )
        .await
        .unwrap();
        assert!(!ctx.block_seen.read().await.contains_key(&block.hash));
    }

    /// A write that waits too long for its turn on a busy stream is given up on, but
    /// the stream is kept: in load test 6 (2026-12-14) the queue on a slow but
    /// working stream passed the timeout, and each write that did dropped the stream.
    #[tokio::test]
    async fn test_waiting_for_a_busy_gossip_stream_does_not_drop_it() {
        let (streams, peer, _accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
        let stream = streams.lock().await.get(&peer).unwrap().clone();
        let timeout = std::time::Duration::from_millis(200);
        let write = || write_gossip_within(&streams, peer, MSG_FRAME_PLAINTEXT, b"x", timeout);

        let busy = stream.lock().await;
        assert!(write().await.unwrap_err().contains("busy"));
        drop(busy);

        assert_eq!(write().await, Ok(true), "the stream must still be there");
    }

    /// Nothing is written after a frame that was cut off part way: a write already
    /// waiting for the stream fails, and the peer sees the stream reset. Written
    /// after it, the peer would read the next frame from the middle of the cut one.
    #[tokio::test]
    async fn test_nothing_follows_a_gossip_frame_that_timed_out() {
        let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
        let write = |data: Vec<u8>, timeout_ms: u64| {
            let streams = streams.clone();
            tokio::spawn(async move {
                let timeout = std::time::Duration::from_millis(timeout_ms);
                write_gossip_within(&streams, peer, MSG_FRAME_PLAINTEXT, &data, timeout).await
            })
        };
        // More than the peer's window, so it stalls part way.
        let cut = write(vec![0u8; 16 * 1024 * 1024], 500);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let waiting = write(vec![1u8; 100], 5_000);

        assert!(cut.await.unwrap().unwrap_err().contains("timed out"));
        // The peer reads again, so a write after the cut frame would go through.
        let (_send, mut recv) = accepted.accept_bi().await.unwrap();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            recv.read_to_end(32 * 1024 * 1024),
        );
        let (read, waiting) = tokio::join!(read, waiting);
        assert!(waiting.unwrap().is_err(), "wrote after a cut frame");
        let read = read.expect("the peer must see the stream end");
        assert!(
            matches!(
                read,
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))
            ),
            "the peer must see a reset, not a frame"
        );
    }

    /// The same when the caller goes away in the middle of a write, as an RPC
    /// request does when its client disconnects. The next write finds the stream
    /// unusable and drops it, so the connection is set up again.
    #[tokio::test]
    async fn test_nothing_follows_a_gossip_frame_whose_writer_went_away() {
        let (streams, peer, accepted, _endpoints) = gossip_stream_to_a_silent_peer().await;
        let write = tokio::spawn({
            let streams = streams.clone();
            async move {
                let big = vec![0u8; 16 * 1024 * 1024];
                write_gossip(&streams, peer, MSG_FRAME_PLAINTEXT, &big).await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        write.abort();
        let _ = write.await;

        let (_send, mut recv) = accepted.accept_bi().await.unwrap();
        tokio::spawn(async move { recv.read_to_end(32 * 1024 * 1024).await });
        assert!(
            write_gossip(&streams, peer, MSG_FRAME_PLAINTEXT, b"x")
                .await
                .is_err(),
            "wrote after a cut frame"
        );
        assert!(!streams.lock().await.contains_key(&peer));
    }

    /// A connected peer whose gossip stream is gone has its connection closed on the
    /// second check in a row, so it can be dialled again; a peer with a stream, or
    /// one missing it on a single check, keeps its connection. On the testnet
    /// (2026-12-13) node A dropped its stream to node B after a slow write and sent
    /// it no blocks for almost six hours.
    #[tokio::test]
    async fn test_a_connection_that_lost_its_gossip_stream_is_closed() {
        crate::quic_transport::init_crypto_provider();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let mut dialed = Vec::new();
        let mut accepted = Vec::new();
        for _ in 0..2 {
            let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
            let peer = listener.local_addr().unwrap();
            let connecting = dialer
                .connect_with(
                    crate::quic_transport::get_or_init_client_config(),
                    peer,
                    "irondag",
                )
                .unwrap();
            let accepting = async { listener.accept().await.unwrap().await.unwrap() };
            let (connection, theirs) = tokio::join!(connecting, accepting);
            dialed.push((peer, connection.unwrap()));
            accepted.push((listener, theirs));
        }
        let (lost, lost_conn) = dialed[0].clone();
        let (healthy, healthy_conn) = dialed[1].clone();
        let connections = Mutex::new(HashMap::from([
            (lost, lost_conn.clone()),
            (healthy, healthy_conn.clone()),
        ]));
        let streams: Mutex<HashMap<SocketAddr, GossipStream>> = Mutex::new(HashMap::from([(
            healthy,
            Arc::new(Mutex::new(healthy_conn.open_bi().await.unwrap().0)),
        )]));
        let connected = [lost, healthy];
        let mut missing = HashSet::new();

        // The first check only notes the peer without a stream.
        let closed =
            close_gossipless_connections(&connections, &streams, &connected, &mut missing).await;
        assert!(closed.is_empty());
        assert!(lost_conn.close_reason().is_none());

        // The second in a row closes its connection, and only its.
        let closed =
            close_gossipless_connections(&connections, &streams, &connected, &mut missing).await;
        assert_eq!(closed, vec![lost]);
        assert!(healthy_conn.close_reason().is_none());
        let reason =
            tokio::time::timeout(std::time::Duration::from_secs(5), accepted[0].1.closed())
                .await
                .expect("the peer must see the connection close");
        assert!(
            matches!(reason, quinn::ConnectionError::ApplicationClosed(ref c)
                if c.error_code == quinn::VarInt::from_u32(GOSSIP_LOST_CLOSE)),
            "{reason:?}"
        );

        // A closed connection is not closed again.
        let closed =
            close_gossipless_connections(&connections, &streams, &connected, &mut missing).await;
        assert!(closed.is_empty());

        // Only a live connection without a stream is worth a warning on a block send.
        assert!(is_live(Some(&healthy_conn)));
        assert!(!is_live(Some(&lost_conn)));
        assert!(!is_live(None));
    }

    /// A saved peer that cannot be dialled leaves the peer list, its score and
    /// storage, so the node stops sending it blocks and saving it again. A peer with
    /// a connection, even a closed one, is left to that connection's cleanup.
    #[tokio::test]
    async fn test_a_saved_peer_that_cannot_be_dialled_is_forgotten() {
        crate::quic_transport::init_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::storage::Database::open(dir.path().join("db")).unwrap());
        let chain = Arc::new(RwLock::new(Blockchain::with_storage(db).unwrap()));
        // No endpoint is started, so every dial fails at once.
        let network = NetworkManager::new(chain.clone(), "127.0.0.1:0".parse().unwrap());

        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let connected = listener.local_addr().unwrap();
        let connecting = dialer
            .connect_with(
                crate::quic_transport::get_or_init_client_config(),
                connected,
                "irondag",
            )
            .unwrap();
        let accepting = async { listener.accept().await.unwrap().await.unwrap() };
        let (connection, _theirs) = tokio::join!(connecting, accepting);
        let connection = connection.unwrap();
        connection.close(0u32.into(), b"test");

        // As startup leaves them: a saved peer with no connection, uncounted, and a
        // counted peer whose closed connection is not cleaned up yet.
        let stale: SocketAddr = "203.0.113.9:52114".parse().unwrap();
        let id = crate::types::Hash([7; 32]);
        for addr in [stale, connected] {
            persist_peer(&chain, &addr, &id).await;
            network.peers.write().await.insert(addr);
            network
                .peer_scores
                .write()
                .await
                .insert(addr, PeerScore::default());
        }
        network
            .peer_quic_connections
            .lock()
            .await
            .insert(connected, connection);
        network.peer_count_atomic.store(1, Ordering::Relaxed);

        for addr in [stale, connected] {
            assert!(network.connect_peer(addr).await.is_err());
        }

        assert_eq!(network.get_peers().await, vec![connected]);
        assert!(!network.peer_scores.read().await.contains_key(&stale));
        assert!(network.peer_scores.read().await.contains_key(&connected));
        let saved: Vec<SocketAddr> = load_persisted_peers(&chain)
            .await
            .into_iter()
            .map(|(addr, _)| addr)
            .collect();
        assert_eq!(saved, vec![connected]);
        assert_eq!(network.peer_count_atomic.load(Ordering::Relaxed), 1);
    }

    /// A peer that stops reading must not hold up gossip to the others: the healthy
    /// peer after it in the list gets the whole frame before the stalled write
    /// gives up. Written one peer after another, it waited out that timeout first.
    #[tokio::test]
    async fn test_gossip_to_all_does_not_wait_for_a_stalled_peer() {
        crate::quic_transport::init_crypto_provider();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let connect = |listener: &quinn::Endpoint| {
            let peer = listener.local_addr().unwrap();
            let connecting = dialer
                .connect_with(
                    crate::quic_transport::get_or_init_client_config(),
                    peer,
                    "irondag",
                )
                .unwrap();
            let listener = listener.clone();
            async move {
                let accepting = async { listener.accept().await.unwrap().await.unwrap() };
                let (dialed, accepted) = tokio::join!(connecting, accepting);
                (peer, dialed.unwrap(), accepted)
            }
        };

        // Stalled: never accepts the stream, so its receive window fills.
        let stalled_listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let (stalled, stalled_conn, _stalled_accepted) = connect(&stalled_listener).await;
        // Healthy: reads the whole frame.
        let healthy_listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let (healthy, healthy_conn, healthy_accepted) = connect(&healthy_listener).await;

        let payload = vec![7u8; 4 * 1024 * 1024];
        let streams: Mutex<HashMap<SocketAddr, GossipStream>> = Mutex::new(HashMap::from([
            (
                stalled,
                Arc::new(Mutex::new(stalled_conn.open_bi().await.unwrap().0)),
            ),
            (
                healthy,
                Arc::new(Mutex::new(healthy_conn.open_bi().await.unwrap().0)),
            ),
        ]));

        let timeout = std::time::Duration::from_secs(3);
        let started = Instant::now();
        let reader = tokio::spawn(async move {
            let (_send, mut recv) = healthy_accepted.accept_bi().await.unwrap();
            let mut frame = vec![0u8; 4 + 1 + 4 * 1024 * 1024];
            recv.read_exact(&mut frame).await.unwrap();
            started.elapsed()
        });
        let results = write_gossip_to_all_within(
            &streams,
            &[stalled, healthy],
            MSG_FRAME_PLAINTEXT,
            &payload,
            timeout,
        )
        .await;
        let healthy_got_it_after = reader.await.unwrap();

        assert!(
            healthy_got_it_after < timeout,
            "the healthy peer waited {healthy_got_it_after:?}, past the stalled write's {timeout:?}"
        );
        assert_eq!(results[0].0, stalled);
        assert!(results[0].1.as_ref().unwrap_err().contains("timed out"));
        assert_eq!(results[1], (healthy, Ok(true)));
    }

    /// The node keeps its ML-DSA identity across restarts, and a damaged key file
    /// stops it instead of silently giving it a new identity (D5-1).
    #[test]
    fn test_node_identity_persists_and_bad_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();

        let first = load_or_generate_node_identity(data_dir).unwrap();
        let again = load_or_generate_node_identity(data_dir).unwrap();
        assert_eq!(first.public_key(), again.public_key());
        assert_eq!(
            std::fs::read(dir.path().join("node_pq_key")).unwrap().len(),
            32
        );

        assert!(!dir.path().join("node_pq_key.tmp").exists());

        std::fs::write(dir.path().join("node_pq_key"), [1u8; 31]).unwrap();
        let err = load_or_generate_node_identity(data_dir).err().unwrap();
        assert!(err.contains("expected a 32-byte ML-DSA-87 seed"), "{}", err);
    }

    /// A temporary key file a crash left before its rename is replaced, and the key
    /// that is saved is the one the node uses.
    #[test]
    fn test_a_leftover_temporary_key_file_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();
        std::fs::write(dir.path().join("node_pq_key.tmp"), [9u8; 5]).unwrap();

        let identity = load_or_generate_node_identity(data_dir).unwrap();
        assert!(!dir.path().join("node_pq_key.tmp").exists());
        let reloaded = load_or_generate_node_identity(data_dir).unwrap();
        assert_eq!(identity.public_key(), reloaded.public_key());
    }

    // Tests for ban_duration_for_offense
    #[test]
    fn test_ban_duration_first_offense() {
        let d = ban_duration_for_offense(0);
        assert_eq!(d, std::time::Duration::from_secs(600)); // 10 minutes

        let d = ban_duration_for_offense(1);
        assert_eq!(d, std::time::Duration::from_secs(600)); // 10 minutes
    }

    #[test]
    fn test_ban_duration_second_offense() {
        let d = ban_duration_for_offense(2);
        assert_eq!(d, std::time::Duration::from_secs(3600)); // 1 hour
    }

    #[test]
    fn test_ban_duration_third_offense() {
        let d = ban_duration_for_offense(3);
        assert_eq!(d, std::time::Duration::from_secs(21600)); // 6 hours
    }

    #[test]
    fn test_ban_duration_escalation_cap() {
        // Fourth offense and beyond should be capped at 24 hours
        assert_eq!(
            ban_duration_for_offense(4),
            std::time::Duration::from_secs(86400)
        );
        assert_eq!(
            ban_duration_for_offense(10),
            std::time::Duration::from_secs(86400)
        );
        assert_eq!(
            ban_duration_for_offense(100),
            std::time::Duration::from_secs(86400)
        );
        assert_eq!(
            ban_duration_for_offense(u32::MAX),
            std::time::Duration::from_secs(86400)
        );
    }

    // Tests for format_duration
    #[test]
    fn test_format_duration_seconds() {
        assert_eq!(format_duration(std::time::Duration::from_secs(0)), "0s");
        assert_eq!(format_duration(std::time::Duration::from_secs(30)), "30s");
        assert_eq!(format_duration(std::time::Duration::from_secs(59)), "59s");
    }

    #[test]
    fn test_format_duration_minutes() {
        assert_eq!(format_duration(std::time::Duration::from_secs(60)), "1m");
        assert_eq!(format_duration(std::time::Duration::from_secs(600)), "10m");
        assert_eq!(format_duration(std::time::Duration::from_secs(3599)), "59m");
    }

    #[test]
    fn test_format_duration_hours() {
        assert_eq!(format_duration(std::time::Duration::from_secs(3600)), "1h");
        assert_eq!(format_duration(std::time::Duration::from_secs(7200)), "2h");
        assert_eq!(
            format_duration(std::time::Duration::from_secs(86400)),
            "24h"
        );
    }

    // Tests for frame byte constants
    #[test]
    fn test_frame_byte_constants() {
        assert_eq!(MSG_FRAME_PLAINTEXT, 0x00);
    }

    /// Messages carry no signature (the connection authenticates the peer, D5-2),
    /// only the sender's clock. A timestamp more than 5 minutes off is refused.
    #[test]
    fn test_message_timestamp_window() {
        let mut message = timestamped(NetworkMessage::Ping { nonce: 9 });
        assert!(check_message_time(&message).is_ok());
        let bytes = bincode::serialize(&message).unwrap();
        let decoded: TimestampedMessage = bincode::deserialize(&bytes).unwrap();
        assert!(matches!(decoded.message, NetworkMessage::Ping { nonce: 9 }));

        let now = message.timestamp;
        message.timestamp = now + 301;
        assert!(check_message_time(&message).is_err());
        message.timestamp = now - 301;
        assert!(check_message_time(&message).is_err());
    }

    /// Peers parse as `IP:PORT` or `ID@IP:PORT` (D5-4), and print back the same way.
    #[test]
    fn test_parse_peer_with_and_without_a_pin() {
        let id = crate::types::Hash([0xab; 32]);
        let pinned = format!("{}@10.0.0.1:8080", hex::encode(id.0));
        let (addr, node_id) = parse_peer(&pinned).unwrap();
        assert_eq!(addr, "10.0.0.1:8080".parse::<SocketAddr>().unwrap());
        assert_eq!(node_id, Some(id));
        assert_eq!(format_peer(addr, node_id), pinned);
        assert_eq!(parse_peer(&format!("0x{}", pinned)).unwrap().1, Some(id));

        assert_eq!(parse_peer("10.0.0.1:8080").unwrap(), (addr, None));
        assert_eq!(format_peer(addr, None), "10.0.0.1:8080");

        assert!(parse_peer("abcd@10.0.0.1:8080").is_err(), "short ID");
        assert!(parse_peer(&format!("{}@10.0.0.1:8080", "zz".repeat(32))).is_err());
        assert!(parse_peer(&format!("{}@10.0.0.1", hex::encode(id.0))).is_err());
        assert!(parse_peer("10.0.0.1").is_err());
    }

    /// A pin from the config wins over the ID a saved peer proved before.
    #[tokio::test]
    async fn test_config_pin_wins_over_saved_pin() {
        let chain = Arc::new(RwLock::new(Blockchain::new()));
        let network = NetworkManager::new(chain, "127.0.0.1:0".parse().unwrap());
        let addr: SocketAddr = "10.0.0.2:8080".parse().unwrap();
        let (config, saved) = (crate::types::Hash([1; 32]), crate::types::Hash([2; 32]));

        network.pin_saved_peer(addr, saved).await;
        assert_eq!(network.pinned_node_id(addr).await, Some(saved));
        network.pin_peer(addr, config).await;
        network.pin_saved_peer(addr, saved).await;
        assert_eq!(network.pinned_node_id(addr).await, Some(config));
    }

    /// Gossip that arrives late is dropped without a penalty (the receiver may be the
    /// one behind); gossip from a fast clock is still penalized, and only a fast
    /// clock is docked for drift.
    #[test]
    fn test_late_gossip_is_not_the_senders_fault() {
        let now = 1_800_000_000;
        assert_eq!(gossip_time(now, now), GossipTime::InWindow);
        assert_eq!(gossip_time(now - 300, now), GossipTime::InWindow);
        assert_eq!(gossip_time(now + 300, now), GossipTime::InWindow);
        assert_eq!(gossip_time(now - 301, now), GossipTime::Stale);
        assert_eq!(gossip_time(now - 5_640, now), GossipTime::Stale);
        assert_eq!(gossip_time(now + 301, now), GossipTime::Ahead);

        assert_eq!(clock_drift_penalty(now - 290, now), None);
        assert_eq!(clock_drift_penalty(now + 120, now), None);
        assert_eq!(clock_drift_penalty(now + 121, now), Some(5.0));
        assert_eq!(clock_drift_penalty(now + 200, now), Some(10.0));
        assert_eq!(clock_drift_penalty(now + 290, now), Some(15.0));
    }

    // Tests for global peer limit constant
    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_global_max_total_peers_limit() {
        // Verify MAX_TOTAL_PEERS constant is defined and reasonable
        assert!(
            MAX_TOTAL_PEERS >= 100,
            "MAX_TOTAL_PEERS should be at least 100"
        );
        assert!(
            MAX_TOTAL_PEERS <= 5000,
            "MAX_TOTAL_PEERS should not exceed 5000"
        );
    }

    // Tests for PeerScore::eviction_score
    #[test]
    fn test_peer_score_eviction_score_default() {
        let score = PeerScore::default();
        assert_eq!(score.eviction_score(), 0); // 0 - 0 = 0
    }

    #[test]
    fn test_peer_score_eviction_score_with_success() {
        let score = PeerScore {
            success_count: 5,
            ..PeerScore::default()
        };
        assert_eq!(score.eviction_score(), 5);
    }

    #[test]
    fn test_peer_score_eviction_score_with_failure() {
        let score = PeerScore {
            failure_count: 3,
            ..PeerScore::default()
        };
        // failure is weighted 2x: 0 - (3 * 2) = -6
        assert_eq!(score.eviction_score(), -6);
    }

    #[test]
    fn test_peer_score_eviction_score_mixed() {
        let score = PeerScore {
            success_count: 10,
            failure_count: 3,
            ..PeerScore::default()
        };
        // 10 - (3 * 2) = 4
        assert_eq!(score.eviction_score(), 4);
    }

    // Tests for PeerScore::reputation
    #[test]
    fn test_peer_score_reputation_default() {
        let score = PeerScore::default();
        // Default: no blocks, no latency data, no connection time
        // block_score = 0.5 * 50 = 25
        // delivery_bonus = 0
        // latency_bonus = 10 (neutral)
        // connection_bonus = 0 (new connection)
        // tx_penalty = 0
        // Expected: ~35
        let rep = score.reputation();
        assert!(
            rep >= 30.0 && rep <= 40.0,
            "Default reputation should be around 35, got {}",
            rep
        );
    }

    #[test]
    fn test_peer_score_reputation_perfect_peer() {
        let score = PeerScore {
            blocks_delivered: 100,
            invalid_blocks: 0,
            invalid_txs: 0,
            latency_ms: Some(30), // Excellent latency
            // Simulate connection time by setting connected_at to the past
            // (we can't easily manipulate Instant, so we rely on other factors)
            ..PeerScore::default()
        };

        let rep = score.reputation();
        // Should be high due to valid blocks and good latency
        assert!(
            rep > 70.0,
            "Perfect peer should have high reputation, got {}",
            rep
        );
    }

    #[test]
    fn test_peer_score_reputation_degrades_with_invalid_blocks() {
        let score = PeerScore {
            blocks_delivered: 10,
            invalid_blocks: 5, // 50% invalid
            ..PeerScore::default()
        };

        let rep = score.reputation();
        // block_score = 0.5 * 50 = 25 (reduced from 50)
        assert!(
            rep < 50.0,
            "Peer with 50% invalid blocks should have reduced reputation, got {}",
            rep
        );
    }

    #[test]
    fn test_peer_score_reputation_invalid_blocks_heavy_penalty() {
        let score = PeerScore {
            blocks_delivered: 5,
            invalid_blocks: 5, // 100% invalid
            ..PeerScore::default()
        };

        let rep = score.reputation();
        // block_score = 0 * 50 = 0
        assert!(
            rep < 25.0,
            "Peer with 100% invalid blocks should have very low reputation, got {}",
            rep
        );
    }

    #[test]
    fn test_peer_score_reputation_tx_penalty() {
        let score = PeerScore {
            blocks_delivered: 10, // Good block record
            invalid_txs: 50,      // Max invalid txs
            ..PeerScore::default()
        };

        let rep = score.reputation();
        let rep_no_tx_penalty = {
            let s = PeerScore {
                blocks_delivered: 10,
                ..PeerScore::default()
            };
            s.reputation()
        };

        assert!(
            rep < rep_no_tx_penalty,
            "Peer with invalid txs should have lower reputation"
        );
    }

    #[test]
    fn test_peer_score_reputation_latency_tiers() {
        // Test excellent latency
        let score = PeerScore {
            blocks_delivered: 1,
            latency_ms: Some(30),
            ..PeerScore::default()
        };
        let rep_excellent = score.reputation();

        // Test good latency
        let score = PeerScore {
            blocks_delivered: 1,
            latency_ms: Some(80),
            ..PeerScore::default()
        };
        let rep_good = score.reputation();

        // Test poor latency
        let score = PeerScore {
            blocks_delivered: 1,
            latency_ms: Some(600),
            ..PeerScore::default()
        };
        let rep_poor = score.reputation();

        assert!(
            rep_excellent > rep_good,
            "Excellent latency should score higher than good"
        );
        assert!(
            rep_good > rep_poor,
            "Good latency should score higher than poor"
        );
    }

    #[test]
    fn test_peer_score_reputation_clamped_to_100() {
        let score = PeerScore {
            blocks_delivered: 10000,
            invalid_blocks: 0,
            latency_ms: Some(10),
            // Even with extreme values, should not exceed 100
            ..PeerScore::default()
        };

        let rep = score.reputation();
        assert!(
            rep <= 100.0,
            "Reputation should be clamped to max 100, got {}",
            rep
        );
    }

    #[test]
    fn test_peer_score_reputation_clamped_to_0() {
        let score = PeerScore {
            blocks_delivered: 1,
            invalid_blocks: 100, // Way more invalid than valid
            invalid_txs: 1000,   // Heavy tx penalty
            ..PeerScore::default()
        };

        let rep = score.reputation();
        assert!(
            rep >= 0.0,
            "Reputation should be clamped to min 0, got {}",
            rep
        );
    }

    // Tests for PeerScore::is_banned
    #[test]
    fn test_peer_score_is_banned_not_banned() {
        let score = PeerScore::default();
        assert!(!score.is_banned());
    }

    #[test]
    fn test_peer_score_is_banned_temporarily() {
        let score = PeerScore {
            // Set ban to expire in the future
            banned_until: Some(Instant::now() + std::time::Duration::from_secs(3600)),
            ..PeerScore::default()
        };
        assert!(score.is_banned());
    }

    #[test]
    fn test_peer_score_is_banned_expired() {
        let score = PeerScore {
            // Set ban to have expired in the past
            banned_until: Some(Instant::now() - std::time::Duration::from_secs(1)),
            ..PeerScore::default()
        };
        assert!(!score.is_banned());
    }

    // Tests for subnet diversity
    #[test]
    fn test_subnet_prefix_extraction() {
        // Test IPv4 address
        let addr: SocketAddr = "192.168.1.1:8080".parse().unwrap();
        let prefix = subnet_prefix_16(&addr);
        assert_eq!(prefix, Some([192, 168]));

        // Test another IPv4 address
        let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let prefix = subnet_prefix_16(&addr);
        assert_eq!(prefix, Some([10, 0]));

        // Test IPv6 address (should return None)
        let addr: SocketAddr = "[::1]:8080".parse().unwrap();
        let prefix = subnet_prefix_16(&addr);
        assert_eq!(prefix, None);
    }

    #[test]
    fn test_subnet_prefix_localhost_exempt() {
        // Localhost (127.0.0.1) should be exempt from subnet limits
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let prefix = subnet_prefix_16(&addr);
        assert_eq!(prefix, None);

        // Any 127.x.x.x address should be exempt
        let addr: SocketAddr = "127.0.1.1:8080".parse().unwrap();
        let prefix = subnet_prefix_16(&addr);
        assert_eq!(prefix, None);
    }

    #[test]
    fn test_max_peers_per_subnet_constant() {
        // Verify the constant is set to expected value
        assert_eq!(MAX_PEERS_PER_SUBNET_16, 10);
    }

    #[test]
    fn test_log_peer_diversity_stats() {
        use std::collections::HashMap;

        // Test with diverse peers
        let mut subnet_counts = HashMap::new();
        subnet_counts.insert([192, 168], 2);
        subnet_counts.insert([10, 0], 2);
        subnet_counts.insert([172, 16], 1);

        // Should not panic and should log correctly
        log_peer_diversity(5, &subnet_counts);

        // Test with low diversity (all from same subnet)
        let mut subnet_counts = HashMap::new();
        subnet_counts.insert([192, 168], 5);

        log_peer_diversity(5, &subnet_counts);

        // Test with empty subnet counts
        let subnet_counts: HashMap<[u8; 2], usize> = HashMap::new();
        log_peer_diversity(0, &subnet_counts);
    }

    // Tests for slot calculation (eclipse attack prevention)
    #[test]
    fn test_slot_calculation() {
        // Test with typical peer count
        assert_eq!(outbound_slots(50), 35); // 70% of 50
        assert_eq!(inbound_slots(50), 15); // 30% of 50

        // Test with small peer count
        assert_eq!(outbound_slots(10), 7); // 70% of 10
        assert_eq!(inbound_slots(10), 3); // 30% of 10

        // Test with 100 peers
        assert_eq!(outbound_slots(100), 70); // 70% of 100
        assert_eq!(inbound_slots(100), 30); // 30% of 100
    }

    #[test]
    fn test_slot_calculation_edge_cases() {
        // Test with 1 peer - should still allocate 70% to outbound
        assert_eq!(outbound_slots(1), 0); // 0.7 rounded down
        assert_eq!(inbound_slots(1), 1); // 1 - 0 = 1

        // Test with 3 peers
        assert_eq!(outbound_slots(3), 2); // 2.1 rounded down
        assert_eq!(inbound_slots(3), 1); // 3 - 2 = 1

        // Test with very large peer count
        assert_eq!(outbound_slots(1000), 700);
        assert_eq!(inbound_slots(1000), 300);
    }

    #[test]
    fn test_connection_type_enum() {
        // Test that ConnectionType enum works correctly
        assert_eq!(ConnectionType::Inbound, ConnectionType::Inbound);
        assert_eq!(ConnectionType::Outbound, ConnectionType::Outbound);
        assert_ne!(ConnectionType::Inbound, ConnectionType::Outbound);
    }

    /// Peer exchange passes a private address only between private peers. On the
    /// 2026-12-05 run across real hosts, a node behind NAT advertised its Docker
    /// address 172.17.0.2, peers shared it, and a public node kept dialling it.
    #[test]
    fn test_peer_exchange_keeps_private_addresses_local() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let public_peer = a("5.6.7.8:30480");
        let docker = a("172.17.0.2:30480");

        // Private and loopback addresses are not shared with or taken from public peers.
        for private in [
            "172.17.0.2:30480",
            "10.1.2.3:8080",
            "192.168.1.5:8080",
            "127.0.0.1:8080",
            "100.64.0.9:8080",
            "169.254.1.1:8080",
            "0.0.0.0:8080",
            "[::1]:8080",
            "[fd00::5]:8080",
            "[fe80::1]:8080",
            "[::ffff:10.0.0.1]:8080",
        ] {
            assert!(
                !peer_exchange_allows(&a(private), &public_peer),
                "{private}"
            );
        }
        // Between private peers (a local Docker network or localhost test) they are.
        assert!(peer_exchange_allows(&docker, &a("172.17.0.3:51000")));
        assert!(peer_exchange_allows(
            &a("127.0.0.1:8081"),
            &a("127.0.0.1:8080")
        ));
        // Addresses no node listens on go nowhere, not even between private peers.
        for undialable in [
            "0.0.0.0:8080",
            "[::]:8080",
            "255.255.255.255:8080",
            "224.0.0.1:8080",
            "[ff02::1]:8080",
            "172.17.0.4:0",
            "9.8.7.6:0",
        ] {
            assert!(
                !peer_exchange_allows(&a(undialable), &docker),
                "{undialable}"
            );
            assert!(
                !peer_exchange_allows(&a(undialable), &public_peer),
                "{undialable}"
            );
        }
        // Public addresses go everywhere.
        assert!(peer_exchange_allows(&a("9.8.7.6:30480"), &public_peer));
        assert!(peer_exchange_allows(&a("9.8.7.6:30480"), &docker));
        assert!(peer_exchange_allows(&a("[2001:db9::1]:8080"), &public_peer));
    }

    // Tests for peer exchange subnet diversity (Task #220)
    #[test]
    fn test_peer_exchange_subnet_diversity_sorting() {
        use std::collections::HashMap;

        // Simulate subnet counts (existing peers)
        let mut subnet_counts: HashMap<[u8; 2], usize> = HashMap::new();
        subnet_counts.insert([192, 168], 2); // 2 peers from 192.168.x.x (almost saturated)
        subnet_counts.insert([10, 0], 1); // 1 peer from 10.0.x.x
                                          // 172.16.x.x has 0 peers (new subnet)

        // Create test peer addresses
        let new_peer_192: SocketAddr = "192.168.5.1:8080".parse().unwrap(); // Saturated subnet (2 peers)
        let new_peer_10: SocketAddr = "10.0.5.1:8080".parse().unwrap(); // Has 1 peer
        let new_peer_172: SocketAddr = "172.16.5.1:8080".parse().unwrap(); // New subnet (0 peers)
        let new_peer_v6: SocketAddr = "[::1]:8080".parse().unwrap(); // IPv6 (exempt)

        // Test sorting key calculation
        let key_192 = if let Some(prefix) = subnet_prefix_16(&new_peer_192) {
            let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
            if count >= MAX_PEERS_PER_SUBNET_16 {
                usize::MAX
            } else {
                count
            }
        } else {
            0
        };

        let key_10 = if let Some(prefix) = subnet_prefix_16(&new_peer_10) {
            let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
            if count >= MAX_PEERS_PER_SUBNET_16 {
                usize::MAX
            } else {
                count
            }
        } else {
            0
        };

        let key_172 = if let Some(prefix) = subnet_prefix_16(&new_peer_172) {
            let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
            if count >= MAX_PEERS_PER_SUBNET_16 {
                usize::MAX
            } else {
                count
            }
        } else {
            0
        };

        let key_v6 = if let Some(prefix) = subnet_prefix_16(&new_peer_v6) {
            let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
            if count >= MAX_PEERS_PER_SUBNET_16 {
                usize::MAX
            } else {
                count
            }
        } else {
            0
        };

        // Verify sorting priorities
        assert_eq!(
            key_192, 2,
            "192.168 subnet should have key 2 (2 existing peers)"
        );
        assert_eq!(key_10, 1, "10.0 subnet should have key 1 (1 existing peer)");
        assert_eq!(
            key_172, 0,
            "172.16 subnet should have key 0 (0 existing peers)"
        );
        assert_eq!(key_v6, 0, "IPv6 should have key 0 (exempt)");

        // Lower key = higher priority, so order should be: 172.16 (0), 10.0 (1), 192.168 (2)
        assert!(
            key_172 < key_10,
            "New subnet should have higher priority than subnet with 1 peer"
        );
        assert!(
            key_10 < key_192,
            "Subnet with 1 peer should have higher priority than subnet with 2 peers"
        );
    }

    #[test]
    fn test_peer_exchange_saturated_subnet_skipping() {
        use std::collections::HashMap;

        // Simulate a saturated subnet (3 peers already)
        let mut subnet_counts: HashMap<[u8; 2], usize> = HashMap::new();
        subnet_counts.insert([192, 168], MAX_PEERS_PER_SUBNET_16); // Saturated

        let saturated_peer: SocketAddr = "192.168.5.1:8080".parse().unwrap();

        // Verify saturated subnet detection
        let should_skip = if let Some(prefix) = subnet_prefix_16(&saturated_peer) {
            let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
            count >= MAX_PEERS_PER_SUBNET_16
        } else {
            false
        };

        assert!(should_skip, "Peer from saturated subnet should be skipped");

        // Test non-saturated subnet
        subnet_counts.insert([10, 0], 1); // Not saturated
        let non_saturated_peer: SocketAddr = "10.0.5.1:8080".parse().unwrap();

        let should_skip_non_sat = if let Some(prefix) = subnet_prefix_16(&non_saturated_peer) {
            let count = subnet_counts.get(&prefix).copied().unwrap_or(0);
            count >= MAX_PEERS_PER_SUBNET_16
        } else {
            false
        };

        assert!(
            !should_skip_non_sat,
            "Peer from non-saturated subnet should not be skipped"
        );
    }

    #[test]
    fn test_sybil_signal_detection() {
        use std::collections::HashMap;

        // Test case 1: Normal distribution (no Sybil signal)
        let peers_normal = vec![
            "192.168.1.1:8080".parse::<SocketAddr>().unwrap(),
            "10.0.1.1:8080".parse::<SocketAddr>().unwrap(),
            "172.16.1.1:8080".parse::<SocketAddr>().unwrap(),
            "192.168.2.1:8080".parse::<SocketAddr>().unwrap(),
        ];

        let mut response_subnets: HashMap<[u8; 2], usize> = HashMap::new();
        for addr in &peers_normal {
            if let Some(prefix) = subnet_prefix_16(addr) {
                *response_subnets.entry(prefix).or_insert(0) += 1;
            }
        }

        let mut sybil_detected = false;
        for (_, count) in &response_subnets {
            if *count > peers_normal.len() / 2 {
                sybil_detected = true;
            }
        }
        assert!(
            !sybil_detected,
            "Normal distribution should not trigger Sybil detection"
        );

        // Test case 2: >50% from same subnet (Sybil signal)
        let peers_sybil = vec![
            "192.168.1.1:8080".parse::<SocketAddr>().unwrap(),
            "192.168.2.1:8080".parse::<SocketAddr>().unwrap(),
            "192.168.3.1:8080".parse::<SocketAddr>().unwrap(),
            "10.0.1.1:8080".parse::<SocketAddr>().unwrap(),
        ];

        let mut response_subnets: HashMap<[u8; 2], usize> = HashMap::new();
        for addr in &peers_sybil {
            if let Some(prefix) = subnet_prefix_16(addr) {
                *response_subnets.entry(prefix).or_insert(0) += 1;
            }
        }

        let mut sybil_detected = false;
        let mut dominant_subnet_count = 0;
        for (_, count) in &response_subnets {
            if *count > peers_sybil.len() / 2 {
                sybil_detected = true;
                dominant_subnet_count = *count;
            }
        }
        assert!(
            sybil_detected,
            "75% from same subnet should trigger Sybil detection"
        );
        assert_eq!(
            dominant_subnet_count, 3,
            "Should detect 3 peers from dominant subnet"
        );

        // Test case 3: Exactly 50% (edge case - should NOT trigger)
        let peers_edge = vec![
            "192.168.1.1:8080".parse::<SocketAddr>().unwrap(),
            "192.168.2.1:8080".parse::<SocketAddr>().unwrap(),
            "10.0.1.1:8080".parse::<SocketAddr>().unwrap(),
            "172.16.1.1:8080".parse::<SocketAddr>().unwrap(),
        ];

        let mut response_subnets: HashMap<[u8; 2], usize> = HashMap::new();
        for addr in &peers_edge {
            if let Some(prefix) = subnet_prefix_16(addr) {
                *response_subnets.entry(prefix).or_insert(0) += 1;
            }
        }

        let mut sybil_detected = false;
        for (_, count) in &response_subnets {
            if *count > peers_edge.len() / 2 {
                // Strictly greater than 50%
                sybil_detected = true;
            }
        }
        assert!(
            !sybil_detected,
            "Exactly 50% should not trigger Sybil detection (strict > 50%)"
        );
    }

    #[test]
    fn test_request_peers_diversity_selection() {
        use std::collections::HashMap;

        // Simulate grouping peers by subnet
        let mut peers_by_subnet: HashMap<Option<[u8; 2]>, Vec<String>> = HashMap::new();

        // Add peers from different subnets
        peers_by_subnet
            .entry(Some([192, 168]))
            .or_default()
            .push("192.168.1.1:8080".to_string());
        peers_by_subnet
            .entry(Some([192, 168]))
            .or_default()
            .push("192.168.2.1:8080".to_string());
        peers_by_subnet
            .entry(Some([192, 168]))
            .or_default()
            .push("192.168.3.1:8080".to_string());
        peers_by_subnet
            .entry(Some([10, 0]))
            .or_default()
            .push("10.0.1.1:8080".to_string());
        peers_by_subnet
            .entry(Some([10, 0]))
            .or_default()
            .push("10.0.2.1:8080".to_string());
        peers_by_subnet
            .entry(Some([172, 16]))
            .or_default()
            .push("172.16.1.1:8080".to_string());
        peers_by_subnet
            .entry(None)
            .or_default()
            .push("[::1]:8080".to_string()); // IPv6

        // Select peers using round-robin through subnets
        let mut peer_list: Vec<String> = Vec::new();
        let max_peers_to_share = 20;

        let special_peers = peers_by_subnet.remove(&None).unwrap_or_default();
        let mut subnet_entries: Vec<(Option<[u8; 2]>, Vec<String>)> =
            peers_by_subnet.into_iter().collect();

        // Add IPv6/localhost peers first
        for peer in special_peers {
            if peer_list.len() >= max_peers_to_share {
                break;
            }
            peer_list.push(peer);
        }

        // Round-robin through subnets
        let mut round = 0;
        while peer_list.len() < max_peers_to_share {
            let mut added_in_round = 0;
            for (_, peers_in_subnet) in &mut subnet_entries {
                if peer_list.len() >= max_peers_to_share {
                    break;
                }
                if round < peers_in_subnet.len() {
                    peer_list.push(peers_in_subnet[round].clone());
                    added_in_round += 1;
                }
            }
            if added_in_round == 0 {
                break;
            }
            round += 1;
        }

        // Verify diversity: should have at least one peer from each subnet before duplicates
        let subnet_192_count = peer_list
            .iter()
            .filter(|p| p.starts_with("192.168"))
            .count();
        let subnet_10_count = peer_list.iter().filter(|p| p.starts_with("10.0")).count();
        let subnet_172_count = peer_list.iter().filter(|p| p.starts_with("172.16")).count();
        let ipv6_count = peer_list.iter().filter(|p| p.starts_with('[')).count();

        // With round-robin, we should get: IPv6 (1), then 192.168.1.1, 10.0.1.1, 172.16.1.1,
        // then 192.168.2.1, 10.0.2.1, then 192.168.3.1 = 7 total
        assert_eq!(peer_list.len(), 7, "Should have 7 peers total");
        assert!(
            subnet_172_count >= 1,
            "Should have at least 1 peer from 172.16 subnet"
        );
        assert!(
            subnet_10_count >= 1,
            "Should have at least 1 peer from 10.0 subnet"
        );
        assert!(
            subnet_192_count >= 1,
            "Should have at least 1 peer from 192.168 subnet"
        );
        assert_eq!(ipv6_count, 1, "Should have 1 IPv6 peer");
    }

    #[test]
    fn test_freshness_scoring_stale_blocks() {
        let mut score = PeerScore::default();

        // Simulate a peer sending mostly stale blocks (200 behind tip)
        for _ in 0..8 {
            score.stale_blocks = score.stale_blocks.saturating_add(1);
        }
        for _ in 0..2 {
            score.fresh_blocks = score.fresh_blocks.saturating_add(1);
        }
        score.blocks_delivered = 10;

        // With 80% stale blocks, reputation should be significantly penalized
        let reputation = score.reputation();

        // A peer with 80% stale blocks should have lower reputation than neutral (55)
        // Note: Various bonuses (delivery, latency, connection) can offset the stale penalty
        assert!(
            reputation < 55.0,
            "Peer with 80% stale blocks should have reputation < 55, got {}",
            reputation
        );

        // Verify freshness ratio calculation
        let freshness_ratio = score.freshness_ratio();
        assert!(
            (freshness_ratio - 0.2).abs() < 0.01,
            "Freshness ratio should be 0.2, got {}",
            freshness_ratio
        );

        // Verify high stale ratio detection
        assert!(
            score.has_high_stale_ratio(),
            "Peer with 80% stale blocks should have high stale ratio"
        );
    }

    #[test]
    fn test_freshness_scoring_fresh_blocks() {
        let mut score = PeerScore::default();

        // Simulate a peer sending mostly fresh blocks
        for _ in 0..9 {
            score.fresh_blocks = score.fresh_blocks.saturating_add(1);
        }
        for _ in 0..1 {
            score.stale_blocks = score.stale_blocks.saturating_add(1);
        }
        score.blocks_delivered = 10;

        // With 90% fresh blocks, reputation should be good
        let reputation = score.reputation();

        // A peer with 90% fresh blocks should have reputation >= 50
        assert!(
            reputation >= 50.0,
            "Peer with 90% fresh blocks should have reputation >= 50, got {}",
            reputation
        );

        // Verify freshness ratio calculation
        let freshness_ratio = score.freshness_ratio();
        assert!(
            (freshness_ratio - 0.9).abs() < 0.01,
            "Freshness ratio should be 0.9, got {}",
            freshness_ratio
        );

        // Verify high stale ratio detection (should be false)
        assert!(
            !score.has_high_stale_ratio(),
            "Peer with 10% stale blocks should not have high stale ratio"
        );
    }

    #[test]
    fn test_novelty_ratio_calculation() {
        let mut score = PeerScore::default();

        // 8 novel + 2 duplicate = 80% novelty
        for _ in 0..8 {
            score.novel_blocks = score.novel_blocks.saturating_add(1);
        }
        for _ in 0..2 {
            score.duplicate_blocks = score.duplicate_blocks.saturating_add(1);
        }
        score.blocks_delivered = 10;

        // Verify novelty ratio calculation
        let novelty_ratio = score.novelty_ratio();
        assert!(
            (novelty_ratio - 0.8).abs() < 0.01,
            "Novelty ratio should be 0.8, got {}",
            novelty_ratio
        );

        // High novelty peer should not have low novelty ratio
        assert!(
            !score.has_low_novelty_ratio(),
            "Peer with 80% novelty should not have low novelty ratio"
        );
    }

    #[test]
    fn test_low_novelty_peer_deprioritized() {
        // 1 novel + 9 duplicate = 10% novelty (just at threshold)
        let mut score = PeerScore {
            novel_blocks: 1,
            duplicate_blocks: 9,
            blocks_delivered: 10,
            ..PeerScore::default()
        };

        // Verify novelty ratio
        let novelty_ratio = score.novelty_ratio();
        assert!(
            (novelty_ratio - 0.1).abs() < 0.01,
            "Novelty ratio should be 0.1, got {}",
            novelty_ratio
        );

        // Peer with 10% novelty should have low novelty ratio (at threshold)
        assert!(
            !score.has_low_novelty_ratio(),
            "Peer with exactly 10% novelty should not be flagged (< 10%)"
        );

        // Now test below threshold
        score.novel_blocks = 0;
        score.duplicate_blocks = 10;

        assert!(
            score.has_low_novelty_ratio(),
            "Peer with 0% novelty should have low novelty ratio"
        );
    }

    #[test]
    fn test_combined_reputation_score() {
        // Test peer with good freshness but poor novelty
        let score1 = PeerScore {
            fresh_blocks: 9,
            stale_blocks: 1,
            novel_blocks: 2,
            duplicate_blocks: 8,
            blocks_delivered: 10,
            ..PeerScore::default()
        };

        let rep1 = score1.reputation();

        // Test peer with poor freshness but good novelty
        let score2 = PeerScore {
            fresh_blocks: 2,
            stale_blocks: 8,
            novel_blocks: 9,
            duplicate_blocks: 1,
            blocks_delivered: 10,
            ..PeerScore::default()
        };

        let rep2 = score2.reputation();

        // Test peer with both good freshness and novelty
        let score3 = PeerScore {
            fresh_blocks: 9,
            stale_blocks: 1,
            novel_blocks: 9,
            duplicate_blocks: 1,
            blocks_delivered: 10,
            ..PeerScore::default()
        };

        let rep3 = score3.reputation();

        // Peer with both good metrics should have highest reputation
        assert!(
            rep3 > rep1,
            "Peer with good freshness+novelty should beat good freshness only"
        );
        assert!(
            rep3 > rep2,
            "Peer with good freshness+novelty should beat good novelty only"
        );

        // Verify the differences are meaningful
        assert!(
            rep3 - rep1 > 5.0,
            "Difference between combined good and freshness-only should be significant"
        );
        assert!(
            rep3 - rep2 > 5.0,
            "Difference between combined good and novelty-only should be significant"
        );
    }

    #[test]
    fn test_freshness_insufficient_samples() {
        // Only 5 blocks total (below FRESHNESS_MIN_SAMPLE_SIZE of 10)
        let mut score = PeerScore {
            stale_blocks: 4,
            fresh_blocks: 1,
            blocks_delivered: 5,
            ..PeerScore::default()
        };

        // Should not trigger high stale ratio with insufficient samples
        assert!(
            !score.has_high_stale_ratio(),
            "Should not flag high stale ratio with insufficient samples"
        );

        // Freshness adjustment should be 0 with insufficient samples
        // (reputation should not be penalized yet)
        let _reputation = score.reputation();

        // Add more blocks to reach threshold
        score.stale_blocks = 8;
        score.fresh_blocks = 2;
        score.blocks_delivered = 10;

        // Now should trigger
        assert!(
            score.has_high_stale_ratio(),
            "Should flag high stale ratio with sufficient samples"
        );
    }

    #[test]
    fn test_novelty_insufficient_samples() {
        // Only 5 blocks total (below NOVELTY_MIN_SAMPLE_SIZE of 10)
        let mut score = PeerScore {
            novel_blocks: 0,
            duplicate_blocks: 5,
            blocks_delivered: 5,
            ..PeerScore::default()
        };

        // Should not trigger low novelty with insufficient samples
        assert!(
            !score.has_low_novelty_ratio(),
            "Should not flag low novelty with insufficient samples"
        );

        // Add more blocks to reach threshold
        score.novel_blocks = 0;
        score.duplicate_blocks = 10;
        score.blocks_delivered = 10;

        // Now should trigger
        assert!(
            score.has_low_novelty_ratio(),
            "Should flag low novelty with sufficient samples"
        );
    }

    #[test]
    fn test_last_block_height_delta() {
        // Simulate receiving a block 50 behind tip (fresh)
        let mut score = PeerScore {
            last_block_height_delta: 50,
            fresh_blocks: 1,
            ..PeerScore::default()
        };

        assert_eq!(
            score.last_block_height_delta, 50,
            "Last block height delta should be 50"
        );
        assert!(
            !score.has_high_stale_ratio(),
            "Single fresh block should not trigger high stale ratio"
        );

        // Simulate receiving a block 150 behind tip (stale)
        score.last_block_height_delta = 150;
        score.stale_blocks = 1;

        assert_eq!(
            score.last_block_height_delta, 150,
            "Last block height delta should be 150"
        );
    }

    // ==================== Jaccard Similarity Tests ====================

    #[test]
    fn test_jaccard_similarity_identical() {
        let a: HashSet<SocketAddr> = vec!["1.1.1.1:8000", "2.2.2.2:8000", "3.3.3.3:8000"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let b = a.clone();
        assert!(
            (jaccard_similarity(&a, &b) - 1.0).abs() < 0.001,
            "Identical sets should have similarity 1.0"
        );
    }

    #[test]
    fn test_jaccard_similarity_disjoint() {
        let a: HashSet<SocketAddr> = vec!["1.1.1.1:8000"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let b: HashSet<SocketAddr> = vec!["2.2.2.2:8000"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert!(
            (jaccard_similarity(&a, &b) - 0.0).abs() < 0.001,
            "Disjoint sets should have similarity 0.0"
        );
    }

    #[test]
    fn test_jaccard_similarity_partial() {
        // 9 shared + 1 unique each = 9/11 ≈ 0.818
        let shared: Vec<&str> = (1..=9)
            .map(|i| match i {
                1 => "1.1.1.1:8000",
                2 => "2.2.2.2:8000",
                3 => "3.3.3.3:8000",
                4 => "4.4.4.4:8000",
                5 => "5.5.5.5:8000",
                6 => "6.6.6.6:8000",
                7 => "7.7.7.7:8000",
                8 => "8.8.8.8:8000",
                _ => "9.9.9.9:8000",
            })
            .collect();

        let mut a: HashSet<SocketAddr> = shared.iter().map(|s| s.parse().unwrap()).collect();
        a.insert("10.10.10.10:8000".parse().unwrap()); // Unique to a

        let mut b: HashSet<SocketAddr> = shared.iter().map(|s| s.parse().unwrap()).collect();
        b.insert("11.11.11.11:8000".parse().unwrap()); // Unique to b

        let similarity = jaccard_similarity(&a, &b);
        // 9 shared / 11 total = 0.818...
        assert!(
            (similarity - 9.0 / 11.0).abs() < 0.001,
            "Partial overlap should be ~0.818, got {}",
            similarity
        );
        assert!(
            similarity > JACCARD_WARNING_THRESHOLD,
            "{} should be > 0.8 warning threshold",
            similarity
        );
    }

    #[test]
    fn test_jaccard_similarity_empty() {
        let a: HashSet<SocketAddr> = HashSet::new();
        let b: HashSet<SocketAddr> = HashSet::new();
        assert!(
            (jaccard_similarity(&a, &b) - 0.0).abs() < 0.001,
            "Two empty sets should have similarity 0.0"
        );
    }

    #[test]
    fn test_jaccard_similarity_one_empty() {
        let a: HashSet<SocketAddr> = vec!["1.1.1.1:8000", "2.2.2.2:8000"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let b: HashSet<SocketAddr> = HashSet::new();
        assert!(
            (jaccard_similarity(&a, &b) - 0.0).abs() < 0.001,
            "One empty set should have similarity 0.0"
        );
    }

    #[test]
    fn test_sybil_detection_cross_subnet() {
        // Two peers from different /16 with >90% overlap should trigger strong signal
        let peer_list: HashSet<SocketAddr> = (1..=10)
            .map(|i| format!("{}.{}.1.1:8000", i, i).parse().unwrap())
            .collect();

        // Same list from different peer
        let same_list = peer_list.clone();

        let similarity = jaccard_similarity(&peer_list, &same_list);
        assert!(
            similarity > JACCARD_SYBIL_THRESHOLD,
            "Identical lists should trigger strong Sybil signal"
        );
    }

    #[test]
    fn test_same_subnet_no_sybil_flag() {
        // Two peers from same /16 with high overlap should NOT trigger (expected behavior)
        // This test verifies the logic that same-subnet peers are exempt
        // The actual subnet comparison is done in the handler, not in jaccard_similarity
        // Here we just verify the similarity calculation works correctly

        let a: HashSet<SocketAddr> =
            vec!["192.168.1.1:8000", "192.168.1.2:8000", "192.168.1.3:8000"]
                .iter()
                .map(|s| s.parse().unwrap())
                .collect();
        let b: HashSet<SocketAddr> =
            vec!["192.168.1.1:8000", "192.168.1.2:8000", "192.168.1.4:8000"]
                .iter()
                .map(|s| s.parse().unwrap())
                .collect();

        let similarity = jaccard_similarity(&a, &b);
        // 2 shared / 4 total = 0.5
        assert!(
            (similarity - 0.5).abs() < 0.001,
            "Same-subnet peers should still calculate similarity correctly"
        );
    }

    #[test]
    fn test_adaptive_fanout_stale_block() {
        // Test that stale blocks (>10 blocks behind tip) get doubled fanout
        // When local_tip = 100 and block_height = 80, block is 20 blocks behind = stale
        let local_tip: u64 = 100;
        let block_height: u64 = 80;
        let is_stale = local_tip.saturating_sub(block_height) > 10;

        assert!(
            is_stale,
            "Block 20 blocks behind should be considered stale"
        );

        // Test fanout calculation for stale blocks
        let peer_count: usize = 100;
        let base_fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);
        let fanout = if is_stale {
            std::cmp::min(peer_count, base_fanout * 2)
        } else {
            base_fanout
        };

        // base_fanout = sqrt(100) = 10
        // stale fanout = min(100, 10 * 2) = 20
        assert_eq!(base_fanout, 10, "Base fanout should be sqrt(100) = 10");
        assert_eq!(fanout, 20, "Stale block should get doubled fanout = 20");
    }

    #[test]
    fn test_adaptive_fanout_fresh_block() {
        // Test that fresh blocks (within 10 blocks of tip) get normal fanout
        let local_tip: u64 = 100;
        let block_height: u64 = 95;
        let is_stale = local_tip.saturating_sub(block_height) > 10;

        assert!(
            !is_stale,
            "Block 5 blocks behind should NOT be considered stale"
        );

        let peer_count: usize = 100;
        let base_fanout = std::cmp::max(3, (peer_count as f64).sqrt() as usize);
        let fanout = if is_stale {
            std::cmp::min(peer_count, base_fanout * 2)
        } else {
            base_fanout
        };

        assert_eq!(fanout, base_fanout, "Fresh block should get normal fanout");
    }

    #[test]
    fn test_bandwidth_tracking() {
        // Test that PeerScore correctly tracks bandwidth
        let mut score = PeerScore::default();

        // Initial state
        assert_eq!(score.bytes_sent, 0);
        assert_eq!(score.bytes_received, 0);

        // Simulate sending and receiving data
        score.bytes_sent = 1000;
        score.bytes_received = 500;

        assert_eq!(score.bytes_sent, 1000);
        assert_eq!(score.bytes_received, 500);

        // Test reset
        score.reset_bandwidth_counters();
        assert_eq!(score.bytes_sent, 0);
        assert_eq!(score.bytes_received, 0);
    }

    #[test]
    fn test_bandwidth_efficiency_calculation() {
        // Test bandwidth efficiency formula: novelty_ratio * bytes_received / (bytes_sent + 1)
        let mut score = PeerScore::default();

        // Case 1: No data - should use default novelty ratio (0.5)
        // efficiency = 0.5 * 0 / 1 = 0
        let eff = score.bandwidth_efficiency();
        assert!(
            (eff - 0.0).abs() < 0.001,
            "Zero bandwidth should give zero efficiency"
        );

        // Case 2: Good novelty (80%), received more than sent (good)
        score.novel_blocks = 80;
        score.duplicate_blocks = 20; // novelty_ratio = 80/100 = 0.8
        score.bytes_sent = 100;
        score.bytes_received = 200;
        // efficiency = 0.8 * 200 / 100 = 1.6
        let eff = score.bandwidth_efficiency();
        assert!(
            (eff - 1.6).abs() < 0.001,
            "Good ratio should give efficiency 1.6, got {}",
            eff
        );

        // Case 3: Poor novelty (20%), sent more than received (bad)
        let score2 = PeerScore {
            novel_blocks: 20,
            duplicate_blocks: 80, // novelty_ratio = 20/100 = 0.2
            bytes_sent: 200,
            bytes_received: 100,
            ..PeerScore::default()
        };
        // efficiency = 0.2 * 100 / 200 = 0.1
        let eff2 = score2.bandwidth_efficiency();
        assert!(
            (eff2 - 0.1).abs() < 0.001,
            "Poor ratio should give efficiency 0.1, got {}",
            eff2
        );
    }

    // Tests for capability enforcement
    #[test]
    fn test_meets_required_capabilities_full() {
        // A node advertising all capabilities always passes
        assert!(meets_required_capabilities(LOCAL_CAPABILITIES));
    }

    #[test]
    fn test_meets_required_capabilities_minimum() {
        // Exactly the required set passes
        assert!(meets_required_capabilities(REQUIRED_CAPABILITIES));
    }

    #[test]
    fn test_meets_required_capabilities_superset() {
        // Extra capability bits beyond required still pass
        assert!(meets_required_capabilities(
            REQUIRED_CAPABILITIES | CAP_ML_KEM_768 | CAP_COMPACT_BLOCKS
        ));
    }

    #[test]
    fn test_meets_required_capabilities_missing_argon2d() {
        // Missing CAP_ARGON2D_POW: cannot validate Stream B blocks
        let caps = REQUIRED_CAPABILITIES & !CAP_ARGON2D_POW;
        assert!(!meets_required_capabilities(caps));
    }

    #[test]
    fn test_b3memhash_only_peer_is_refused() {
        // A node from before the Argon2d switch advertises the retired B3MemHash bit.
        let old_node = CAP_BLAKE3_POW | CAP_B3MEMHASH | CAP_COMPACT_BLOCKS;
        assert!(!meets_required_capabilities(old_node));
    }

    /// D-1: a node of an earlier era advertises everything a current node needs
    /// except the current era's bit, and is refused at the handshake: era 2
    /// (testnet13) had no era bit, era 3 (testnet14) sends only its own.
    #[test]
    fn test_previous_era_peer_is_refused() {
        let era_2 = CAP_BLAKE3_POW
            | CAP_ARGON2D_POW
            | CAP_DILITHIUM3
            | CAP_SPHINCS_PLUS
            | CAP_COMPACT_BLOCKS;
        let era_3 = era_2 | CAP_NETWORK_ERA_3;
        assert!(!meets_required_capabilities(era_2));
        assert!(!meets_required_capabilities(era_3));
        assert!(meets_required_capabilities(era_2 | CAP_NETWORK_ERA_4));
    }

    #[test]
    fn test_meets_required_capabilities_missing_blake3() {
        // Missing CAP_BLAKE3_POW — cannot validate Stream A/C blocks
        let caps = REQUIRED_CAPABILITIES & !CAP_BLAKE3_POW;
        assert!(!meets_required_capabilities(caps));
    }

    #[test]
    fn test_meets_required_capabilities_zero() {
        // Old node advertising no capabilities is rejected
        assert!(!meets_required_capabilities(0));
    }

    #[test]
    fn test_required_capabilities_subset_of_local() {
        // REQUIRED must be a strict subset of what we ourselves advertise
        assert_eq!(
            LOCAL_CAPABILITIES & REQUIRED_CAPABILITIES,
            REQUIRED_CAPABILITIES,
            "LOCAL_CAPABILITIES must include all REQUIRED_CAPABILITIES"
        );
    }

    /// R-5: the era, its chain ID and its capability bit live in three constants
    /// that must be bumped together (`types::NETWORK_ERA`, `types::DEFAULT_CHAIN_ID`,
    /// the era bit in `REQUIRED_CAPABILITIES`). The table ties them, so a bump that
    /// misses one of them fails here.
    #[test]
    fn test_era_constants_move_together() {
        use crate::types::{DEFAULT_CHAIN_ID, NETWORK_ERA};

        // (era, chain ID, era capability bit). Add a row when NETWORK_ERA is bumped.
        // Eras 1 and 2 shared chain ID 11567 and had no era bit (D-1 came with era 3).
        const ERAS: [(u32, u64, u32); 4] = [
            (1, 11567, 0),
            (2, 11567, 0),
            (3, 11568, CAP_NETWORK_ERA_3),
            (4, 11569, CAP_NETWORK_ERA_4),
        ];

        let (_, chain_id, era_bit) = ERAS
            .iter()
            .copied()
            .find(|(era, _, _)| *era == NETWORK_ERA)
            .unwrap_or_else(|| {
                panic!(
                    "NETWORK_ERA {} has no row: add (era, chain ID, capability bit)",
                    NETWORK_ERA
                )
            });
        assert_eq!(
            DEFAULT_CHAIN_ID, chain_id,
            "DEFAULT_CHAIN_ID does not match era {}",
            NETWORK_ERA
        );
        assert_eq!(
            era_bit.count_ones(),
            1,
            "era {} needs its own capability bit",
            NETWORK_ERA
        );
        assert_ne!(
            REQUIRED_CAPABILITIES & era_bit,
            0,
            "era {}'s bit must be required of peers",
            NETWORK_ERA
        );

        for (era, old_chain_id, old_bit) in
            ERAS.iter().copied().filter(|(e, _, _)| *e < NETWORK_ERA)
        {
            assert_ne!(
                chain_id, old_chain_id,
                "era {} reuses era {}'s chain ID, so its transactions would replay",
                NETWORK_ERA, era
            );
            assert_eq!(
                REQUIRED_CAPABILITIES & old_bit,
                0,
                "era {}'s bit is still required",
                era
            );
            assert_ne!(
                old_bit, era_bit,
                "era {} reuses era {}'s capability bit",
                NETWORK_ERA, era
            );
        }
    }
}

#[cfg(test)]
mod peer_block_check_tests {
    use super::*;
    use crate::blockchain::BlockHeader;
    use crate::types::StreamType;

    fn bad_block(n: u64, stream: StreamType, kind: u64) -> Block {
        let difficulty = if kind == 1 {
            1 << 40
        } else {
            crate::pow::initial_difficulty(stream)
        };
        let header = BlockHeader::new(
            vec![[7u8; 32].into()],
            n + 1,
            stream,
            difficulty,
            1_000_000_000,
        );
        let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, n);
        if kind == 0 {
            tx.data = vec![0u8; crate::blockchain::MAX_BLOCK_SIZE];
        }
        let mut block = Block::new(header, vec![tx]);
        if kind == 2 {
            block.hash.0[0] ^= 0xff;
        }
        block
    }

    /// A peer on other rules sends invalid blocks in good faith: it is marked for
    /// disconnection and never banned, however many it sends.
    #[tokio::test]
    async fn blocks_made_under_other_rules_do_not_ban_the_sender() {
        let forks = ForkSchedule::for_chain(1, Some(1)).unwrap();
        let block_seen = RwLock::new(HashMap::new());
        let peer_scores = RwLock::new(PeerScores::default());
        let from = SocketAddr::from(([10, 0, 0, 1], 9000));
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        for n in 1..=20 {
            let block = mined_block(&miner, StreamType::StreamA, n);
            block_seen.write().await.insert(block.hash, Instant::now());
            assert!(
                check_peer_block(&block, &forks, from, &block_seen, &peer_scores)
                    .await
                    .is_none()
            );
            assert!(!block_seen.read().await.contains_key(&block.hash));
        }
        let scores = peer_scores.read().await;
        assert!(scores[&from].wrong_rules);
        assert_eq!(scores[&from].invalid_blocks, 0);
        assert!(!is_peer_banned(&scores, &from));
    }

    /// H-1 roadmap check: 1,000 blocks that are oversized, carry no proof of work or
    /// declare a hash they do not have are all refused before the chain or the
    /// orphan pool sees them. Each one's hash is forgotten and the sender is banned.
    #[tokio::test]
    async fn invalid_blocks_are_refused_before_the_chain() {
        let block_seen = RwLock::new(HashMap::new());
        let peer_scores = RwLock::new(PeerScores::default());
        let from = SocketAddr::from(([10, 0, 0, 1], 9000));

        for n in 0..1000u64 {
            let block = bad_block(n, StreamType::StreamA, n % 3);
            block_seen.write().await.insert(block.hash, Instant::now());
            let checked =
                check_peer_block(&block, &Default::default(), from, &block_seen, &peer_scores)
                    .await;
            assert!(checked.is_none(), "block {n} passed");
            assert!(!block_seen.read().await.contains_key(&block.hash));
        }
        let scores = peer_scores.read().await;
        assert!(scores[&from].banned_until.is_some());
    }

    /// N-7: a sync peer is penalised like a gossip peer. A bad proof of work bans
    /// it at once; one oversized block does not.
    #[test]
    fn sync_block_penalties_match_gossip() {
        use crate::error::BlockValidationError as E;
        let mut scores = PeerScores::default();
        let bad_pow = SocketAddr::from(([10, 0, 0, 2], 9000));
        let oversized = SocketAddr::from(([10, 0, 0, 3], 9000));
        let hash = E::InvalidBlockHash {
            expected: String::new(),
            computed: String::new(),
        };
        penalize_peer(&mut scores, &bad_pow, block_penalty(&hash));
        assert!(scores.is_banned(&bad_pow));
        let size = E::BlockSizeExceeded { size: 2, max: 1 };
        penalize_peer(&mut scores, &oversized, block_penalty(&size));
        assert!(!scores.is_banned(&oversized));
    }

    /// A sync peer on other rules is disconnected and never banned, like a gossip
    /// peer (`blocks_made_under_other_rules_do_not_ban_the_sender`).
    #[tokio::test]
    async fn sync_blocks_made_under_other_rules_do_not_ban_the_sender() {
        crate::quic_transport::init_crypto_provider();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let peer = listener.local_addr().unwrap();
        let dialer = crate::quic_transport::create_endpoint(any, 30).unwrap();
        let connecting = dialer
            .connect_with(
                crate::quic_transport::get_or_init_client_config(),
                peer,
                "irondag",
            )
            .unwrap();
        let accepting = async { listener.accept().await.unwrap().await.unwrap() };
        let (connection, _theirs) = tokio::join!(connecting, accepting);
        let connection = connection.unwrap();

        let chain = Arc::new(RwLock::new(Blockchain::new()));
        let network = NetworkManager::new(chain, any);
        network
            .peer_quic_connections
            .lock()
            .await
            .insert(peer, connection.clone());
        let error = crate::error::BlockValidationError::WrongRulesVersion {
            declared: 1,
            expected: 2,
        };
        for _ in 0..20 {
            assert!(!network.penalize_sync_peer(peer, &error).await);
        }
        assert!(connection.close_reason().is_some());
        assert!(!is_peer_banned(&*network.peer_scores.read().await, &peer));
    }

    /// N-6: a copy of a real block with a transaction body changed and its hash
    /// kept carries the real block's hash. It is refused before the chain or the
    /// orphan pool sees it, its hash is forgotten and its sender penalized, so the
    /// real copy is still accepted and can be stored as an orphan.
    #[tokio::test]
    async fn a_block_with_a_mangled_transaction_body_does_not_shadow_the_real_one() {
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        let real = mined_block(&miner, StreamType::StreamA, 1);
        let mut mangled = real.clone();
        mangled.transactions[0].fee += 1;
        assert_eq!(mangled.hash, mangled.calculate_hash());
        assert!(matches!(
            Blockchain::check_block(mangled.clone(), &Default::default()),
            Err(crate::error::BlockValidationError::InvalidTransactionHash { index: 0, .. })
        ));

        let block_seen = RwLock::new(HashMap::new());
        let peer_scores = RwLock::new(PeerScores::default());
        let liar = SocketAddr::from(([10, 0, 0, 1], 9000));
        let honest = SocketAddr::from(([10, 0, 1, 1], 9000));
        block_seen
            .write()
            .await
            .insert(mangled.hash, Instant::now());
        assert!(check_peer_block(
            &mangled,
            &Default::default(),
            liar,
            &block_seen,
            &peer_scores
        )
        .await
        .is_none());
        assert!(!block_seen.read().await.contains_key(&real.hash));
        assert_eq!(peer_scores.read().await[&liar].invalid_blocks, 1);

        let checked = check_peer_block(
            &real,
            &Default::default(),
            honest,
            &block_seen,
            &peer_scores,
        )
        .await
        .expect("the real copy passes");
        let pool = sync::OrphanPool::new(1000);
        pool.add_orphan(checked, honest).await;
        assert!(pool.is_orphan(&real.hash).await);
    }

    /// H-2: one peer flooding Stream B blocks gets at most `VERIFY_BUDGET_MAX`
    /// hashes recomputed; the rest are dropped without hashing.
    #[tokio::test]
    async fn stream_b_flood_is_capped_by_the_verify_budget() {
        let block_seen = RwLock::new(HashMap::new());
        let peer_scores = RwLock::new(PeerScores::default());
        let from = SocketAddr::from(([10, 0, 0, 2], 9000));

        for n in 0..100u64 {
            let block = bad_block(n, StreamType::StreamB, 1);
            assert!(
                check_peer_block(&block, &Default::default(), from, &block_seen, &peer_scores)
                    .await
                    .is_none()
            );
        }
        let mut scores = peer_scores.write().await;
        assert!(scores.by_ip[&from.ip()].budget_at(Instant::now()) < 1.0);
        // Another address keeps its own budget.
        let other = SocketAddr::from(([10, 0, 0, 3], 9000));
        assert!(scores.spend_verify_budget(&other, Instant::now()));
    }

    /// A Stream B block that passes every cheap check (floor difficulty, a declared
    /// hash that meets it, a valid miner signature) but whose hash is made up, so
    /// refusing it costs a full Stream B hash.
    /// The Stream B pool is one per process, and a block that finds every permit
    /// taken is dropped unhashed and unpenalized. A test that fills the pool on
    /// purpose and a test that needs its blocks hashed take this lock, so they
    /// never run at the same time. Run together, every block of the second test
    /// could find the pool full and go unhashed.
    static STREAM_B_POOL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn forged_stream_b_block(miner: &crate::pqc::PqAccount, n: u64) -> Block {
        let mut header = BlockHeader::new(
            vec![[7u8; 32].into()],
            n + 1,
            StreamType::StreamB,
            crate::pow::initial_difficulty(StreamType::StreamB),
            1_000_000_000,
        );
        header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
        header.pq_signature = Some(
            miner
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &header.calculate_signing_hash(),
                )
                .expect("ML-DSA signing"),
        );
        Block::with_hash(header, vec![], Hash([0u8; 32]))
    }

    /// 50 peers each push forged Stream B blocks at once. Every block is refused,
    /// no check waits forever, and hashing never uses more buffers than the pool
    /// has workers: blocks that find every permit taken are dropped unhashed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fifty_peers_flooding_stream_b_cannot_outgrow_the_pool() {
        let _pool = STREAM_B_POOL_TESTS.lock().await;
        let pool = crate::pow::stream_b_pool();
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        let block_seen = Arc::new(RwLock::new(HashMap::new()));
        let peer_scores = Arc::new(RwLock::new(PeerScores::default()));
        let jobs_before = pool.stats().jobs;

        let mut peers = tokio::task::JoinSet::new();
        for peer in 0..50u64 {
            let blocks: Vec<Block> = (0..4)
                .map(|i| forged_stream_b_block(&miner, peer * 4 + i))
                .collect();
            let (block_seen, peer_scores) = (block_seen.clone(), peer_scores.clone());
            let from = SocketAddr::from(([10, 1, 0, peer as u8], 9000));
            peers.spawn(async move {
                for block in blocks {
                    block_seen.write().await.insert(block.hash, Instant::now());
                    let checked = check_peer_block(
                        &block,
                        &Default::default(),
                        from,
                        &block_seen,
                        &peer_scores,
                    )
                    .await;
                    assert!(checked.is_none(), "a forged block passed");
                }
            });
        }
        let all_done = tokio::time::timeout(std::time::Duration::from_secs(120), async {
            while let Some(peer) = peers.join_next().await {
                peer.expect("peer task");
            }
        })
        .await;
        assert!(all_done.is_ok(), "a peer's check never finished");

        assert_eq!(crate::pow::stream_b_buffers_allocated(), pool.size());
        assert!(
            pool.stats().jobs > jobs_before,
            "no forged block was hashed"
        );
        // Every hashed block was a bad proof of work: its sender is banned.
        let scores = peer_scores.read().await;
        assert!(scores.values().any(|s| s.banned_until.is_some()));
    }

    /// `check_peer_block` for a block the test expects to pass. The Stream B pool is
    /// shared by every test in the process, and a flood test fills it on purpose; a
    /// full pool drops the block unchecked. So wait for a free permit before each
    /// try, and try again only when the pool's drop count shows a drop. 60 tries
    /// stay inside the peer's verify budget of 64.
    async fn check_peer_block_when_pool_free(
        block: &Block,
        from: SocketAddr,
        block_seen: &RwLock<HashMap<Hash, Instant>>,
        peer_scores: &RwLock<PeerScores>,
    ) -> Option<CheckedBlock> {
        let pool = crate::pow::stream_b_pool();
        for _ in 0..60 {
            drop(pool.permit().await);
            let dropped = pool.stats().dropped;
            let checked =
                check_peer_block(block, &Default::default(), from, block_seen, peer_scores).await;
            if checked.is_some() || pool.stats().dropped == dropped {
                return checked;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        None
    }

    /// A block mined at its stream's floor difficulty and signed, as a miner sends it.
    fn mined_block(miner: &crate::pqc::PqAccount, stream: StreamType, n: u64) -> Block {
        let mut header = BlockHeader::new(
            vec![[7u8; 32].into()],
            n + 1,
            stream,
            crate::pow::initial_difficulty(stream),
            1_000_000_000,
        );
        header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
        let txs = vec![
            Transaction::new([1u8; 20], [2u8; 20], 1, 1, n),
            Transaction::new([3u8; 20], [4u8; 20], 1, 1, n),
        ];
        let mut block = Block::new(header, txs);
        while !crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
            block.header.nonce += 1;
            block.hash = block.calculate_hash();
        }
        block.header.pq_signature = Some(
            miner
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &block.header.calculate_signing_hash(),
                )
                .expect("ML-DSA signing"),
        );
        block
    }

    /// A Stream A child of `parent` on `chain`, sealed as a miner would: the
    /// consensus difficulty and work, a nonce that meets it, and a signature.
    /// `extra_work` makes the committed work wrong, which only the chain can tell.
    fn sealed_child(
        chain: &Blockchain,
        parent: Hash,
        number: u64,
        timestamp: u64,
        extra_work: u128,
    ) -> Block {
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        let stream = StreamType::StreamA;
        let parents = vec![parent];
        let difficulty = chain
            .expected_difficulty(&parents, stream)
            .expect("parent known");
        let work = chain
            .expected_cumulative_work(&parents, stream, difficulty)
            .expect("parent known");
        let mut header = BlockHeader::new(parents, number, stream, difficulty, 1_000_000_000);
        header.timestamp = timestamp;
        header.cumulative_work = work + extra_work;
        header.state_root = chain
            .expected_state_root(&header.parent_hashes)
            .expect("parent applied");
        header.miner_key_hash = BlockHeader::miner_key_hash_for(miner.public_key());
        let mut block = Block::new(header, vec![]);
        while !crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
            block.header.nonce += 1;
            block.hash = block.calculate_hash();
        }
        block.header.pq_signature = Some(
            miner
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &block.header.calculate_signing_hash(),
                )
                .expect("ML-DSA signing"),
        );
        block
    }

    /// A sync peer that claims the heaviest chain there is and serves `pages`, the
    /// last one over and over, each after `wait`. Records whether mining was paused
    /// at each request.
    struct ClaimingPeer {
        mining: Arc<crate::mining::MiningManager>,
        pages: Vec<Vec<Block>>,
        wait: std::time::Duration,
        paused: std::sync::Mutex<Vec<bool>>,
        /// `eth_syncing`'s numbers at each request.
        progress: std::sync::Mutex<Vec<Option<(u64, u64)>>>,
    }

    #[async_trait::async_trait]
    impl sync::SyncTransportOps for ClaimingPeer {
        async fn get_peer_tip(
            &self,
        ) -> Result<Option<(Hash, u128)>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Some((Hash([9; 32]), u128::MAX)))
        }

        async fn download_blocks_after(
            &self,
            _locator: &[Hash],
            _offset: u64,
            _max: u32,
        ) -> Result<Vec<Block>, Box<dyn std::error::Error + Send + Sync>> {
            tokio::time::sleep(self.wait).await;
            let page = {
                let mut paused = self.paused.lock().unwrap();
                paused.push(self.mining.is_syncing());
                self.progress
                    .lock()
                    .unwrap()
                    .push(self.mining.sync_progress());
                paused.len().min(self.pages.len())
            };
            match page {
                0 => Err("hung up".into()),
                page => Ok(self.pages[page - 1].clone()),
            }
        }

        fn peer_description(&self) -> String {
            "test peer".to_string()
        }

        fn peer_ip(&self) -> IpAddr {
            IpAddr::from([127, 0, 0, 1])
        }
    }

    /// A chain holding a genesis block old enough for `count` more, and that block.
    async fn chain_with_genesis(count: u64) -> (Blockchain, Block) {
        let stream = StreamType::StreamA;
        let mut chain = Blockchain::new();
        let mut header = BlockHeader::new(
            vec![],
            0,
            stream,
            crate::pow::initial_difficulty(stream),
            1_000_000_000,
        );
        header.timestamp = unix_now_secs() - 60 * (count + 1);
        header.cumulative_work = chain
            .expected_cumulative_work(&[], stream, header.difficulty)
            .expect("no parents");
        let genesis = Block::new(header, vec![]);
        chain.add_block_unchecked(genesis.clone()).await.unwrap();
        chain.set_ready();
        (chain, genesis)
    }

    /// `count` blocks in a row on `genesis`, a minute apart, from a miner of their own.
    async fn blocks_on(genesis: &Block, count: u64) -> Vec<Block> {
        let mut builder = Blockchain::new();
        builder.add_block_unchecked(genesis.clone()).await.unwrap();
        let mut blocks: Vec<Block> = Vec::new();
        for n in 1..=count {
            let parent = blocks.last().map_or(genesis.hash, |b| b.hash);
            let timestamp = genesis.header.timestamp + 60 * n;
            let block = sealed_child(&builder, parent, n, timestamp, 0);
            builder.add_block_for_sync(block.clone()).await.unwrap();
            blocks.push(block);
        }
        blocks
    }

    /// A chain holding a genesis block, and `count` blocks on it that it lacks.
    async fn chain_and_next_blocks(count: u64) -> (Blockchain, Vec<Block>) {
        let (chain, genesis) = chain_with_genesis(count).await;
        let blocks = blocks_on(&genesis, count).await;
        (chain, blocks)
    }

    /// Sync from a peer serving `pages`: the result, whether mining was paused at
    /// each request, whether it is still held after, and `eth_syncing`'s numbers at
    /// each request.
    async fn sync_from_recorded(
        chain: Blockchain,
        pages: Vec<Vec<Block>>,
        wait_secs: u64,
    ) -> (
        Result<usize, String>,
        Vec<bool>,
        bool,
        Vec<Option<(u64, u64)>>,
    ) {
        let chain = Arc::new(RwLock::new(chain));
        let mining = Arc::new(crate::mining::MiningManager::new(
            chain.clone(),
            crate::types::Address([9u8; 20]),
        ));
        let peer = ClaimingPeer {
            mining: mining.clone(),
            pages,
            wait: std::time::Duration::from_secs(wait_secs),
            paused: Default::default(),
            progress: Default::default(),
        };
        let result = sync::SyncClient::full_sync_impl(&peer, chain, Some(mining.clone()))
            .await
            .map_err(|e| e.to_string());
        let paused = peer.paused.lock().unwrap().clone();
        let progress = peer.progress.lock().unwrap().clone();
        (result, paused, mining.is_syncing(), progress)
    }

    async fn sync_from(
        chain: Blockchain,
        pages: Vec<Vec<Block>>,
        wait_secs: u64,
    ) -> (Result<usize, String>, Vec<bool>, bool) {
        let (result, paused, held, _) = sync_from_recorded(chain, pages, wait_secs).await;
        (result, paused, held)
    }

    /// A peer cannot stop this node mining by claiming a heavier chain: not by hanging
    /// up, which held mining for the retry each time, and not by sending a block this
    /// node has every minute, which kept a session, and the pause, open for good.
    #[tokio::test]
    async fn a_claim_of_more_work_does_not_pause_mining() {
        let (chain, _) = chain_and_next_blocks(0).await;
        let (result, paused, held) = sync_from(chain, vec![], 0).await;
        assert_eq!(result, Err("hung up".to_string()));
        assert_eq!((paused, held), (vec![false], false));

        let (mut chain, blocks) = chain_and_next_blocks(1).await;
        chain.add_block_for_sync(blocks[0].clone()).await.unwrap();
        tokio::time::pause();
        let (result, paused, held) = sync_from(chain, vec![blocks], 60).await;
        assert_eq!(result, Ok(0));
        assert!(paused.len() <= 4, "{} requests", paused.len());
        assert!(!held && !paused.contains(&true));
    }

    /// Mining does pause for a node that is behind, once the peer's blocks prove it,
    /// and resumes when the sync ends.
    #[tokio::test]
    async fn mining_pauses_for_a_sync_that_adds_blocks() {
        let (chain, blocks) = chain_and_next_blocks(24).await;
        let start = chain.latest_block_number();
        let pages = vec![blocks[..23].to_vec(), blocks[23..].to_vec(), vec![]];
        let (result, paused, held, progress) = sync_from_recorded(chain, pages, 0).await;
        assert_eq!(result, Ok(24));
        assert_eq!((paused, held), (vec![false, false, true], false));
        // While paused, eth_syncing reports the height the session started from and
        // the highest block downloaded; before and after, nothing.
        let highest = blocks.iter().map(|b| b.header.block_number).max().unwrap();
        assert!(highest > start);
        assert_eq!(progress, vec![None, None, Some((start, highest))]);
    }

    /// Blocks keep mining paused only while they keep coming: after 24 of them, one a
    /// minute, or a page that takes longer than the pause, does not.
    #[tokio::test]
    async fn a_trickle_of_blocks_does_not_keep_mining_paused() {
        let (chain, blocks) = chain_and_next_blocks(26).await;
        let pages = vec![
            blocks[..24].to_vec(),
            blocks[24..25].to_vec(),
            blocks[25..].to_vec(),
        ];
        tokio::time::pause();
        let (result, paused, held) = sync_from(chain, pages, 70).await;
        assert_eq!(result, Ok(26));
        assert_eq!(paused[..3], [false, true, false]);
        assert!(!held && !paused[3..].contains(&true));
    }

    /// Blocks on a branch lighter than this node's do not pause mining, however many.
    #[tokio::test]
    async fn a_lighter_branch_does_not_pause_mining() {
        let (mut chain, genesis) = chain_with_genesis(26).await;
        for block in blocks_on(&genesis, 26).await {
            chain.add_block_for_sync(block).await.unwrap();
        }
        let pages = vec![blocks_on(&genesis, 24).await, vec![]];
        let (result, paused, held) = sync_from(chain, pages, 0).await;
        assert_eq!(result, Ok(24));
        assert_eq!((paused, held), (vec![false, false], false));
    }

    /// N-2: when a block arrives, the orphans it unblocks are added, a chain of
    /// them in one call, and an orphan still missing a parent stays in the pool.
    /// N-6: an orphan the chain refuses once its parents are in has its hash
    /// forgotten as seen, and its sender is penalized.
    #[tokio::test]
    async fn orphans_resolve_in_chains_and_the_rest_wait() {
        let t0 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 10_000;
        let stream = StreamType::StreamA;
        let mut builder = Blockchain::new();
        let mut header = BlockHeader::new(
            vec![],
            0,
            stream,
            crate::pow::initial_difficulty(stream),
            1_000_000_000,
        );
        header.timestamp = t0;
        header.cumulative_work = builder
            .expected_cumulative_work(&[], stream, header.difficulty)
            .expect("no parents");
        let genesis = Block::new(header, vec![]);
        builder.add_block_unchecked(genesis.clone()).await.unwrap();
        let mut target = Blockchain::new();
        target.add_block_unchecked(genesis.clone()).await.unwrap();

        // genesis <- b1 <- b2 <- b3 <- x1 <- x2, and `bad`, a child of b1 that
        // commits the wrong work.
        let mut built = Vec::new();
        let mut parent = genesis.hash;
        for n in 1..=5u64 {
            let block = sealed_child(&builder, parent, n, t0 + 60 * n, 0);
            builder.add_block_for_sync(block.clone()).await.unwrap();
            parent = block.hash;
            built.push(block);
        }
        let [b1, b2, b3, _x1, x2] = <[Block; 5]>::try_from(built).unwrap();
        let bad = sealed_child(&builder, b1.hash, 2, t0 + 90, 1);

        let blockchain = RwLock::new(target);
        let pool = sync::OrphanPool::new(1000);
        let block_seen = RwLock::new(HashMap::new());
        let peer_scores = RwLock::new(PeerScores::default());
        let honest = SocketAddr::from(([10, 0, 0, 1], 9000));
        let liar = SocketAddr::from(([10, 0, 0, 2], 9000));

        // Orphans arrive children first; x1 never arrives.
        for (block, from) in [(&x2, honest), (&b3, honest), (&b2, honest), (&bad, liar)] {
            block_seen.write().await.insert(block.hash, Instant::now());
            let checked =
                Blockchain::check_block(block.clone(), &Default::default()).expect("valid alone");
            store_orphan(&pool, &block_seen, checked, from, 0).await;
        }
        assert_eq!(pool.orphan_count().await, 4);

        // Nothing is ready before b1.
        assert_eq!(
            resolve_orphans(&blockchain, &pool, &block_seen, &peer_scores).await,
            0
        );
        assert_eq!(pool.orphan_count().await, 4);

        let checked = Blockchain::check_block(b1.clone(), &Default::default()).unwrap();
        assert!(blockchain
            .write()
            .await
            .add_checked_block(checked)
            .await
            .unwrap());
        assert_eq!(
            resolve_orphans(&blockchain, &pool, &block_seen, &peer_scores).await,
            2
        );

        let bc = blockchain.read().await;
        assert!(bc.get_block_by_hash(&b2.hash).is_some());
        assert!(bc.get_block_by_hash(&b3.hash).is_some());
        assert!(bc.get_block_by_hash(&bad.hash).is_none());
        assert_eq!(pool.orphan_count().await, 1);
        assert!(pool.is_orphan(&x2.hash).await);

        assert!(!block_seen.read().await.contains_key(&bad.hash));
        assert!(block_seen.read().await.contains_key(&x2.hash));
        let scores = peer_scores.read().await;
        assert_eq!(scores[&liar].invalid_blocks, 1);
        assert!(!scores.contains_key(&honest));
    }

    /// Orphans pushed out of a full pool are forgotten as seen, so a relay of the
    /// same block is not dropped as a duplicate.
    #[tokio::test]
    async fn evicted_orphans_are_forgotten_as_seen() {
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        let pool = sync::OrphanPool::new(2);
        let block_seen = RwLock::new(HashMap::new());
        let from = SocketAddr::from(([10, 0, 0, 1], 9000));
        let blocks: Vec<Block> = (0..3)
            .map(|n| mined_block(&miner, StreamType::StreamA, n))
            .collect();
        for block in &blocks {
            block_seen.write().await.insert(block.hash, Instant::now());
            let checked = CheckedBlock::assume_checked(block.clone());
            store_orphan(&pool, &block_seen, checked, from, 0).await;
        }
        let seen = block_seen.read().await;
        assert!(!seen.contains_key(&blocks[0].hash));
        assert!(seen.contains_key(&blocks[1].hash) && seen.contains_key(&blocks[2].hash));
    }

    /// N-5: an orphan far ahead of the local tip is not stored and asks for no
    /// parents; the same block near the tip is.
    #[tokio::test]
    async fn orphans_far_from_the_tip_are_not_stored() {
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        let pool = sync::OrphanPool::new(1000);
        let block_seen = RwLock::new(HashMap::new());
        let from = SocketAddr::from(([10, 0, 0, 1], 9000));
        let block = mined_block(&miner, StreamType::StreamA, 2_000);
        let checked = CheckedBlock::assume_checked(block.clone());
        assert!(store_orphan(&pool, &block_seen, checked, from, 0)
            .await
            .is_empty());
        assert_eq!(pool.orphan_count().await, 0);

        let checked = CheckedBlock::assume_checked(block.clone());
        let parents = store_orphan(&pool, &block_seen, checked, from, 1_500).await;
        assert_eq!(parents, block.header.parent_hashes);
        assert!(pool.is_orphan(&block.hash).await);
    }

    /// Relayed blocks travel as compact blocks. Rebuilt, a block must keep its
    /// proof-of-work hash, the ID peers know it by, and its transaction order, and
    /// pass the same check as the full block. A header hash in place of the ID, or
    /// a reordering, fails the check and bans the relay. Here the first
    /// transaction comes from the mempool and the second is prefilled.
    #[tokio::test]
    async fn relayed_compact_block_keeps_its_proof_of_work_hash() {
        let miner = crate::pqc::PqAccount::new_ml_dsa_87();
        let block_seen = RwLock::new(HashMap::new());
        let peer_scores = RwLock::new(PeerScores::default());
        let from = SocketAddr::from(([10, 0, 0, 9], 9000));

        for (n, stream) in [StreamType::StreamA, StreamType::StreamB]
            .into_iter()
            .enumerate()
        {
            let block = mined_block(&miner, stream, n as u64);
            let first = block.transactions[0].clone();
            let mempool_hashes = HashSet::from([first.hash]);
            let message = NetworkMessage::NewCompactBlock {
                compact_block: sync::CompactBlock::from_block(&block, &mempool_hashes),
            };
            let NetworkMessage::NewCompactBlock { compact_block } =
                bincode::deserialize(&bincode::serialize(&message).unwrap()).unwrap()
            else {
                panic!("decoded another message");
            };
            assert_eq!(compact_block.block_hash(), block.hash, "{stream:?} ID");

            assert_eq!(compact_block.short_ids.len(), 1);

            let known = || HashMap::from([(compact_block.short_ids[0], first.clone())]);

            // Without the mempool transaction, nothing is rebuilt.
            assert!(compact_block.to_block(HashMap::new()).is_none());

            // A prefilled position past the end is malformed: nothing rebuilt.
            let mut bad = compact_block.clone();
            bad.prefilled_txs[0].0 = 5;
            assert!(bad.to_block(known()).is_none());

            let rebuilt = compact_block
                .to_block(known())
                .expect("every transaction is known");
            assert_eq!(rebuilt.hash, block.hash, "{stream:?} rebuilt hash");
            let order = |b: &Block| b.transactions.iter().map(|tx| tx.hash).collect::<Vec<_>>();
            assert_eq!(order(&rebuilt), order(&block), "{stream:?} order");
            assert!(
                check_peer_block_when_pool_free(&rebuilt, from, &block_seen, &peer_scores)
                    .await
                    .is_some(),
                "{stream:?} rebuilt block refused"
            );
        }
        assert!(peer_scores
            .read()
            .await
            .get(&from)
            .is_none_or(|s| s.banned_until.is_none()));
    }

    #[test]
    fn verify_budget_refills_over_time() {
        let mut limits = IpLimits::default();
        let start = limits.verify_budget_at;
        for _ in 0..VERIFY_BUDGET_MAX as usize {
            assert!(limits.spend_verify_budget(start));
        }
        assert!(!limits.spend_verify_budget(start));
        let later = start + std::time::Duration::from_secs_f64(2.0 / VERIFY_BUDGET_PER_SEC);
        assert!(limits.spend_verify_budget(later));
        assert!(limits.spend_verify_budget(later));
        assert!(!limits.spend_verify_budget(later));
    }

    /// One address can have only so many SQIsign checks run for its gossip: the
    /// budget holds 50 of them and refills about 10 a second.
    #[test]
    fn signature_budget_bounds_sqisign_checks() {
        let sqisign = crate::pqc::PqAccountType::SqiSign3.verification_gas()
            - crate::pqc::SIGNATURE_GAS_IN_BASE;
        let mut limits = IpLimits::default();
        let start = limits.signature_budget_at;
        for _ in 0..50 {
            assert!(limits.spend_signature_budget(sqisign, start));
        }
        assert!(!limits.spend_signature_budget(sqisign, start));
        assert!(limits.worth_keeping(start));
        let later = start + std::time::Duration::from_secs(1);
        for _ in 0..10 {
            assert!(limits.spend_signature_budget(sqisign, later));
        }
        assert!(!limits.spend_signature_budget(sqisign, later));
    }

    /// N-4: a ban outlasts the connection. Closing a connection drops its score,
    /// yet the same address is still refused, from its old port or a new one, and
    /// its messages are dropped. Another address is not affected.
    #[test]
    fn ban_outlasts_the_connection_and_its_port() {
        let mut scores = PeerScores::default();
        let first = SocketAddr::from(([10, 0, 0, 9], 9000));
        penalize_peer(&mut scores, &first, PenaltyReason::InvalidProofOfWork);
        assert!(is_peer_banned(&scores, &first));

        // What closing the connection does (`cleanup_peer_state_on_error`).
        scores.remove(&first);
        let new_port = SocketAddr::from(([10, 0, 0, 9], 9001));
        assert!(is_peer_banned(&scores, &first));
        assert!(is_peer_banned(&scores, &new_port));
        assert!(!check_peer_rate_limit(&mut scores, &new_port));

        let other = SocketAddr::from(([10, 0, 0, 10], 9000));
        assert!(!is_peer_banned(&scores, &other));
        assert!(check_peer_rate_limit(&mut scores, &other));
    }

    /// More gossiped transactions than `MAX_MESSAGES_PER_MINUTE` do not ban the
    /// peer relaying them: they take from their own budget, and past it they are
    /// dropped until it refills. Other messages still count toward the message
    /// limit and ban past it.
    #[test]
    fn gossiped_transactions_have_their_own_budget_and_no_ban() {
        let mut scores = PeerScores::default();
        let relay = SocketAddr::from(([10, 0, 0, 12], 9000));
        let now = Instant::now();
        let tx = NetworkMessage::NewTransaction {
            transaction: Transaction::new(
                crate::types::Address([1u8; 20]),
                crate::types::Address([2u8; 20]),
                1,
                1,
                0,
            ),
        };
        let burst = TX_GOSSIP_MAX as usize;
        assert!(burst as u64 > MAX_MESSAGES_PER_MINUTE);
        for _ in 0..burst {
            assert!(admit_message(&mut scores, &relay, &tx, now));
        }
        assert!(!admit_message(&mut scores, &relay, &tx, now));
        assert!(!is_peer_banned(&scores, &relay));
        let later = now + std::time::Duration::from_secs(1);
        assert!(admit_message(&mut scores, &relay, &tx, later));

        let ping = NetworkMessage::Ping { nonce: 1 };
        for _ in 0..MAX_MESSAGES_PER_MINUTE {
            assert!(admit_message(&mut scores, &relay, &ping, later));
        }
        assert!(!admit_message(&mut scores, &relay, &ping, later));
        assert!(is_peer_banned(&scores, &relay));
        assert!(!admit_message(&mut scores, &relay, &tx, later));
    }

    /// N-4: the offense count belongs to the address, so a repeat offender on a
    /// new port gets the next, longer ban instead of a first one.
    #[test]
    fn repeat_offender_on_a_new_port_gets_a_longer_ban() {
        let mut scores = PeerScores::default();
        let first = SocketAddr::from(([10, 0, 0, 11], 9000));
        penalize_peer(&mut scores, &first, PenaltyReason::InvalidProofOfWork);
        scores.remove(&first);

        let second = SocketAddr::from(([10, 0, 0, 11], 9001));
        let before = Instant::now();
        penalize_peer(&mut scores, &second, PenaltyReason::InvalidProofOfWork);
        let score = &scores[&second];
        assert_eq!(score.offense_count, 2);
        assert!(score.banned_until.unwrap() >= before + ban_duration_for_offense(2));
    }

    /// N-4: connections from one address share its Stream B budget, so opening
    /// more of them buys no more hashing.
    #[test]
    fn connections_from_one_address_share_the_verify_budget() {
        let mut scores = PeerScores::default();
        let now = Instant::now();
        let first = SocketAddr::from(([10, 0, 0, 12], 9000));
        for _ in 0..VERIFY_BUDGET_MAX as usize {
            assert!(scores.spend_verify_budget(&first, now));
        }
        for port in 9001..9010 {
            let next = SocketAddr::from(([10, 0, 0, 12], port));
            assert!(!scores.spend_verify_budget(&next, now));
        }
    }

    /// Per-address limits are dropped once there is nothing to remember: no ban,
    /// no recent ban, and a full budget.
    #[test]
    fn ip_limits_are_forgotten_when_nothing_is_left() {
        let mut scores = PeerScores::default();
        let now = Instant::now();
        let banned = SocketAddr::from(([10, 0, 0, 13], 9000));
        let spender = SocketAddr::from(([10, 0, 0, 14], 9000));
        scores.ban(&banned, "test".to_string(), now);
        assert!(scores.spend_verify_budget(&spender, now));

        scores.prune_ips(now);
        assert_eq!(scores.by_ip.len(), 2);

        // The budget is full again after a second; the offense count is kept for
        // `OFFENSE_MEMORY` after the ban ends.
        let refilled = now + std::time::Duration::from_secs(2);
        scores.prune_ips(refilled);
        assert!(scores.by_ip.contains_key(&banned.ip()));
        assert!(!scores.by_ip.contains_key(&spender.ip()));

        let forgotten = now + ban_duration_for_offense(1) + OFFENSE_MEMORY;
        scores.prune_ips(forgotten);
        assert!(scores.by_ip.is_empty());
    }

    /// D-3: per-IP limits key IPv4 as is, IPv4-mapped IPv6 as IPv4, and other
    /// IPv6 by its /64.
    #[test]
    fn peer_ip_key_groups_ipv6_by_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(peer_ip_key(ip("10.0.0.1")), ip("10.0.0.1"));
        assert_ne!(peer_ip_key(ip("10.0.0.1")), peer_ip_key(ip("10.0.0.2")));
        assert_eq!(peer_ip_key(ip("::ffff:10.0.0.1")), ip("10.0.0.1"));
        assert_eq!(
            peer_ip_key(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            ip("2001:db8:1:2::")
        );
        assert_eq!(
            peer_ip_key(ip("2001:db8:1:2::1")),
            peer_ip_key(ip("2001:db8:1:2:ffff::9"))
        );
        assert_ne!(
            peer_ip_key(ip("2001:db8:1:2::1")),
            peer_ip_key(ip("2001:db8:1:3::1"))
        );
    }

    /// D-3: an IPv6 peer cannot escape a ban or refill its budget by moving to
    /// another address in its /64. A peer in the next /64 is unaffected.
    #[test]
    fn addresses_in_one_ipv6_64_share_bans_and_budgets() {
        let mut scores = PeerScores::default();
        let now = Instant::now();
        let at = |s: &str| SocketAddr::new(s.parse().unwrap(), 9000);

        scores.ban(&at("2001:db8:1:2::1"), "test".to_string(), now);
        assert!(scores.is_banned(&at("2001:db8:1:2::abcd")));
        assert!(!scores.is_banned(&at("2001:db8:1:3::1")));

        for _ in 0..VERIFY_BUDGET_MAX as usize {
            assert!(scores.spend_verify_budget(&at("2001:db8:5:6::1"), now));
        }
        assert!(!scores.spend_verify_budget(&at("2001:db8:5:6::2"), now));
        assert!(scores.spend_verify_budget(&at("2001:db8:5:7::1"), now));
    }
}
