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
mod read_buffer_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod peer_block_check_tests;
