//! Peer scores, rate limits, penalties and bans.

use super::*;

/// QUIC close code for a dialled peer that proved a node ID other than its pin.
pub(super) const PIN_MISMATCH_CLOSE: u32 = 5;

/// Calculate Jaccard similarity between two peer address sets.
/// Returns a value between 0.0 (disjoint sets) and 1.0 (identical sets).
/// Used for Sybil detection: high similarity between peers from different subnets
/// suggests a single operator puppeting multiple nodes.
pub(super) fn jaccard_similarity(a: &HashSet<SocketAddr>, b: &HashSet<SocketAddr>) -> f64 {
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

/// Fewest addresses that say anything about who runs them. In a small network honest
/// peers know one or two, often the same ones.
pub(super) const MIN_SYBIL_SAMPLE: usize = 3;

/// The /16 subnet that holds more than half of a peer list, and how many addresses it
/// holds. None for fewer than `MIN_SYBIL_SAMPLE` of them.
pub(super) fn crowded_subnet(peers: &[SocketAddr]) -> Option<([u8; 2], usize)> {
    let mut counts: HashMap<[u8; 2], usize> = HashMap::new();
    for prefix in peers.iter().filter_map(subnet_prefix_16) {
        *counts.entry(prefix).or_default() += 1;
    }
    let most = counts.into_iter().max_by_key(|&(_, count)| count)?;
    (most.1 >= MIN_SYBIL_SAMPLE && most.1 > peers.len() / 2).then_some(most)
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
    pub(super) by_addr: HashMap<SocketAddr, PeerScore>,
    pub(super) by_ip: HashMap<IpAddr, IpLimits>,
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
pub(super) struct IpLimits {
    pub(super) banned_until: Option<Instant>,
    /// Bans so far, which set the length of the next (`ban_duration_for_offense`)
    pub(super) offense_count: u32,
    /// Stream B pre-checks the address may still cause (H-2), and when it was
    /// last refilled
    pub(super) verify_budget: f64,
    pub(super) verify_budget_at: Instant,
    /// Gas of costly signature checks (`blockchain::signature_surcharge`) the
    /// address's gossiped transactions may still cause, and when it was last refilled
    pub(super) signature_budget: f64,
    pub(super) signature_budget_at: Instant,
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
    pub(super) fn budget_at(&self, now: Instant) -> f64 {
        let refill = now
            .saturating_duration_since(self.verify_budget_at)
            .as_secs_f64()
            * VERIFY_BUDGET_PER_SEC;
        (self.verify_budget + refill).min(VERIFY_BUDGET_MAX)
    }

    /// Spend one Stream B pre-check from the budget. False if it is empty.
    pub(super) fn spend_verify_budget(&mut self, now: Instant) -> bool {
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
    pub(super) fn signature_budget_at(&self, now: Instant) -> f64 {
        let refill = now
            .saturating_duration_since(self.signature_budget_at)
            .as_secs_f64()
            * SIGNATURE_BUDGET_GAS_PER_SEC;
        (self.signature_budget + refill).min(SIGNATURE_BUDGET_MAX_GAS)
    }

    /// Spend `gas` of signature checks from the budget. False if it does not hold
    /// that much.
    pub(super) fn spend_signature_budget(&mut self, gas: u64, now: Instant) -> bool {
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
    pub(super) fn worth_keeping(&self, now: Instant) -> bool {
        self.banned_until
            .is_some_and(|until| now < until + OFFENSE_MEMORY)
            || self.budget_at(now) < VERIFY_BUDGET_MAX
            || self.signature_budget_at(now) < SIGNATURE_BUDGET_MAX_GAS
    }
}

impl PeerScores {
    /// Whether the connection or its IP address is banned.
    pub(super) fn is_banned(&self, addr: &SocketAddr) -> bool {
        let now = Instant::now();
        self.by_ip
            .get(&peer_ip_key(addr.ip()))
            .is_some_and(|limits| limits.banned_until.is_some_and(|until| until > now))
            || self.by_addr.get(addr).is_some_and(PeerScore::is_banned)
    }

    /// Ban the connection and its IP address, for longer with each offense of the
    /// address. Returns the ban's length and the offense number.
    pub(super) fn ban(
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
    pub(super) fn spend_verify_budget(&mut self, addr: &SocketAddr, now: Instant) -> bool {
        self.by_ip
            .entry(peer_ip_key(addr.ip()))
            .or_default()
            .spend_verify_budget(now)
    }

    /// Spend `gas` of signature checks from the budget of the peer's IP address.
    /// False if it does not hold that much.
    pub(super) fn spend_signature_budget(
        &mut self,
        addr: &SocketAddr,
        gas: u64,
        now: Instant,
    ) -> bool {
        self.by_ip
            .entry(peer_ip_key(addr.ip()))
            .or_default()
            .spend_signature_budget(gas, now)
    }

    /// Forget IP addresses with nothing left to remember.
    pub(super) fn prune_ips(&mut self, now: Instant) {
        self.by_ip.retain(|_, limits| limits.worth_keeping(now));
    }
}

// Rate limiting and reputation constants
pub(super) const MAX_MESSAGES_PER_MINUTE: u64 = 3000; // ~50 messages/sec per peer (increased for sync)

/// Gossiped transactions one peer may send at once, and how many it regains per
/// second. They do not count toward `MAX_MESSAGES_PER_MINUTE`: each travels as its
/// own message, so a node relaying more than about 50 a second got banned by its
/// peer. 300 a second is about twice what blocks can carry (a 4 MiB block holds
/// about 566 ML-DSA-87 transfers, at about 0.23 blocks a second). One over the
/// budget is dropped, without a ban: the sender still holds it in its own pool.
pub(super) const TX_GOSSIP_MAX: f64 = 6_000.0;

pub(super) const TX_GOSSIP_PER_SEC: f64 = 300.0;

pub(super) const MAX_INVALID_MESSAGES: u32 = 5; // ban after 5 invalid messages

pub(super) const MAX_INVALID_BLOCKS: u64 = 3; // ban after 3 invalid blocks

/// Stream B blocks a peer may have pre-checked at once, and how many it regains per
/// second (H-2). Recomputing a Stream B (Argon2d) hash takes about 30 ms on one core
/// of a testnet node (`docs/STREAM_B_ARGON2D.md`); the whole network
/// makes one Stream B block every 5 s, so an honest peer stays far below this.
pub(super) const VERIFY_BUDGET_MAX: f64 = 64.0;

pub(super) const VERIFY_BUDGET_PER_SEC: f64 = 1.0;

/// Signature checks above the base (`blockchain::signature_surcharge`, in gas) the
/// transactions gossiped from one IP address may cost before admission, and how much
/// that regains per second. Gas is priced at 60 per microsecond of verification, so
/// the refill is about 0.13 s of one core per second: ten SQIsign checks, or about
/// 150 SLH-DSA ones. ML-DSA-65 transactions have no surcharge and spend nothing;
/// ML-DSA-87 ones spend their small surcharge.
pub(super) const SIGNATURE_BUDGET_MAX_GAS: f64 = 40_000_000.0;

pub(super) const SIGNATURE_BUDGET_GAS_PER_SEC: f64 = 8_000_000.0;

/// How long an IP address's offense count is kept after its last ban ends, so a
/// repeat offender gets a longer ban (`ban_duration_for_offense`).
pub(super) const OFFENSE_MEMORY: std::time::Duration = std::time::Duration::from_secs(86_400);

pub(super) const MAX_INVALID_TXS: u64 = 50; // ban after 50 invalid txs

pub(super) const RATE_WINDOW_SECS: u64 = 60; // 1-minute rate window

pub(super) const PONG_RATE_LIMIT_SECS: u64 = 1; // minimum seconds between pongs

pub(super) const LATENCY_MIN_MS: u64 = 1; // minimum valid latency (1ms)

pub(super) const LATENCY_MAX_MS: u64 = 10_000; // maximum valid latency (10s)

/// Calculate ban duration based on number of offenses (exponential backoff)
pub(super) fn ban_duration_for_offense(offense_count: u32) -> std::time::Duration {
    match offense_count {
        0 | 1 => std::time::Duration::from_secs(600), // 10 minutes
        2 => std::time::Duration::from_secs(3600),    // 1 hour
        3 => std::time::Duration::from_secs(21600),   // 6 hours
        _ => std::time::Duration::from_secs(86400),   // 24 hours (cap)
    }
}

/// Format duration in human-readable form
pub(super) fn format_duration(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    if secs >= 3600 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{}s", secs)
    }
}

pub(super) const PARTITION_PEER_DIVERGENCE_BLOCKS: u64 = 10; // Peers 10+ blocks ahead = likely partitioned

// Freshness scoring constants
pub(super) const STALE_BLOCK_THRESHOLD: u64 = 100; // Blocks behind tip to consider "stale"

pub(super) const STALE_PENALTY_SCORE: f64 = 0.5; // Reputation penalty per stale block

pub(super) const FRESHNESS_MIN_SAMPLE_SIZE: u32 = 10; // Minimum blocks before applying freshness penalty

pub(super) const NOVELTY_MIN_SAMPLE_SIZE: u32 = 10; // Minimum blocks before applying novelty adjustment

impl PeerScore {
    /// Composite score for ordering (higher = better). Evict lowest first.
    pub(super) fn eviction_score(&self) -> i64 {
        let success = self.success_count as i64;
        let failure = self.failure_count as i64 * 2;
        success.saturating_sub(failure)
    }

    /// Calculate reputation score (higher is better, 0-100 scale).
    /// Penalizes invalid blocks heavily. New peers start at neutral (50).
    pub(super) fn reputation(&self) -> f64 {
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
    #[cfg(test)]
    pub(super) fn freshness_ratio(&self) -> f64 {
        let total = self.stale_blocks.saturating_add(self.fresh_blocks);
        if total == 0 {
            0.5 // neutral
        } else {
            self.fresh_blocks as f64 / total as f64
        }
    }

    /// Calculate novelty ratio (novel / total) for logging/monitoring
    pub(super) fn novelty_ratio(&self) -> f64 {
        let total = self.novel_blocks.saturating_add(self.duplicate_blocks);
        if total == 0 {
            0.5 // neutral
        } else {
            self.novel_blocks as f64 / total as f64
        }
    }

    /// Check if peer has concerning stale block ratio (>50%)
    #[cfg(test)]
    pub(super) fn has_high_stale_ratio(&self) -> bool {
        let total = self.stale_blocks.saturating_add(self.fresh_blocks);
        if total < FRESHNESS_MIN_SAMPLE_SIZE {
            return false; // Not enough data
        }
        let stale_ratio = self.stale_blocks as f64 / total as f64;
        stale_ratio > 0.5
    }

    /// Check if peer has low novelty ratio (<10%)
    #[cfg(test)]
    pub(super) fn has_low_novelty_ratio(&self) -> bool {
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
    pub(super) fn bandwidth_efficiency(&self) -> f64 {
        let novelty_ratio = self.novelty_ratio();
        let bytes_sent = self.bytes_sent.max(1); // Avoid division by zero
        (novelty_ratio * self.bytes_received as f64) / bytes_sent as f64
    }

    /// Check if bandwidth counters need reset (every 10 minutes)
    pub(super) fn should_reset_bandwidth(&self) -> bool {
        self.last_bandwidth_reset.elapsed().as_secs() >= 600 // 10 minutes
    }

    /// Reset bandwidth counters
    pub(super) fn reset_bandwidth_counters(&mut self) {
        self.bytes_sent = 0;
        self.bytes_received = 0;
        self.last_bandwidth_reset = Instant::now();
    }

    /// Check if peer is currently banned
    pub(super) fn is_banned(&self) -> bool {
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
pub(super) async fn evict_lowest_peer(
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
    // An evicted peer stays in the saved peer list, so a restart may dial it again.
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
pub(super) fn check_peer_rate_limit(peer_scores: &mut PeerScores, addr: &SocketAddr) -> bool {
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
pub(super) fn admit_message(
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
pub(super) fn take_gossiped_transaction(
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
pub(super) fn block_penalty(error: &crate::error::BlockValidationError) -> PenaltyReason {
    use crate::error::BlockValidationError as E;
    match error {
        E::InvalidBlockHash { .. }
        | E::InsufficientProofOfWork { .. }
        | E::UnexpectedDifficulty { .. } => PenaltyReason::InvalidProofOfWork,
        _ => PenaltyReason::InvalidBlock,
    }
}

/// Count a block the chain refused against the peer that sent it, unless it is only
/// ahead of this node's clock: the slow clock may be this node's.
pub(super) fn penalize_refused_block(
    peer_scores: &mut PeerScores,
    addr: &SocketAddr,
    error: &crate::error::BlockchainError,
) {
    if !matches!(error, crate::error::BlockchainError::AheadOfClock(_)) {
        penalize_peer(peer_scores, addr, PenaltyReason::InvalidBlock);
    }
}

/// Whether a block was refused because its sender runs other consensus rules. An
/// outdated node sends such blocks in good faith, so the sender is disconnected and
/// not banned: a ban is by IP address and would outlast its update.
pub(super) fn is_wrong_rules(error: &crate::error::BlockValidationError) -> bool {
    matches!(
        error,
        crate::error::BlockValidationError::WrongRulesVersion { .. }
    )
}

/// Check if a peer is currently banned (for use before accepting connections)
pub(super) fn is_peer_banned(peer_scores: &PeerScores, addr: &SocketAddr) -> bool {
    peer_scores.is_banned(addr)
}

/// Reason for penalizing a peer
#[derive(Debug, Clone, Copy)]
pub(super) enum PenaltyReason {
    InvalidBlock,
    /// A hash that is not the block's, or that misses its difficulty or the floor.
    /// An honest relay never sends one, so it counts as `MAX_INVALID_BLOCKS` (H-2).
    InvalidProofOfWork,
    InvalidTransaction,
    InvalidMessage,
    MalformedMessage,
}

impl PenaltyReason {
    pub(super) fn as_str(&self) -> &'static str {
        match self {
            PenaltyReason::InvalidBlock => "invalid_block",
            PenaltyReason::InvalidProofOfWork => "invalid_proof_of_work",
            PenaltyReason::InvalidTransaction => "invalid_transaction",
            PenaltyReason::InvalidMessage => "invalid_message",
            PenaltyReason::MalformedMessage => "malformed_message",
        }
    }
}

/// Penalize a peer for sending invalid data. May result in temporary ban.
pub(super) fn penalize_peer(
    peer_scores: &mut PeerScores,
    addr: &SocketAddr,
    reason: PenaltyReason,
) {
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
                format!("{} invalid messages", score.invalid_messages),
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
                format!("{} invalid blocks", score.invalid_blocks),
                score.invalid_blocks >= MAX_INVALID_BLOCKS,
            )
        }
        PenaltyReason::InvalidTransaction => {
            score.invalid_txs += 1;
            (
                format!("{} invalid transactions", score.invalid_txs),
                score.invalid_txs >= MAX_INVALID_TXS,
            )
        }
    };
    if ban {
        let (ban_duration, offense) = peer_scores.ban(addr, detail.clone(), now);
        warn!(
            "Banned peer {} for {} (offense #{}): {} ({})",
            addr,
            format_duration(ban_duration),
            offense,
            reason_str,
            detail
        );
    } else {
        warn!("Peer {} penalized for: {} ({})", addr, reason_str, detail);
    }
}
