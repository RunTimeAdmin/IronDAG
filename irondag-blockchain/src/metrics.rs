//! Metrics collection for production monitoring
//!
//! Provides Prometheus metrics for monitoring blockchain operations,
//! including blocks, transactions, network, mining, and RPC metrics.

use prometheus::{
    Counter, CounterVec, Encoder, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, Opts,
    Registry, TextEncoder,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::Mutex;

/// Why a block from a peer was refused, for the adversarial testnet counters
/// (roadmap 4.3, `docs/testnet/ADVERSARIAL.md`). A small fixed set, so the metric
/// label stays bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockRefusal {
    /// Stream A block whose proof of work or difficulty is wrong.
    PowStreamA,
    /// Stream B block whose proof of work or difficulty is wrong.
    PowStreamB,
    /// Stream B block dropped unchecked: the sender's verification budget was
    /// spent or the Stream B pool was full.
    StreamBUnchecked,
    Signature,
    Parents,
    Timestamp,
    Size,
    /// A header commitment that doesn't match: transaction root, block hash,
    /// cumulative work or state root.
    Commitment,
    /// Following the block would undo more than the reorg limit.
    ReorgTooDeep,
    Other,
}

impl BlockRefusal {
    pub const ALL: [BlockRefusal; 10] = [
        BlockRefusal::PowStreamA,
        BlockRefusal::PowStreamB,
        BlockRefusal::StreamBUnchecked,
        BlockRefusal::Signature,
        BlockRefusal::Parents,
        BlockRefusal::Timestamp,
        BlockRefusal::Size,
        BlockRefusal::Commitment,
        BlockRefusal::ReorgTooDeep,
        BlockRefusal::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            BlockRefusal::PowStreamA => "pow_stream_a",
            BlockRefusal::PowStreamB => "pow_stream_b",
            BlockRefusal::StreamBUnchecked => "stream_b_unchecked",
            BlockRefusal::Signature => "signature",
            BlockRefusal::Parents => "parents",
            BlockRefusal::Timestamp => "timestamp",
            BlockRefusal::Size => "size",
            BlockRefusal::Commitment => "commitment",
            BlockRefusal::ReorgTooDeep => "reorg_too_deep",
            BlockRefusal::Other => "other",
        }
    }

    fn index(self) -> usize {
        BlockRefusal::ALL
            .iter()
            .position(|r| *r == self)
            .unwrap_or(BlockRefusal::ALL.len() - 1)
    }

    /// The reason for a block that failed `Blockchain::check_block` or
    /// `validate_peer_block`.
    pub fn from_validation(
        error: &crate::error::BlockValidationError,
        stream: crate::types::StreamType,
    ) -> Self {
        use crate::error::BlockValidationError as E;
        match error {
            E::InsufficientProofOfWork { .. } | E::UnexpectedDifficulty { .. } => Self::pow(stream),
            // The declared hash isn't the block's Blake3 or Argon2d hash.
            E::InvalidBlockHash { .. } => Self::pow(stream),
            E::InvalidMinerSignature(_) => BlockRefusal::Signature,
            E::NoParents | E::TooManyParentHashes { .. } | E::UnknownParent(_) => {
                BlockRefusal::Parents
            }
            E::TimestampTooFarInFuture { .. }
            | E::TimestampTooOld { .. }
            | E::TimestampBeforeMedianTimePast { .. } => BlockRefusal::Timestamp,
            E::MaxTransactionsExceeded { .. } | E::BlockSizeExceeded { .. } => BlockRefusal::Size,
            E::InvalidTxRoot { .. } | E::InvalidTransactionHash { .. } => BlockRefusal::Commitment,
            _ => BlockRefusal::Other,
        }
    }

    /// The reason for a peer block the chain refused after validation.
    pub fn from_chain_error(error: &crate::error::BlockchainError) -> Self {
        use crate::error::BlockchainError as E;
        match error {
            E::UnexpectedCumulativeWork { .. } | E::UnexpectedStateRoot { .. } => {
                BlockRefusal::Commitment
            }
            E::ReorgRefused(_) => BlockRefusal::ReorgTooDeep,
            _ => BlockRefusal::Other,
        }
    }

    fn pow(stream: crate::types::StreamType) -> Self {
        match stream {
            crate::types::StreamType::StreamB => BlockRefusal::PowStreamB,
            _ => BlockRefusal::PowStreamA,
        }
    }
}

/// Running totals of what peers did to this node: refused blocks, orphans and
/// reorgs. Kept in atomics where they happen and read at scrape time, because the
/// network and chain code hold no metrics handle. Totals start at zero when the
/// node starts.
pub struct PeerBlockCounters {
    refused: [AtomicU64; BlockRefusal::ALL.len()],
    orphans_stored: AtomicU64,
    orphans_evicted: AtomicU64,
    reorgs: AtomicU64,
    reorg_blocks_undone: AtomicU64,
    reorg_depth_max: AtomicU64,
}

/// The node's peer block counters.
pub static PEER_BLOCK_COUNTERS: PeerBlockCounters = PeerBlockCounters::new();

impl PeerBlockCounters {
    pub const fn new() -> Self {
        PeerBlockCounters {
            refused: [const { AtomicU64::new(0) }; BlockRefusal::ALL.len()],
            orphans_stored: AtomicU64::new(0),
            orphans_evicted: AtomicU64::new(0),
            reorgs: AtomicU64::new(0),
            reorg_blocks_undone: AtomicU64::new(0),
            reorg_depth_max: AtomicU64::new(0),
        }
    }

    pub fn refused(&self, reason: BlockRefusal) {
        self.refused[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// An orphan was stored, pushing `evicted` older ones out of the pool.
    pub fn orphan_stored(&self, evicted: usize) {
        self.orphans_stored.fetch_add(1, Ordering::Relaxed);
        self.orphans_evicted
            .fetch_add(evicted as u64, Ordering::Relaxed);
    }

    /// The best tip moved to another branch, undoing `depth` blocks.
    pub fn reorg(&self, depth: usize) {
        self.reorgs.fetch_add(1, Ordering::Relaxed);
        self.reorg_blocks_undone
            .fetch_add(depth as u64, Ordering::Relaxed);
        self.reorg_depth_max
            .fetch_max(depth as u64, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> PeerBlockSnapshot {
        PeerBlockSnapshot {
            blocks_refused: BlockRefusal::ALL
                .iter()
                .map(|r| {
                    (
                        r.label().to_string(),
                        self.refused[r.index()].load(Ordering::Relaxed),
                    )
                })
                .collect(),
            orphans_stored: self.orphans_stored.load(Ordering::Relaxed),
            orphans_evicted: self.orphans_evicted.load(Ordering::Relaxed),
            reorgs: self.reorgs.load(Ordering::Relaxed),
            reorg_blocks_undone: self.reorg_blocks_undone.load(Ordering::Relaxed),
            reorg_depth_max: self.reorg_depth_max.load(Ordering::Relaxed),
        }
    }
}

impl Default for PeerBlockCounters {
    fn default() -> Self {
        Self::new()
    }
}

/// When this node started, in Unix seconds: the start of every running total in
/// `PeerBlockCounters`. Fixed by the first call, which `create_metrics` makes at
/// startup.
pub fn node_started_at() -> u64 {
    static STARTED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *STARTED.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    })
}

/// A copy of `PeerBlockCounters`, for `/metrics` and `irondag_getNetworkHealth`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PeerBlockSnapshot {
    /// Refused peer blocks by reason, every reason present.
    pub blocks_refused: std::collections::BTreeMap<String, u64>,
    pub orphans_stored: u64,
    pub orphans_evicted: u64,
    pub reorgs: u64,
    pub reorg_blocks_undone: u64,
    pub reorg_depth_max: u64,
}

/// Metrics collector for the blockchain
pub struct Metrics {
    // Block metrics
    pub blocks_mined: Counter,
    pub blocks_received: Counter,
    pub block_size: Histogram,

    // Transaction metrics
    pub transactions_processed: Counter,
    pub transaction_pool_size: Gauge,
    pub transactions_per_second: Gauge,

    // Network metrics
    pub peers_connected: Gauge,
    pub peers_banned: Gauge,
    pub peer_latency_ms: GaugeVec,
    pub messages_sent: Counter,
    pub messages_received: Counter,

    // Mining metrics
    pub blocks_mined_stream_a: Counter,
    pub blocks_mined_stream_b: Counter,
    pub blocks_mined_stream_c: Counter,
    pub mining_rewards: Counter,
    pub mining_duration_ms: HistogramVec,

    // Stream B hash pool
    pub stream_b_pool_workers: Gauge,
    pub stream_b_pool_queued: Gauge,
    pub stream_b_pool_jobs: Counter,
    pub stream_b_pool_wait_seconds: Counter,
    pub stream_b_pool_dropped: Counter,

    // Mempool metrics (per-stream)
    pub mempool_size_total: Gauge,
    pub mempool_size_stream_a: Gauge,
    pub mempool_size_stream_b: Gauge,
    pub mempool_size_stream_c: Gauge,

    // Block validation metrics
    pub block_height: Gauge,
    pub block_validation_duration_ms: Histogram,

    // Fee metrics
    pub total_fees_burned: Counter,
    pub total_fees_collected: Counter,

    // RPC metrics
    pub rpc_requests_total: CounterVec,
    pub rpc_request_duration: HistogramVec,
    pub rpc_errors_total: CounterVec,
    pub rpc_active_requests: Gauge,

    // Adversarial testnet counters (roadmap 4.3); see `PeerBlockCounters`.
    pub blocks_refused: CounterVec,
    pub orphans_stored: Counter,
    pub orphans_evicted: Counter,
    pub orphan_pool_blocks: Gauge,
    pub orphan_pool_bytes: Gauge,
    pub reorgs: Counter,
    pub reorg_blocks_undone: Counter,
    pub reorg_depth_max: Gauge,
    pub dag_blue_blocks: Gauge,
    pub dag_red_blocks: Gauge,

    // Registry
    registry: Registry,
}

impl Metrics {
    /// Create a new metrics collector
    pub fn new() -> Result<Self, prometheus::Error> {
        let registry = Registry::new();

        // Block metrics
        let blocks_mined = Counter::with_opts(
            Opts::new("irondag_blocks_mined_total", "Total number of blocks mined")
                .namespace("irondag"),
        )?;

        let blocks_received = Counter::with_opts(
            Opts::new(
                "irondag_blocks_received_total",
                "Total number of blocks received from network",
            )
            .namespace("irondag"),
        )?;

        let block_size = Histogram::with_opts(
            HistogramOpts::new("irondag_block_size_bytes", "Block size in bytes")
                .namespace("irondag")
                .buckets(vec![1024.0, 10240.0, 102400.0, 1024000.0, 10240000.0]),
        )?;

        // Transaction metrics
        let transactions_processed = Counter::with_opts(
            Opts::new(
                "irondag_transactions_processed_total",
                "Total number of transactions processed",
            )
            .namespace("irondag"),
        )?;

        let transaction_pool_size = Gauge::with_opts(
            Opts::new(
                "irondag_transaction_pool_size",
                "Current transaction pool size",
            )
            .namespace("irondag"),
        )?;

        let transactions_per_second = Gauge::with_opts(
            Opts::new(
                "irondag_transactions_per_second",
                "Current transactions per second",
            )
            .namespace("irondag"),
        )?;

        // Network metrics
        let peers_connected = Gauge::with_opts(
            Opts::new("irondag_peers_connected", "Number of connected peers").namespace("irondag"),
        )?;

        let peers_banned = Gauge::with_opts(
            Opts::new("irondag_peers_banned", "Number of currently banned peers")
                .namespace("irondag"),
        )?;

        let peer_latency_ms = GaugeVec::new(
            Opts::new("irondag_peer_latency_ms", "Latency to peer in milliseconds")
                .namespace("irondag"),
            &["peer"],
        )?;

        let messages_sent = Counter::with_opts(
            Opts::new(
                "irondag_messages_sent_total",
                "Total number of messages sent",
            )
            .namespace("irondag"),
        )?;

        let messages_received = Counter::with_opts(
            Opts::new(
                "irondag_messages_received_total",
                "Total number of messages received",
            )
            .namespace("irondag"),
        )?;

        // Mining metrics
        let blocks_mined_stream_a = Counter::with_opts(
            Opts::new(
                "irondag_blocks_mined_stream_a_total",
                "Total blocks mined in Stream A",
            )
            .namespace("irondag"),
        )?;

        let blocks_mined_stream_b = Counter::with_opts(
            Opts::new(
                "irondag_blocks_mined_stream_b_total",
                "Total blocks mined in Stream B",
            )
            .namespace("irondag"),
        )?;

        let blocks_mined_stream_c = Counter::with_opts(
            Opts::new(
                "irondag_blocks_mined_stream_c_total",
                "Total blocks mined in Stream C",
            )
            .namespace("irondag"),
        )?;

        let mining_rewards = Counter::with_opts(
            Opts::new(
                "irondag_mining_rewards_total",
                "Total mining rewards earned (in smallest unit)",
            )
            .namespace("irondag"),
        )?;

        let mining_duration_ms = HistogramVec::new(
            HistogramOpts::new(
                "irondag_mining_duration_ms",
                "Block mining duration in milliseconds",
            )
            .namespace("irondag")
            .buckets(vec![
                10.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0,
            ]),
            &["stream"],
        )?;

        // Stream B hash pool
        let stream_b_pool_workers = Gauge::with_opts(
            Opts::new(
                "irondag_stream_b_pool_workers",
                "Stream B hash pool workers, one hashing buffer each",
            )
            .namespace("irondag"),
        )?;
        let stream_b_pool_queued = Gauge::with_opts(
            Opts::new(
                "irondag_stream_b_pool_queued",
                "Stream B hashes queued or running",
            )
            .namespace("irondag"),
        )?;
        let stream_b_pool_jobs = Counter::with_opts(
            Opts::new(
                "irondag_stream_b_pool_jobs_total",
                "Stream B hashes run by the pool",
            )
            .namespace("irondag"),
        )?;
        let stream_b_pool_wait_seconds = Counter::with_opts(
            Opts::new(
                "irondag_stream_b_pool_wait_seconds_total",
                "Total time Stream B hashes waited for a pool worker",
            )
            .namespace("irondag"),
        )?;
        let stream_b_pool_dropped = Counter::with_opts(
            Opts::new(
                "irondag_stream_b_pool_dropped_total",
                "Peer Stream B blocks dropped because the pool was full",
            )
            .namespace("irondag"),
        )?;

        // Mempool metrics (per-stream)
        let mempool_size_total = Gauge::with_opts(
            Opts::new(
                "irondag_mempool_size_total",
                "Total transactions in mempool across all streams",
            )
            .namespace("irondag"),
        )?;

        let mempool_size_stream_a = Gauge::with_opts(
            Opts::new(
                "irondag_mempool_size_stream_a",
                "Transactions in Stream A mempool",
            )
            .namespace("irondag"),
        )?;

        let mempool_size_stream_b = Gauge::with_opts(
            Opts::new(
                "irondag_mempool_size_stream_b",
                "Transactions in Stream B mempool",
            )
            .namespace("irondag"),
        )?;

        let mempool_size_stream_c = Gauge::with_opts(
            Opts::new(
                "irondag_mempool_size_stream_c",
                "Transactions in Stream C mempool",
            )
            .namespace("irondag"),
        )?;

        // Block validation metrics
        let block_height = Gauge::with_opts(
            Opts::new("irondag_block_height", "Current block height").namespace("irondag"),
        )?;

        let block_validation_duration_ms = Histogram::with_opts(
            HistogramOpts::new(
                "irondag_block_validation_duration_ms",
                "Block validation duration in milliseconds",
            )
            .namespace("irondag")
            .buckets(vec![
                0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0,
            ]),
        )?;

        // Fee metrics
        let total_fees_burned = Counter::with_opts(
            Opts::new(
                "irondag_total_fees_burned",
                "Total transaction fees burned (in smallest unit)",
            )
            .namespace("irondag"),
        )?;

        let total_fees_collected = Counter::with_opts(
            Opts::new(
                "irondag_total_fees_collected",
                "Total transaction fees collected by miners (in smallest unit)",
            )
            .namespace("irondag"),
        )?;

        // RPC metrics
        let rpc_requests_total = CounterVec::new(
            Opts::new("irondag_rpc_requests_total", "Total RPC requests by method")
                .namespace("irondag"),
            &["method"],
        )?;

        let rpc_request_duration = HistogramVec::new(
            HistogramOpts::new(
                "irondag_rpc_request_duration_seconds",
                "RPC request duration",
            )
            .namespace("irondag")
            .buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
            ]),
            &["method"],
        )?;

        let rpc_errors_total = CounterVec::new(
            Opts::new(
                "irondag_rpc_errors_total",
                "Total RPC errors by method and code",
            )
            .namespace("irondag"),
            &["method", "code"],
        )?;

        let rpc_active_requests = Gauge::with_opts(
            Opts::new(
                "irondag_rpc_active_requests",
                "Number of active RPC requests",
            )
            .namespace("irondag"),
        )?;

        // Adversarial testnet counters. No `.namespace()`: the names already
        // start with irondag_, and a namespace would export irondag_irondag_.
        let blocks_refused = CounterVec::new(
            Opts::new(
                "irondag_blocks_refused_total",
                "Blocks from peers refused, by reason",
            ),
            &["reason"],
        )?;
        for reason in BlockRefusal::ALL {
            blocks_refused.with_label_values(&[reason.label()]);
        }
        let orphans_stored = Counter::with_opts(Opts::new(
            "irondag_orphans_stored_total",
            "Blocks with a missing parent stored in the orphan pool",
        ))?;
        let orphans_evicted = Counter::with_opts(Opts::new(
            "irondag_orphans_evicted_total",
            "Orphans pushed out of a full orphan pool",
        ))?;
        let orphan_pool_blocks = Gauge::with_opts(Opts::new(
            "irondag_orphan_pool_blocks",
            "Blocks in the orphan pool",
        ))?;
        let orphan_pool_bytes = Gauge::with_opts(Opts::new(
            "irondag_orphan_pool_bytes",
            "Bytes of blocks in the orphan pool",
        ))?;
        let reorgs = Counter::with_opts(Opts::new(
            "irondag_reorgs_total",
            "Times the best tip moved to another branch",
        ))?;
        let reorg_blocks_undone = Counter::with_opts(Opts::new(
            "irondag_reorg_blocks_undone_total",
            "Blocks undone by reorgs",
        ))?;
        let reorg_depth_max = Gauge::with_opts(Opts::new(
            "irondag_reorg_depth_max",
            "Most blocks one reorg undid since the node started",
        ))?;
        let dag_blue_blocks = Gauge::with_opts(Opts::new(
            "irondag_dag_blue_blocks",
            "Blue blocks in the best tip's past",
        ))?;
        let dag_red_blocks = Gauge::with_opts(Opts::new(
            "irondag_dag_red_blocks",
            "Red blocks in the best tip's past",
        ))?;

        // Register all metrics
        registry.register(Box::new(blocks_mined.clone()))?;
        registry.register(Box::new(blocks_received.clone()))?;
        registry.register(Box::new(block_size.clone()))?;
        registry.register(Box::new(transactions_processed.clone()))?;
        registry.register(Box::new(transaction_pool_size.clone()))?;
        registry.register(Box::new(transactions_per_second.clone()))?;
        registry.register(Box::new(peers_connected.clone()))?;
        registry.register(Box::new(peers_banned.clone()))?;
        registry.register(Box::new(peer_latency_ms.clone()))?;
        registry.register(Box::new(messages_sent.clone()))?;
        registry.register(Box::new(messages_received.clone()))?;
        registry.register(Box::new(blocks_mined_stream_a.clone()))?;
        registry.register(Box::new(blocks_mined_stream_b.clone()))?;
        registry.register(Box::new(blocks_mined_stream_c.clone()))?;
        registry.register(Box::new(mining_rewards.clone()))?;
        registry.register(Box::new(mining_duration_ms.clone()))?;
        registry.register(Box::new(stream_b_pool_workers.clone()))?;
        registry.register(Box::new(stream_b_pool_queued.clone()))?;
        registry.register(Box::new(stream_b_pool_jobs.clone()))?;
        registry.register(Box::new(stream_b_pool_wait_seconds.clone()))?;
        registry.register(Box::new(stream_b_pool_dropped.clone()))?;
        registry.register(Box::new(mempool_size_total.clone()))?;
        registry.register(Box::new(mempool_size_stream_a.clone()))?;
        registry.register(Box::new(mempool_size_stream_b.clone()))?;
        registry.register(Box::new(mempool_size_stream_c.clone()))?;
        registry.register(Box::new(block_height.clone()))?;
        registry.register(Box::new(block_validation_duration_ms.clone()))?;
        registry.register(Box::new(total_fees_burned.clone()))?;
        registry.register(Box::new(total_fees_collected.clone()))?;

        registry.register(Box::new(rpc_requests_total.clone()))?;
        registry.register(Box::new(rpc_request_duration.clone()))?;
        registry.register(Box::new(rpc_errors_total.clone()))?;
        registry.register(Box::new(rpc_active_requests.clone()))?;

        registry.register(Box::new(blocks_refused.clone()))?;
        registry.register(Box::new(orphans_stored.clone()))?;
        registry.register(Box::new(orphans_evicted.clone()))?;
        registry.register(Box::new(orphan_pool_blocks.clone()))?;
        registry.register(Box::new(orphan_pool_bytes.clone()))?;
        registry.register(Box::new(reorgs.clone()))?;
        registry.register(Box::new(reorg_blocks_undone.clone()))?;
        registry.register(Box::new(reorg_depth_max.clone()))?;
        registry.register(Box::new(dag_blue_blocks.clone()))?;
        registry.register(Box::new(dag_red_blocks.clone()))?;

        Ok(Self {
            blocks_mined,
            blocks_received,
            block_size,
            transactions_processed,
            transaction_pool_size,
            transactions_per_second,
            peers_connected,
            peers_banned,
            peer_latency_ms,
            messages_sent,
            messages_received,
            blocks_mined_stream_a,
            blocks_mined_stream_b,
            blocks_mined_stream_c,
            mining_rewards,
            mining_duration_ms,
            stream_b_pool_workers,
            stream_b_pool_queued,
            stream_b_pool_jobs,
            stream_b_pool_wait_seconds,
            stream_b_pool_dropped,
            mempool_size_total,
            mempool_size_stream_a,
            mempool_size_stream_b,
            mempool_size_stream_c,
            block_height,
            block_validation_duration_ms,
            total_fees_burned,
            total_fees_collected,
            rpc_requests_total,
            rpc_request_duration,
            rpc_errors_total,
            rpc_active_requests,
            blocks_refused,
            orphans_stored,
            orphans_evicted,
            orphan_pool_blocks,
            orphan_pool_bytes,
            reorgs,
            reorg_blocks_undone,
            reorg_depth_max,
            dag_blue_blocks,
            dag_red_blocks,
            registry,
        })
    }

    /// Get metrics in Prometheus format
    pub fn gather(&self) -> Result<String, prometheus::Error> {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buffer = Vec::new();
        encoder.encode(&metric_families, &mut buffer)?;
        Ok(String::from_utf8_lossy(&buffer).to_string())
    }

    /// Bring the adversarial testnet metrics up to the node's counters, orphan
    /// pool and DAG colouring.
    pub fn update_peer_blocks(
        &self,
        counters: &PeerBlockSnapshot,
        orphan_pool: (usize, usize),
        dag_colours: (u64, u64),
    ) {
        for (reason, total) in &counters.blocks_refused {
            raise_counter_to(
                &self.blocks_refused.with_label_values(&[reason.as_str()]),
                *total as f64,
            );
        }
        raise_counter_to(&self.orphans_stored, counters.orphans_stored as f64);
        raise_counter_to(&self.orphans_evicted, counters.orphans_evicted as f64);
        raise_counter_to(&self.reorgs, counters.reorgs as f64);
        raise_counter_to(
            &self.reorg_blocks_undone,
            counters.reorg_blocks_undone as f64,
        );
        self.reorg_depth_max.set(counters.reorg_depth_max as f64);
        self.orphan_pool_blocks.set(orphan_pool.0 as f64);
        self.orphan_pool_bytes.set(orphan_pool.1 as f64);
        self.dag_blue_blocks.set(dag_colours.0 as f64);
        self.dag_red_blocks.set(dag_colours.1 as f64);
    }

    /// Bring the Stream B pool metrics up to the pool's counters.
    pub fn update_stream_b_pool(&self, stats: crate::pow::StreamBPoolStats) {
        self.stream_b_pool_workers.set(stats.size as f64);
        self.stream_b_pool_queued.set(stats.queued as f64);
        raise_counter_to(&self.stream_b_pool_jobs, stats.jobs as f64);
        raise_counter_to(
            &self.stream_b_pool_wait_seconds,
            stats.wait_nanos as f64 / 1e9,
        );
        raise_counter_to(&self.stream_b_pool_dropped, stats.dropped as f64);
    }

    /// Record a block being mined
    pub fn record_block_mined(&self, stream: &str, size: usize, reward: u128) {
        self.blocks_mined.inc();
        self.block_size.observe(size as f64);
        self.mining_rewards.inc_by(reward as f64);

        match stream {
            "A" => self.blocks_mined_stream_a.inc(),
            "B" => self.blocks_mined_stream_b.inc(),
            "C" => self.blocks_mined_stream_c.inc(),
            _ => {}
        }
    }

    /// Record a block being received
    pub fn record_block_received(&self, size: usize) {
        self.blocks_received.inc();
        self.block_size.observe(size as f64);
    }

    /// Record transactions processed
    pub fn record_transactions_processed(&self, count: usize) {
        self.transactions_processed.inc_by(count as f64);
    }

    /// Update transaction pool size
    pub fn update_transaction_pool_size(&self, size: usize) {
        self.transaction_pool_size.set(size as f64);
    }

    /// Update transactions per second
    pub fn update_transactions_per_second(&self, tps: f64) {
        self.transactions_per_second.set(tps);
    }

    /// Update peers connected
    pub fn update_peers_connected(&self, count: usize) {
        self.peers_connected.set(count as f64);
    }

    /// Record message sent
    pub fn record_message_sent(&self) {
        self.messages_sent.inc();
    }

    /// Record message received
    pub fn record_message_received(&self) {
        self.messages_received.inc();
    }

    // ========================================================================
    // RPC Metrics
    // ========================================================================

    /// Record RPC request start (increment active count)
    pub fn rpc_request_start(&self, method: &str) {
        self.rpc_requests_total.with_label_values(&[method]).inc();
        self.rpc_active_requests.inc();
    }

    /// Record RPC request completion (duration, decrement active)
    pub fn rpc_request_complete(&self, method: &str, duration_secs: f64) {
        self.rpc_request_duration
            .with_label_values(&[method])
            .observe(duration_secs);
        self.rpc_active_requests.dec();
    }

    /// Record RPC error
    pub fn rpc_request_error(&self, method: &str, error_code: i32) {
        self.rpc_errors_total
            .with_label_values(&[method, &error_code.to_string()])
            .inc();
    }

    // ========================================================================
    // Network Metrics (Extended)
    // ========================================================================

    /// Update number of banned peers
    pub fn update_peers_banned(&self, count: usize) {
        self.peers_banned.set(count as f64);
    }

    /// Update latency for a specific peer
    pub fn update_peer_latency(&self, peer_addr: &str, latency_ms: f64) {
        self.peer_latency_ms
            .with_label_values(&[peer_addr])
            .set(latency_ms);
    }

    // ========================================================================
    // Mempool Metrics
    // ========================================================================

    /// Update all mempool sizes at once
    pub fn update_mempool_sizes(
        &self,
        total: usize,
        stream_a: usize,
        stream_b: usize,
        stream_c: usize,
    ) {
        self.mempool_size_total.set(total as f64);
        self.mempool_size_stream_a.set(stream_a as f64);
        self.mempool_size_stream_b.set(stream_b as f64);
        self.mempool_size_stream_c.set(stream_c as f64);
    }

    // ========================================================================
    // Block Metrics
    // ========================================================================

    /// Update current block height
    pub fn update_block_height(&self, height: u64) {
        self.block_height.set(height as f64);
    }

    /// Record block validation duration in milliseconds
    pub fn record_block_validation_duration(&self, duration_ms: f64) {
        self.block_validation_duration_ms.observe(duration_ms);
    }

    /// Record mining duration for a stream in milliseconds
    pub fn record_mining_duration(&self, stream: &str, duration_ms: f64) {
        self.mining_duration_ms
            .with_label_values(&[stream])
            .observe(duration_ms);
    }

    // ========================================================================
    // Fee Metrics
    // ========================================================================

    /// Record fees collected by miners
    pub fn record_fees_collected(&self, amount: u128) {
        self.total_fees_collected.inc_by(amount as f64);
    }
}

/// Thread-safe metrics wrapper
pub type MetricsHandle = Arc<Mutex<Metrics>>;

/// Create a metrics handle
pub fn create_metrics() -> Result<MetricsHandle, prometheus::Error> {
    node_started_at();
    Ok(Arc::new(Mutex::new(Metrics::new()?)))
}

/// Raise a counter to a running total kept elsewhere (the node's RPC and fee
/// totals). Each scrape reads the full totals, so adding them every time would
/// count everything before it again.
pub fn raise_counter_to(counter: &Counter, total: f64) {
    let missing = total - counter.get();
    if missing > 0.0 {
        counter.inc_by(missing);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_counter_follows_a_running_total_across_scrapes() {
        let counter = Counter::new("scrapes_test", "test").unwrap();
        raise_counter_to(&counter, 10.0);
        raise_counter_to(&counter, 10.0);
        assert_eq!(
            counter.get(),
            10.0,
            "a scrape with no new requests adds nothing"
        );
        raise_counter_to(&counter, 25.0);
        assert_eq!(counter.get(), 25.0);
        raise_counter_to(&counter, 5.0);
        assert_eq!(counter.get(), 25.0, "a counter never goes down");
    }

    #[test]
    fn test_refused_blocks_map_to_a_bounded_set_of_reasons() {
        use crate::error::{BlockValidationError as V, BlockchainError as C};
        use crate::types::StreamType::{StreamA, StreamB};
        let pow = V::InsufficientProofOfWork { difficulty: 1 };
        assert_eq!(
            BlockRefusal::from_validation(&pow, StreamA),
            BlockRefusal::PowStreamA
        );
        assert_eq!(
            BlockRefusal::from_validation(&pow, StreamB),
            BlockRefusal::PowStreamB
        );
        let wrong_hash = V::InvalidBlockHash {
            expected: "a".into(),
            computed: "b".into(),
        };
        assert_eq!(
            BlockRefusal::from_validation(&wrong_hash, StreamB),
            BlockRefusal::PowStreamB
        );
        assert_eq!(
            BlockRefusal::from_validation(&V::InvalidMinerSignature("bad".into()), StreamA),
            BlockRefusal::Signature
        );
        assert_eq!(
            BlockRefusal::from_validation(&V::UnknownParent("p".into()), StreamA),
            BlockRefusal::Parents
        );
        assert_eq!(
            BlockRefusal::from_validation(
                &V::TimestampTooOld {
                    timestamp: 1,
                    minimum: 2
                },
                StreamA
            ),
            BlockRefusal::Timestamp
        );
        assert_eq!(
            BlockRefusal::from_validation(&V::BlockSizeExceeded { size: 2, max: 1 }, StreamA),
            BlockRefusal::Size
        );
        assert_eq!(
            BlockRefusal::from_validation(&V::DuplicateBlock, StreamA),
            BlockRefusal::Other
        );
        assert_eq!(
            BlockRefusal::from_chain_error(&C::UnexpectedCumulativeWork {
                declared: 1,
                expected: 2
            }),
            BlockRefusal::Commitment
        );
        assert_eq!(
            BlockRefusal::from_chain_error(&C::ReorgRefused("deep".into())),
            BlockRefusal::ReorgTooDeep
        );
        let labels: std::collections::BTreeSet<_> =
            BlockRefusal::ALL.iter().map(|r| r.label()).collect();
        assert_eq!(labels.len(), BlockRefusal::ALL.len(), "labels are distinct");
    }

    #[test]
    fn test_peer_block_counters_reach_prometheus_under_their_own_names() {
        let counters = PeerBlockCounters::new();
        counters.refused(BlockRefusal::PowStreamB);
        counters.refused(BlockRefusal::PowStreamB);
        counters.refused(BlockRefusal::Signature);
        counters.orphan_stored(0);
        counters.orphan_stored(3);
        counters.reorg(2);
        counters.reorg(7);
        counters.reorg(4);
        let snap = counters.snapshot();
        assert_eq!(snap.blocks_refused.len(), BlockRefusal::ALL.len());
        assert_eq!(snap.blocks_refused["pow_stream_b"], 2);
        assert_eq!(snap.orphans_stored, 2);
        assert_eq!(snap.orphans_evicted, 3);
        assert_eq!(snap.reorgs, 3);
        assert_eq!(snap.reorg_blocks_undone, 13);
        assert_eq!(snap.reorg_depth_max, 7);

        let metrics = Metrics::new().unwrap();
        metrics.update_peer_blocks(&snap, (5, 4096), (900, 12));
        // A second scrape with the same totals adds nothing.
        metrics.update_peer_blocks(&snap, (5, 4096), (900, 12));
        let text = metrics.gather().unwrap();
        for line in [
            "irondag_blocks_refused_total{reason=\"pow_stream_b\"} 2",
            "irondag_blocks_refused_total{reason=\"signature\"} 1",
            "irondag_blocks_refused_total{reason=\"pow_stream_a\"} 0",
            "irondag_orphans_stored_total 2",
            "irondag_orphans_evicted_total 3",
            "irondag_orphan_pool_blocks 5",
            "irondag_orphan_pool_bytes 4096",
            "irondag_reorgs_total 3",
            "irondag_reorg_blocks_undone_total 13",
            "irondag_reorg_depth_max 7",
            "irondag_dag_blue_blocks 900",
            "irondag_dag_red_blocks 12",
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "missing {line:?} in:\n{text}"
            );
        }
        assert!(!text.contains("irondag_irondag_blocks_refused"));
    }
}
