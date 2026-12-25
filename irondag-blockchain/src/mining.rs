//! BraidCore Mining Architecture
//!
//! Implements three parallel mining streams:
//! - Stream A: ASIC mining (Blake3), 10s blocks, 10,000 txs/block, 50 IDAG reward
//! - Stream B: CPU mining (Argon2d), 5s blocks, 5,000 txs/block, 25 IDAG reward
//!   (GPU mining via OpenCL is planned but not yet implemented)
//!
//! Stream C (no proof of work) is not mined, and its blocks are refused.
//!
//! EIP-1559: Dynamic base fee mechanism is implemented for fee market optimization.
//! Transactions are ordered by effective priority fee (tip) after base fee is deducted.

pub mod fairness;
pub mod ordering;

use crate::blockchain::{
    covers_base_fee, data_and_signature_gas, signature_surcharge, Block, BlockHeader, Blockchain,
    Transaction, MAX_BLOCK_GAS, MAX_BLOCK_SIZE, MIN_BASE_FEE_PER_GAS, NATIVE_TRANSFER_GAS,
};
use crate::consensus::GhostDAG;
use crate::pow;
use crate::types::{Address, Hash, StreamType};
use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::collections::BinaryHeap;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::time::{sleep, Duration, Instant};
// QUA-004: Removed unused SegQueue import - pools now use RwLock<Vec>
use tracing::{debug, error, info, warn};

/// Block rewards for each stream (in base units, 1 IDAG = 1_000_000_000_000_000_000 base units)
pub const STREAM_A_REWARD: u128 = 50_000_000_000_000_000_000; // 50 IDAG
pub const STREAM_B_REWARD: u128 = 25_000_000_000_000_000_000; // 25 IDAG
pub const STREAM_C_REWARD: u128 = 0; // Fee-based only

/// Block numbers between halvings below Fork 7. It was meant as 4 years at a number
/// every 10 seconds, but both streams advance the number, about every 4 seconds, so
/// it is about 1.6 years.
pub const HALVING_INTERVAL: u64 = 12_614_400;

/// Block numbers between halvings from Fork 7 on: 4 years of 365 days at a number
/// every 4 seconds.
pub const HALVING_INTERVAL_FORK7: u64 = 31_536_000;

/// Most coins that may ever be issued, 2.5 billion IDAG in base units: the genesis
/// allocations plus the rewards. Blocks from Fork 7 on are paid only up to it (RWD-5).
pub const MAX_SUPPLY: u128 = 2_500_000_000_000_000_000_000_000_000;

/// Block numbers between halvings for a block with this `hash_version`.
pub fn halving_interval(hash_version: u8) -> u64 {
    if hash_version >= crate::consensus::forks::RULES_VERSION_FORK7 {
        HALVING_INTERVAL_FORK7
    } else {
        HALVING_INTERVAL
    }
}

/// What a blue block with this number, stream and `hash_version` earns (RWD-1), before
/// the supply cap (RWD-5). Genesis earns nothing.
pub fn block_reward(block_number: u64, stream: StreamType, hash_version: u8) -> u128 {
    if block_number == 0 {
        return 0;
    }
    reward_in_era(block_number / halving_interval(hash_version), stream)
}

/// Block reward by height, on the halving schedule below Fork 7
pub fn get_block_reward(block_height: u64, stream: StreamType) -> u128 {
    reward_in_era(block_height / HALVING_INTERVAL, stream)
}

/// Block reward after `era` halvings.
fn reward_in_era(era: u64, stream: StreamType) -> u128 {
    let base_reward = match stream {
        StreamType::StreamA => STREAM_A_REWARD,
        StreamType::StreamB => STREAM_B_REWARD,
        StreamType::StreamC => return 0, // Fee-only stream
    };
    if era >= 64 {
        return 0; // Reward exhausted after 64 halvings
    }
    base_reward >> era
}

/// Gas price a transaction pays per unit of gas it uses (L-5).
///
/// `tx.fee` is the most the sender pays, so the price is at most `tx.fee / gas_limit`.
/// A transaction with EIP-1559 fields pays at most `max_fee_per_gas`, and at most the
/// base fee plus `max_priority_fee_per_gas`. Consensus requires `tx.fee` to cover the
/// base fee for the whole gas limit and `max_fee_per_gas` to be at least the base
/// fee, so the price is never below the base fee.
pub fn effective_gas_price(tx: &Transaction, base_fee_per_gas: u128) -> u128 {
    let cap = tx.fee / u128::from(tx.gas_limit.max(1));
    match tx.max_fee_per_gas {
        Some(max_fee) => {
            let priced = base_fee_per_gas.saturating_add(tx.max_priority_fee_per_gas.unwrap_or(0));
            cap.min(max_fee).min(priced)
        }
        None => cap,
    }
}

/// How a transaction ranks for inclusion, highest first: the tip it pays per unit
/// of gas over `MIN_BASE_FEE_PER_GAS` (`effective_gas_price` at that base fee, so
/// capped by `tx.fee / gas_limit` and `max_fee_per_gas`), then its total fee. A
/// priority fee larger than the transaction can pay buys nothing. The base fee of
/// the block being built is not known when the pool is drawn; the floor stands in.
pub(crate) fn inclusion_rank(tx: &Transaction) -> (u128, u128) {
    let tip = effective_gas_price(tx, MIN_BASE_FEE_PER_GAS).saturating_sub(MIN_BASE_FEE_PER_GAS);
    (tip, tx.fee)
}

/// Split a transaction's charged fee between the block's coinbase and burning (D2).
///
/// `charged` is what the sender paid: gas used times the effective gas price. The
/// base-fee part (base fee per gas times the gas used, capped at the charge) is burned;
/// the remaining tip is split 50/50 between the coinbase and burning. Returns
/// `(coinbase_share, burned)`, which always sum to `charged`, so fees never mint coins.
pub fn split_transaction_fee(charged: u128, base_fee_per_gas: u128, gas_used: u64) -> (u128, u128) {
    let base = base_fee_per_gas
        .saturating_mul(u128::from(gas_used))
        .min(charged);
    let coinbase_share = (charged - base) / 2;
    (coinbase_share, charged - coinbase_share)
}

/// Maximum transactions per block for each stream
pub const STREAM_A_MAX_TXS: usize = 10_000;
pub const STREAM_B_MAX_TXS: usize = 5_000;
pub const STREAM_C_MAX_TXS: usize = 1_000;

/// Block times for each stream
pub const STREAM_A_BLOCK_TIME: Duration = Duration::from_secs(10);
/// Stream B: use pow::STREAM_B_TARGET_TIME (5s) for sleep in mine_stream_b
pub const STREAM_B_BLOCK_TIME: Duration = Duration::from_secs(5);
/// Stream C: 1s (was 100ms) to reduce lock churn and CPU on 4-core nodes
pub const STREAM_C_BLOCK_TIME: Duration = Duration::from_secs(1);
/// Longest Stream A mines one template before rebuilding it on the newest tips (D3c).
pub const STREAM_A_TEMPLATE_REFRESH: Duration = Duration::from_secs(2);

/// Maximum transaction pool size (DoS protection - prevents memory exhaustion)
/// When limit is reached, oldest transactions are evicted (FIFO)
pub const MAX_TX_POOL_SIZE: usize = 100_000; // 100k transactions max

/// Per-stream hard caps (must sum to <= MAX_TX_POOL_SIZE)
/// These prevent any single stream from monopolizing the pool.
/// A full pool takes a new transaction only in place of cheaper ones. Transactions
/// drawn for a block that was not added go back whatever the size, so that none is
/// lost: new ones can have filled their places, and the pool is then over its cap by
/// at most what was drawn.
pub const MAX_STREAM_A_POOL_SIZE: usize = 60_000; // 60% of global
pub const MAX_STREAM_B_POOL_SIZE: usize = 30_000; // 30% of global

/// Most memory the transactions of each stream's pool may take. The caps above do
/// not bound it: one transaction can carry `MAX_TX_DATA_SIZE` bytes, so 90,000 could
/// take 12 GB. Plain ML-DSA-87 transfers (about 7.6 KB) reach the caps above first.
const STREAM_A_POOL_LIMITS: PoolLimits = PoolLimits {
    txs: MAX_STREAM_A_POOL_SIZE,
    bytes: 512 * 1024 * 1024,
};
const STREAM_B_POOL_LIMITS: PoolLimits = PoolLimits {
    txs: MAX_STREAM_B_POOL_SIZE,
    bytes: 256 * 1024 * 1024,
};

/// ERR-005: Transaction time-to-live in seconds (10 minutes)
/// Transactions older than this are expired and removed from the pool
const TX_TTL_SECS: u64 = 600;

/// The fairness and ordering arrival-time maps keep an entry for as long as a
/// transaction can stay in the pool, and hold at most this many entries.
const ARRIVAL_WINDOW_SECS: u64 = TX_TTL_SECS;
const MAX_ARRIVAL_RECORDS: usize = 2 * MAX_TX_POOL_SIZE;

/// Keep an arrival-time map bounded before adding to it. At the cap, entries older
/// than the pool TTL go; if more than half the cap is still left, the map is cleared,
/// so each full pass is followed by many cheap inserts. A transaction with no
/// recorded arrival counts as age 0, so losing entries only affects ordering hints.
fn bound_arrival_map(map: &mut HashMap<crate::types::Hash, u64>, now: u64) {
    if map.len() < MAX_ARRIVAL_RECORDS {
        return;
    }
    let cutoff = now.saturating_sub(ARRIVAL_WINDOW_SECS);
    map.retain(|_, &mut arrived| arrived >= cutoff);
    if map.len() > MAX_ARRIVAL_RECORDS / 2 {
        map.clear();
    }
}

// =============================================================================
// EIP-1559: Dynamic Base Fee Mechanism
// =============================================================================

/// Initial base fee at genesis (1 Gwei = 1_000_000_000 base units)
pub const BASE_FEE_INITIAL: u128 = 1_000_000_000;

/// Maximum change denominator: base fee can change by at most 12.5% per block
pub const BASE_FEE_MAX_CHANGE_DENOMINATOR: u128 = 8;

/// Elasticity multiplier: target gas usage is 50% of gas limit
pub const ELASTICITY_MULTIPLIER: u64 = 2;

/// Gas limits per stream (for EIP-1559 gas target calculations)
pub const STREAM_A_GAS_LIMIT: u64 = 30_000_000; // 30M gas per block
pub const STREAM_B_GAS_LIMIT: u64 = 15_000_000; // 15M gas per block
pub const STREAM_C_GAS_LIMIT: u64 = 3_000_000; // 3M gas per block

/// Calculate the base fee for the next block based on parent block gas usage.
///
/// This implements the EIP-1559 base fee adjustment formula:
/// - If gas used > target: increase base fee (up to 12.5% max)
/// - If gas used < target: decrease base fee (up to 12.5% max)
/// - If gas used == target: base fee stays the same
///
/// # Arguments
/// * `parent_base_fee` - The base fee from the parent block
/// * `parent_gas_used` - The actual gas used in the parent block
/// * `parent_gas_limit` - The gas limit of the parent block
///
/// # Returns
/// The calculated base fee for the next block
pub fn calculate_base_fee(
    parent_base_fee: u128,
    parent_gas_used: u64,
    parent_gas_limit: u64,
) -> u128 {
    let parent_gas_target = parent_gas_limit / ELASTICITY_MULTIPLIER;

    if parent_gas_used == parent_gas_target {
        return parent_base_fee;
    }

    if parent_gas_used > parent_gas_target {
        // Increase base fee
        let gas_used_delta = parent_gas_used - parent_gas_target;
        let base_fee_delta = std::cmp::max(
            parent_base_fee.saturating_mul(gas_used_delta as u128)
                / parent_gas_target as u128
                / BASE_FEE_MAX_CHANGE_DENOMINATOR,
            1,
        );
        parent_base_fee.saturating_add(base_fee_delta)
    } else {
        // Decrease base fee
        let gas_used_delta = parent_gas_target - parent_gas_used;
        let base_fee_delta = parent_base_fee.saturating_mul(gas_used_delta as u128)
            / parent_gas_target as u128
            / BASE_FEE_MAX_CHANGE_DENOMINATOR;
        parent_base_fee.saturating_sub(base_fee_delta)
    }
}

/// Calculate the total fee (base + priority) for a transaction.
///
/// # Arguments
/// * `tx` - The transaction
/// * `base_fee` - The current base fee per gas
///
/// # Returns
/// The total fee to be paid by the transaction sender
pub fn calculate_total_fee(tx: &Transaction, base_fee: u128) -> u128 {
    if let Some(max_fee) = tx.max_fee_per_gas {
        // EIP-1559: fee = min(max_fee_per_gas, base_fee + max_priority_fee) * gas_used
        // For mempool purposes, we use the full gas_limit
        let priority_fee = tx.max_priority_fee_per_gas.unwrap_or(0);
        let effective_gas_price = std::cmp::min(max_fee, base_fee + priority_fee);
        effective_gas_price * tx.gas_limit as u128
    } else {
        // Legacy: fee is already calculated
        tx.fee
    }
}

/// QUA-009: Maximum nonce gap for future-nonce transactions
/// Transactions with nonce > current_nonce + this limit are rejected
const MAX_FUTURE_NONCE_GAP: u64 = 16;

/// QUA-009: Maximum number of future-nonce transactions per sender
/// Prevents memory abuse from a single sender
const MAX_FUTURE_TXS_PER_SENDER: usize = 16;

/// QUA-009: TTL for future-nonce transactions in seconds (5 minutes)
/// Future transactions older than this are evicted
const FUTURE_TX_TTL_SECS: u64 = 300;

/// Most memory the future-nonce transactions of all senders may take together, about
/// 17,000 plain ML-DSA-87 transfers. The per-sender limit does not bound it: keys are
/// free, and one transaction can carry `MAX_TX_DATA_SIZE` bytes.
// shortcut: a full queue refuses new ones, whatever they pay; let a better-paying one
// replace a cheaper one if someone fills the queue to keep others out.
const MAX_FUTURE_TX_BYTES: usize = 128 * 1024 * 1024;

/// How many of `transactions`, from the first on, fit in a block with this header
/// without passing `MAX_BLOCK_SIZE` (ARC-008).
fn transactions_that_fit(header: &BlockHeader, transactions: &[Transaction]) -> usize {
    // Sizing only: the hash is a fixed 32 bytes, so skip computing it.
    let mut size = Block::with_hash(header.clone(), Vec::new(), Hash::zero()).limited_size();
    transactions
        .iter()
        .take_while(|tx| {
            size = size.saturating_add(tx.limited_size(header.hash_version));
            size <= MAX_BLOCK_SIZE
        })
        .count()
}

/// ERR-005: Wrapper for pooled transactions with submission timestamp
/// Used to implement transaction TTL expiry
#[derive(Clone)]
struct PooledTransaction {
    tx: Transaction,
    submitted_at: Instant,
}

/// Sort a pool so that `pop()` returns the highest `inclusion_rank` first.
fn sort_highest_rank_last(pool: &mut [PooledTransaction]) {
    pool.sort_unstable_by_key(|p| inclusion_rank(&p.tx));
}

impl PooledTransaction {
    fn new(tx: Transaction) -> Self {
        Self {
            tx,
            submitted_at: Instant::now(),
        }
    }

    /// Check if this transaction has expired (ERR-005)
    fn is_expired(&self, now: Instant) -> bool {
        now.duration_since(self.submitted_at).as_secs() > TX_TTL_SECS
    }
}

/// About what one transaction takes in a pool or queue.
fn tx_bytes(tx: &Transaction) -> usize {
    let pq_signature = tx
        .pq_signature
        .as_ref()
        .map_or(0, |sig| sig.signature.len() + sig.public_key.len());
    let classical = tx.signature.len() + tx.public_key.len();
    std::mem::size_of::<PooledTransaction>() + tx.data.len() + pq_signature + classical
}

/// How many transactions a pool holds, and how much memory they may take.
#[derive(Clone, Copy)]
struct PoolLimits {
    txs: usize,
    bytes: usize,
}

/// The transactions a stream draws from, with a running total of the memory they
/// take. It reads as a slice; every change goes through a method that keeps the total.
#[derive(Default)]
struct TxPool {
    txs: Vec<PooledTransaction>,
    bytes: usize,
}

impl std::ops::Deref for TxPool {
    type Target = [PooledTransaction];

    fn deref(&self) -> &Self::Target {
        &self.txs
    }
}

impl TxPool {
    fn is_full(&self, limits: PoolLimits) -> bool {
        self.txs.len() >= limits.txs || self.bytes >= limits.bytes
    }

    fn push(&mut self, pooled_tx: PooledTransaction) {
        self.bytes += tx_bytes(&pooled_tx.tx);
        self.txs.push(pooled_tx);
    }

    fn pop(&mut self) -> Option<PooledTransaction> {
        let popped = self.txs.pop()?;
        self.bytes -= tx_bytes(&popped.tx);
        Some(popped)
    }

    fn retain(&mut self, mut keep: impl FnMut(&PooledTransaction) -> bool) {
        let bytes = &mut self.bytes;
        self.txs.retain(|p| {
            let kept = keep(p);
            if !kept {
                *bytes -= tx_bytes(&p.tx);
            }
            kept
        });
    }

    /// Make room for `tx` by taking out the cheapest transactions, if together they
    /// pay less than it does; returns them. `None`, with the pool unchanged, if not.
    /// A pool that returned transactions took past its limits gives up no more than
    /// `tx` needs.
    // shortcut: reads the whole pool for each add while it is full; keep the pool
    // ordered by fee if a full pool slows admission or templates.
    fn make_room(&mut self, tx: &Transaction, limits: PoolLimits) -> Option<Vec<Transaction>> {
        let size = tx_bytes(tx);
        let places = usize::from(self.txs.len() >= limits.txs);
        let bytes = (self.bytes + size).saturating_sub(limits.bytes).min(size);
        if places == 0 && bytes == 0 {
            return Some(Vec::new());
        }
        let mut cheapest: BinaryHeap<_> = (0..self.txs.len())
            .map(|i| Reverse((self.txs[i].tx.fee, i)))
            .collect();
        let (mut evict, mut fees, mut freed) = (Vec::new(), 0u128, 0);
        while evict.len() < places || freed < bytes {
            let Reverse((fee, i)) = cheapest.pop()?;
            fees = fees.saturating_add(fee);
            if fees >= tx.fee {
                return None;
            }
            freed += tx_bytes(&self.txs[i].tx);
            evict.push(i);
        }
        self.bytes -= freed;
        // Last first: `swap_remove` then moves none that is still to go.
        evict.sort_unstable_by_key(|&i| Reverse(i));
        Some(
            evict
                .into_iter()
                .map(|i| self.txs.swap_remove(i).tx)
                .collect(),
        )
    }
}

/// Future-nonce transactions waiting for an earlier one of their sender (QUA-009), by
/// sender and nonce, with a running total of the memory they take.
#[derive(Default)]
struct FutureTxs {
    queues: HashMap<Address, BTreeMap<u64, PooledTransaction>>,
    bytes: usize,
}

impl FutureTxs {
    /// Whether `tx` fits under `MAX_FUTURE_TX_BYTES`.
    fn has_room_for(&self, tx: &Transaction) -> bool {
        self.bytes + tx_bytes(tx) <= MAX_FUTURE_TX_BYTES
    }

    /// The transactions queued for one sender.
    fn queue(&self, sender: &Address) -> Option<&BTreeMap<u64, PooledTransaction>> {
        self.queues.get(sender)
    }

    /// Queue a transaction. One already queued for that sender and nonce stays.
    fn insert(&mut self, pooled_tx: PooledTransaction) {
        let bytes = tx_bytes(&pooled_tx.tx);
        let queue = self.queues.entry(pooled_tx.tx.from).or_default();
        if let Entry::Vacant(slot) = queue.entry(pooled_tx.tx.nonce) {
            slot.insert(pooled_tx);
            self.bytes += bytes;
        }
    }

    fn remove(&mut self, sender: &Address, nonce: u64) -> Option<PooledTransaction> {
        let queue = self.queues.get_mut(sender)?;
        let removed = queue.remove(&nonce)?;
        if queue.is_empty() {
            self.queues.remove(sender);
        }
        self.bytes -= tx_bytes(&removed.tx);
        Some(removed)
    }

    /// Drop the transactions queued for `FUTURE_TX_TTL_SECS` or longer; returns their
    /// hashes.
    fn remove_stale(&mut self, now: Instant) -> Vec<Hash> {
        let mut stale = Vec::new();
        let bytes = &mut self.bytes;
        self.queues.retain(|_, queue| {
            queue.retain(|_, p| {
                let keep = now.duration_since(p.submitted_at).as_secs() < FUTURE_TX_TTL_SECS;
                if !keep {
                    stale.push(p.tx.hash);
                    *bytes -= tx_bytes(&p.tx);
                }
                keep
            });
            !queue.is_empty()
        });
        stale
    }
}

/// The pools the stream loops draw from, each with its size counter. The block
/// processor gives transactions back through it after a rejected block.
struct StreamPools {
    a: (Arc<RwLock<TxPool>>, Arc<AtomicUsize>),
    b: (Arc<RwLock<TxPool>>, Arc<AtomicUsize>),
    c: (Arc<RwLock<TxPool>>, Arc<AtomicUsize>),
}

impl StreamPools {
    /// Put a transaction into the pool of the given stream.
    async fn push(&self, stream_type: StreamType, pooled_tx: PooledTransaction) {
        let (pool, size) = match stream_type {
            StreamType::StreamA => &self.a,
            StreamType::StreamB => &self.b,
            StreamType::StreamC => &self.c,
        };
        pool.write().await.push(pooled_tx);
        size.fetch_add(1, Ordering::Release);
    }

    /// Whether the pool of the given stream is at a limit. Stream C has none: nothing
    /// new goes to its pool.
    async fn is_full(&self, stream_type: StreamType) -> bool {
        match stream_type {
            StreamType::StreamA => self.a.0.read().await.is_full(STREAM_A_POOL_LIMITS),
            StreamType::StreamB => self.b.0.read().await.is_full(STREAM_B_POOL_LIMITS),
            StreamType::StreamC => false,
        }
    }
}

/// Split candidates, in order, into those a block with this base fee can take and
/// the rest (SEC-01): a transaction must pay the base fee for its declared gas, and
/// together they may declare at most `MAX_BLOCK_GAS`. One that does not fit is passed
/// over, so smaller ones behind it still can.
fn split_for_template(
    txs: Vec<Transaction>,
    base_fee: u128,
) -> (Vec<Transaction>, Vec<Transaction>) {
    let mut gas = 0u64;
    txs.into_iter().partition(|tx| {
        if !covers_base_fee(tx, base_fee) {
            return false;
        }
        match gas.checked_add(tx.gas_limit) {
            Some(next) if next <= MAX_BLOCK_GAS => {
                gas = next;
                true
            }
            _ => false,
        }
    })
}

/// Transactions a stream has drawn for a block, with the time each was submitted.
type InFlight = HashMap<Hash, Instant>;

/// Give the transactions of a block that was not added back to where the stream
/// loops draw from: the pool of the stream that drew them. No stream loop reads the legacy tx_pool, so transactions
/// put there are never mined.
///
/// Each keeps its submission time, so one that no block takes still expires. Its
/// in-flight mark goes first: the other stream drops a pooled transaction that has one.
async fn return_to_pool<'a>(
    txs: impl Iterator<Item = &'a Transaction>,
    stream_type: StreamType,
    stream_pools: &StreamPools,
    pool_tx_hashes: &RwLock<HashSet<Hash>>,
    in_flight_txs: &RwLock<InFlight>,
) {
    for tx in txs {
        let submitted_at = in_flight_txs.write().await.remove(&tx.hash);
        pool_tx_hashes.write().await.insert(tx.hash);
        let pooled = PooledTransaction {
            tx: tx.clone(),
            submitted_at: submitted_at.unwrap_or_else(Instant::now),
        };
        stream_pools.push(stream_type, pooled).await;
    }
}

/// Block submission message for channel-based processing
#[allow(dead_code)]
struct BlockSubmission {
    block: Block,
    stream_type: StreamType,
    reward: u128,
    fees: u128,
}

/// Stream priority for competition rules (A > B > C by reward value)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StreamPriority {
    StreamA = 3, // Highest (ASIC, 50 IDAG)
    StreamB = 2, // Medium (CPU, 25 IDAG) — GPU planned
    StreamC = 1, // Lowest (no blocks accepted)
}

impl StreamPriority {
    pub fn from_stream_type(s: StreamType) -> Self {
        match s {
            StreamType::StreamA => StreamPriority::StreamA,
            StreamType::StreamB => StreamPriority::StreamB,
            StreamType::StreamC => StreamPriority::StreamC,
        }
    }
}

/// Parent hash coordinator to reduce race conditions between streams.
pub struct ParentHashCoordinator {
    coordinator_lock: Arc<Mutex<()>>,
}

impl ParentHashCoordinator {
    pub fn new() -> Self {
        Self {
            coordinator_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Atomically select parent hashes for a stream.
    pub async fn select_parents(
        &self,
        blockchain: &Arc<RwLock<Blockchain>>,
        _stream_type: StreamType,
    ) -> Vec<Hash> {
        let _lock = self.coordinator_lock.lock().await;
        blockchain.read().await.with_blocks(|blocks| {
            if blocks.is_empty() {
                return Vec::new();
            }
            let start = blocks.len().saturating_sub(3);
            blocks[start..].iter().map(|b| b.hash).collect()
        })
    }

    /// Check if parent hashes still exist in blockchain.
    pub async fn are_parents_valid(
        &self,
        blockchain: &Arc<RwLock<Blockchain>>,
        parents: &[Hash],
    ) -> bool {
        if parents.is_empty() {
            return true;
        }
        // Use pre-built block_hashes set (O(1) per lookup) instead of cloning all blocks (O(N))
        let bc = blockchain.read().await;
        parents.iter().all(|p| bc.has_block_hash(p))
    }
}

impl Default for ParentHashCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

/// How long mining stays paused after a sync session that found a peer ahead and
/// then failed, so the node does not mine its own branch before the retry.
pub const SYNC_RETRY_HOLD: Duration = Duration::from_secs(30);

/// Counts a mining loop as running from its spawn until the guard is dropped.
struct MiningTaskGuard(Arc<AtomicUsize>);

impl MiningTaskGuard {
    fn new(tasks: &Arc<AtomicUsize>) -> Self {
        tasks.fetch_add(1, Ordering::AcqRel);
        Self(tasks.clone())
    }
}

impl Drop for MiningTaskGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How long a node with configured peers waits before mining, to connect and
/// find out whether it is behind. Short, so a dead peer barely delays mining.
pub const STARTUP_SYNC_HOLD: Duration = Duration::from_secs(10);

/// SYNC-001: when mining pauses for sync. Mining is paused while any sync session
/// is open and until a hold runs out. Sessions are counted, so one session ending
/// does not resume mining while another still runs. A failed session sets a hold
/// (`SYNC_RETRY_HOLD`); so does startup when there are peers (`STARTUP_SYNC_HOLD`).
#[derive(Debug, Default)]
pub struct SyncPause {
    sessions: AtomicUsize,
    hold_until_ms: AtomicU64,
    /// For `eth_syncing`: this node's block number when the first open session
    /// began, and the highest block number the open sessions have downloaded.
    start_block: AtomicU64,
    highest_block: AtomicU64,
}

impl SyncPause {
    /// A sync session starts; this node was at block number `start` when it
    /// began downloading.
    pub fn begin(&self, start: u64) {
        if self.sessions.fetch_add(1, Ordering::AcqRel) == 0 {
            self.start_block.store(start, Ordering::Release);
            self.highest_block.store(start, Ordering::Release);
        }
    }

    /// An open session downloaded a block numbered `number`.
    pub fn saw_block(&self, number: u64) {
        self.highest_block.fetch_max(number, Ordering::AcqRel);
    }

    /// While a session is open: the block number this node had when catching up
    /// began, and the highest block number downloaded since.
    pub fn progress(&self) -> Option<(u64, u64)> {
        (self.sessions.load(Ordering::Acquire) > 0).then(|| {
            (
                self.start_block.load(Ordering::Acquire),
                self.highest_block.load(Ordering::Acquire),
            )
        })
    }

    /// A sync session ends. A failed one holds mining for `SYNC_RETRY_HOLD`.
    pub fn end(&self, failed: bool, now_ms: u64) {
        // Decrement, never below zero: an extra `end` must not wrap to a pause
        // that never lifts.
        let mut open = self.sessions.load(Ordering::Acquire);
        while open > 0 {
            match self.sessions.compare_exchange_weak(
                open,
                open - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => open = current,
            }
        }
        if failed {
            self.hold_until(now_ms + SYNC_RETRY_HOLD.as_millis() as u64);
        }
    }

    /// Keep mining paused until at least `until_ms`. A hold is never shortened.
    pub fn hold_until(&self, until_ms: u64) {
        self.hold_until_ms.fetch_max(until_ms, Ordering::AcqRel);
    }

    /// Whether mining is paused at `now_ms`.
    pub fn is_paused(&self, now_ms: u64) -> bool {
        self.sessions.load(Ordering::Acquire) > 0
            || now_ms < self.hold_until_ms.load(Ordering::Acquire)
    }
}

/// Milliseconds since the Unix epoch.
fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Mining manager for BraidCore architecture
pub struct MiningManager {
    blockchain: Arc<RwLock<Blockchain>>,
    tx_pool: Arc<RwLock<Vec<PooledTransaction>>>, // Legacy shared pool (kept for compatibility)
    tx_pool_size: Arc<AtomicUsize>,               // Legacy shared pool size counter
    // Per-stream transaction pools (Task 50: Prevent contention between streams)
    // QUA-004: Changed from SegQueue to RwLock<Vec> for non-destructive iteration
    stream_a_pool: Arc<RwLock<TxPool>>,
    stream_b_pool: Arc<RwLock<TxPool>>,
    stream_c_pool: Arc<RwLock<TxPool>>,
    // Per-stream pool size counters
    stream_a_pool_size: Arc<AtomicUsize>,
    stream_b_pool_size: Arc<AtomicUsize>,
    stream_c_pool_size: Arc<AtomicUsize>,
    // Round-robin distribution counter for fair TX allocation
    tx_distribution_counter: Arc<AtomicU64>,
    // Single-stream mode flag (all TX go to Stream A)
    single_stream_mode: Arc<std::sync::atomic::AtomicBool>,
    // Streams that are mining: bit 0 Stream A, bit 1 Stream B. New transactions go
    // only to their pools. Both until mining starts.
    mining_streams: Arc<std::sync::atomic::AtomicU8>,
    parent_coordinator: Arc<ParentHashCoordinator>,
    miner_address: Address, // Address that receives block rewards
    is_mining: Arc<RwLock<bool>>,
    // Bumped by every start that goes ahead. Its loops keep the value they were
    // started with and exit once it changes, so a stop followed by a start leaves
    // one set of loops, not the old set running beside the new one.
    mining_generation: Arc<AtomicU64>,
    // Mining loops (stream and pruning tasks) running now.
    mining_tasks: Arc<AtomicUsize>,
    fairness_analyzer: Arc<tokio::sync::RwLock<fairness::FairnessAnalyzer>>, // Fairness metrics
    ordering_policy: Arc<RwLock<ordering::OrderingPolicy>>, // Transaction ordering policy
    ordering_context: Arc<RwLock<ordering::OrderingContext>>, // Ordering context
    last_update_time: AtomicU64, // Unix millis - atomic timestamp for ordering (PER-003)
    /// Set once by `set_metrics`; shared with the block processor, which starts first
    metrics: Arc<std::sync::OnceLock<crate::metrics::MetricsHandle>>,
    block_sender: mpsc::UnboundedSender<BlockSubmission>, // Channel sender for block submissions
    network: Arc<RwLock<Option<Arc<crate::network::NetworkManager>>>>, // Network manager for block broadcasting (set after construction)
    /// MiningBackend is shared across mining threads via Arc.
    /// Implementations must be Send + Sync. The trait is read-only
    /// during mining — state mutations go through the blockchain.
    mining_backend: Arc<dyn pow::MiningBackend>, // Mining backend for Stream B (CPU-only; GPU planned)
    // Pruning configuration
    prune_interval_secs: u64,
    keep_red_blocks: bool,
    prune_batch_size: usize,
    // GhostDAG consensus engine for parent selection
    ghostdag: Option<Arc<RwLock<GhostDAG>>>,
    // BPR-004: Shutdown token for graceful shutdown
    shutdown_token: Arc<AtomicBool>,
    /// SYNC-001: when mining pauses for sync (`SyncPause`). While paused, mining
    /// loops skip block production to prevent DAG tip contamination
    syncing: Arc<SyncPause>,
    /// SEC-015: Transactions currently being assembled into blocks across all streams.
    /// Prevents the same transaction from being included in multiple stream blocks.
    in_flight_txs: Arc<RwLock<InFlight>>, // Transactions currently in block assembly
    /// QUA-003: Set of transaction hashes currently in any pool. Prevents duplicate insertion.
    pool_tx_hashes: Arc<RwLock<HashSet<Hash>>>,
    /// QUA-009: Future-nonce transactions waiting to become executable.
    future_txs: Arc<RwLock<FutureTxs>>,
    /// ML-DSA-87 key for block header signing (the only scheme headers accept).
    /// Blocks mined by this node carry its signature.
    dilithium_keypair: Option<crate::pqc::PqAccount>,
    /// Runs on the blocking thread just before the next admission check, so a test
    /// can hold a check part way through.
    #[cfg(test)]
    before_signature_check: SignatureCheckHook,
}

#[cfg(test)]
type SignatureCheckHook = Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

/// How many transaction admission checks run at once; the rest wait for a slot.
/// shortcut: one per CPU, fixed; make it a node setting if operators need to tune it.
fn tx_check_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| {
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        tokio::sync::Semaphore::new(cpus)
    })
}

impl MiningManager {
    /// D8: a block may not be stamped before the median time past of its ancestors.
    /// When peers' clocks run slightly ahead, use that median instead of "now" so the
    /// block is not rejected.
    async fn stamp_not_before_median_time_past(&self, header: &mut BlockHeader) {
        let median = self
            .blockchain
            .read()
            .await
            .median_time_past(&header.parent_hashes);
        if let Some(median) = median {
            header.timestamp = header.timestamp.max(median);
        }
    }

    pub fn new(blockchain: Arc<RwLock<Blockchain>>, miner_address: Address) -> Self {
        // Create channel for block submissions (serializes block additions)
        let (block_sender, block_receiver) = mpsc::unbounded_channel();

        // Start block processor task
        let blockchain_processor = blockchain.clone();
        let metrics = Arc::new(std::sync::OnceLock::new());
        let metrics_processor = metrics.clone();
        let tx_pool = Arc::new(RwLock::new(Vec::<PooledTransaction>::new()));
        let tx_pool_size = Arc::new(AtomicUsize::new(0));

        // Initialize per-stream transaction pools (Task 50)
        // QUA-004: Changed from SegQueue to RwLock<Vec> for non-destructive iteration
        let stream_a_pool = Arc::new(RwLock::new(TxPool::default()));
        let stream_b_pool = Arc::new(RwLock::new(TxPool::default()));
        let stream_c_pool = Arc::new(RwLock::new(TxPool::default()));
        let stream_a_pool_size = Arc::new(AtomicUsize::new(0));
        let stream_b_pool_size = Arc::new(AtomicUsize::new(0));
        let stream_c_pool_size = Arc::new(AtomicUsize::new(0));
        let tx_distribution_counter = Arc::new(AtomicU64::new(0));

        // SEC-015: Initialize in-flight transaction set for inter-stream deduplication
        let in_flight_txs = Arc::new(RwLock::new(InFlight::new()));

        // QUA-003: Initialize pool membership set for pool-level deduplication
        let pool_tx_hashes = Arc::new(RwLock::new(HashSet::<Hash>::new()));

        // QUA-009: Initialize future-nonce transaction queue
        let future_txs = Arc::new(RwLock::new(FutureTxs::default()));

        let parent_coordinator = Arc::new(ParentHashCoordinator::new());
        let parent_coordinator_processor = parent_coordinator.clone();

        // Create network Arc (initially None, set later via set_network())
        let network = Arc::new(RwLock::new(None));
        let network_processor = network.clone();

        // SEC-015: Clone in_flight_txs for process_blocks
        let in_flight_txs_processor = in_flight_txs.clone();

        // QUA-003: Clone pool_tx_hashes for process_blocks
        let pool_tx_hashes_processor = pool_tx_hashes.clone();

        // QUA-009: Clone future_txs for process_blocks
        let future_txs_processor = future_txs.clone();

        // Stream pools for process_blocks: where returned and promoted transactions go
        let stream_pools_processor = StreamPools {
            a: (stream_a_pool.clone(), stream_a_pool_size.clone()),
            b: (stream_b_pool.clone(), stream_b_pool_size.clone()),
            c: (stream_c_pool.clone(), stream_c_pool_size.clone()),
        };

        tokio::spawn(async move {
            process_blocks(
                block_receiver,
                blockchain_processor,
                metrics_processor,
                network_processor,
                parent_coordinator_processor,
                in_flight_txs_processor,
                pool_tx_hashes_processor,
                future_txs_processor,
                stream_pools_processor,
            )
            .await;
        });

        Self {
            blockchain,
            tx_pool,
            tx_pool_size,
            stream_a_pool,
            stream_b_pool,
            stream_c_pool,
            stream_a_pool_size,
            stream_b_pool_size,
            stream_c_pool_size,
            tx_distribution_counter,
            single_stream_mode: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            mining_streams: Arc::new(std::sync::atomic::AtomicU8::new(0b11)),
            parent_coordinator,
            miner_address,
            is_mining: Arc::new(RwLock::new(false)),
            mining_generation: Arc::new(AtomicU64::new(0)),
            mining_tasks: Arc::new(AtomicUsize::new(0)),
            fairness_analyzer: Arc::new(
                tokio::sync::RwLock::new(fairness::FairnessAnalyzer::new()),
            ),
            ordering_policy: Arc::new(RwLock::new(ordering::OrderingPolicy::default())),
            ordering_context: Arc::new(RwLock::new(ordering::OrderingContext::new())),
            last_update_time: AtomicU64::new(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
            ),
            metrics,
            block_sender,
            network, // Use the SAME Arc that was passed to spawned task
            mining_backend: Arc::new(pow::CpuBackend::new()), // Default to CPU backend
            prune_interval_secs: 60, // Default: prune every 60 seconds
            keep_red_blocks: false, // Default: prune red blocks
            prune_batch_size: 200, // Default: 200 blocks per batch
            ghostdag: None, // GhostDAG set via set_ghostdag() after construction
            // BPR-004: Initialize shutdown token
            shutdown_token: Arc::new(AtomicBool::new(false)),
            // SYNC-001: Initialize syncing flag (not syncing by default)
            syncing: Arc::new(SyncPause::default()),
            // SEC-015: Initialize in-flight transaction set
            in_flight_txs,
            // QUA-003: Initialize pool membership set
            pool_tx_hashes,
            // QUA-009: Initialize future-nonce transaction queue
            future_txs,
            // ML-DSA-87 key for block signing. Always present: consensus rejects
            // unsigned blocks.
            dilithium_keypair: Some(crate::pqc::PqAccount::new_ml_dsa_87()),
            #[cfg(test)]
            before_signature_check: Default::default(),
        }
    }

    /// Set the block header signing key. It must be ML-DSA-87: peers refuse headers
    /// signed with any other scheme.
    pub fn set_dilithium_keypair(&mut self, keypair: crate::pqc::PqAccount) {
        self.dilithium_keypair = Some(keypair);
    }

    /// Generate and set a new ML-DSA-87 key for block signing
    pub fn generate_dilithium_keypair(&mut self) {
        self.dilithium_keypair = Some(crate::pqc::PqAccount::new_ml_dsa_87());
    }

    /// Set network manager for block broadcasting
    pub async fn set_network(&self, network: Arc<crate::network::NetworkManager>) {
        info!("Setting network manager for block broadcasting");
        let mut network_lock = self.network.write().await;
        *network_lock = Some(network);
        info!("Network manager set successfully");
    }

    /// Set metrics handle. Only the first call counts.
    pub fn set_metrics(&self, metrics: crate::metrics::MetricsHandle) {
        let _ = self.metrics.set(metrics);
    }

    /// Set mining backend for Stream B (CPU; GPU via OpenCL planned)
    pub fn set_mining_backend(&mut self, backend: Arc<dyn pow::MiningBackend>) {
        self.mining_backend = backend;
        info!("Mining backend set to: {}", self.mining_backend.name());
    }

    /// Set pruning configuration
    pub fn set_pruning_config(
        &mut self,
        prune_interval_secs: u64,
        keep_red_blocks: bool,
        prune_batch_size: usize,
    ) {
        self.prune_interval_secs = prune_interval_secs;
        self.keep_red_blocks = keep_red_blocks;
        self.prune_batch_size = prune_batch_size;
        info!(
            "Pruning config: interval={}s, keep_red_blocks={}, batch_size={}",
            prune_interval_secs, keep_red_blocks, prune_batch_size
        );
    }

    /// Set GhostDAG consensus engine for parent selection
    pub fn set_ghostdag(&mut self, ghostdag: Arc<RwLock<GhostDAG>>) {
        self.ghostdag = Some(ghostdag);
        info!("GhostDAG consensus engine set for mining parent selection");
    }

    /// Clone for mining (internal use)
    /// Clone mining manager for parallel stream mining
    fn clone_for_mining(&self) -> Self {
        Self {
            blockchain: self.blockchain.clone(),
            tx_pool: self.tx_pool.clone(),
            tx_pool_size: self.tx_pool_size.clone(),
            stream_a_pool: self.stream_a_pool.clone(),
            stream_b_pool: self.stream_b_pool.clone(),
            stream_c_pool: self.stream_c_pool.clone(),
            stream_a_pool_size: self.stream_a_pool_size.clone(),
            stream_b_pool_size: self.stream_b_pool_size.clone(),
            stream_c_pool_size: self.stream_c_pool_size.clone(),
            tx_distribution_counter: self.tx_distribution_counter.clone(),
            single_stream_mode: self.single_stream_mode.clone(),
            mining_streams: self.mining_streams.clone(),
            parent_coordinator: self.parent_coordinator.clone(),
            miner_address: self.miner_address,
            is_mining: self.is_mining.clone(),
            mining_generation: self.mining_generation.clone(),
            mining_tasks: self.mining_tasks.clone(),
            fairness_analyzer: self.fairness_analyzer.clone(),
            ordering_policy: self.ordering_policy.clone(),
            ordering_context: self.ordering_context.clone(),
            last_update_time: AtomicU64::new(self.last_update_time.load(Ordering::Relaxed)),
            metrics: self.metrics.clone(),
            block_sender: self.block_sender.clone(), // Clone sender (receiver is shared)
            network: self.network.clone(),           // Clone network reference
            mining_backend: self.mining_backend.clone(), // Clone the mining backend
            prune_interval_secs: self.prune_interval_secs,
            keep_red_blocks: self.keep_red_blocks,
            prune_batch_size: self.prune_batch_size,
            ghostdag: self.ghostdag.clone(), // Clone GhostDAG reference
            // BPR-004: Clone shutdown token (shared across all mining streams)
            shutdown_token: self.shutdown_token.clone(),
            // SYNC-001: Clone syncing flag (shared across all mining streams)
            syncing: self.syncing.clone(),
            // SEC-015: Clone in-flight transaction set (shared across all mining streams)
            in_flight_txs: self.in_flight_txs.clone(),
            // QUA-003: Clone pool membership set (shared across all mining streams)
            pool_tx_hashes: self.pool_tx_hashes.clone(),
            // QUA-009: Clone future-nonce transaction queue (shared across all mining streams)
            future_txs: self.future_txs.clone(),
            // ML-DSA-87 block signing key (shared across all mining streams)
            dilithium_keypair: self.dilithium_keypair.clone(),
            #[cfg(test)]
            before_signature_check: self.before_signature_check.clone(),
        }
    }

    /// Set transaction ordering policy
    pub async fn set_ordering_policy(&self, policy: ordering::OrderingPolicy) {
        *self.ordering_policy.write().await = policy;
    }

    /// Get current ordering policy
    pub async fn get_ordering_policy(&self) -> ordering::OrderingPolicy {
        *self.ordering_policy.read().await
    }

    /// QUA-009: Get the current nonce for a sender from blockchain state
    async fn get_sender_nonce(&self, sender: Address) -> u64 {
        let blockchain = self.blockchain.read().await;
        blockchain.get_nonce(sender)
    }

    /// Keep the candidates a block with this base fee can take: those whose fee pays
    /// the base fee for their declared gas, in order, up to the block gas limit (SEC-01).
    /// The rest go back where the stream draws from, to wait for a later block.
    /// Candidates whose nonce the chain has passed are dropped first, and those in a
    /// block that `parents` merge wait: that block's transactions run before the new
    /// block's own, so a copy would be skipped and only take block space. They are
    /// still in the pool for the next block if this one is not added.
    async fn take_for_template(
        &self,
        txs: Vec<Transaction>,
        stream_type: StreamType,
        base_fee: u128,
        parents: &[Hash],
    ) -> Vec<Transaction> {
        let txs = self.drop_applied(txs, stream_type).await;
        let merged = self.blockchain.read().await.unapplied_transactions(parents);
        let (merged, txs): (Vec<_>, Vec<_>) =
            txs.into_iter().partition(|tx| merged.contains(&tx.hash));
        self.requeue(&merged, stream_type).await;
        let (fit, rest) = split_for_template(txs, base_fee);
        if !rest.is_empty() {
            debug!(
                "{:?}: {} transactions wait for a later block (block gas limit or base fee)",
                stream_type,
                rest.len()
            );
            self.requeue(&rest, stream_type).await;
        }
        fit
    }

    /// Drop candidates whose nonce is below the sender's nonce in the chain: another
    /// block already applied them (a peer's, or one of ours that was on a side
    /// branch when mined and went back to the pool). Mined again, a copy is skipped
    /// when its block applies and only takes block space. A branch switch that undoes
    /// one gives it back through `Node::return_reorged_transactions`.
    async fn drop_applied(
        &self,
        txs: Vec<Transaction>,
        stream_type: StreamType,
    ) -> Vec<Transaction> {
        let (fresh, applied): (Vec<_>, Vec<_>) = {
            let chain = self.blockchain.read().await;
            txs.into_iter()
                .partition(|tx| tx.nonce >= chain.get_nonce(tx.from))
        };
        if !applied.is_empty() {
            debug!(
                "{:?}: dropping {} transactions the chain already applied",
                stream_type,
                applied.len()
            );
            let mut in_flight = self.in_flight_txs.write().await;
            for tx in &applied {
                in_flight.remove(&tx.hash);
            }
        }
        fresh
    }

    /// Trim the candidates to the block size limit, and put the ones cut back where
    /// the stream draws from, to wait for a later block.
    async fn trim_to_block_size(
        &self,
        header_template: &BlockHeader,
        mut txs: Vec<Transaction>,
        stream_type: StreamType,
        stream_name: &str,
    ) -> Vec<Transaction> {
        let kept = transactions_that_fit(&self.with_signature_room(header_template), &txs);
        if kept < txs.len() {
            info!(
                "{}: {} of {} transactions fit in the block, the rest wait for a later one",
                stream_name,
                kept,
                txs.len()
            );
            self.requeue(&txs[kept..], stream_type).await;
            txs.truncate(kept);
        }
        txs
    }

    /// The template with a placeholder header signature of the final length, for
    /// sizing only. The miner signs the header after mining, so a block trimmed
    /// without it came out over the limit and every node refused it.
    fn with_signature_room(&self, header_template: &BlockHeader) -> BlockHeader {
        let mut header = header_template.clone();
        if let Some(keypair) = &self.dilithium_keypair {
            let account_type = keypair.account_type();
            header.pq_signature = Some(crate::pqc::PqSignature::new(
                account_type,
                vec![0; account_type.signature_size()],
                keypair.public_key().to_vec(),
            ));
        }
        header
    }

    /// Put transactions the stream drew but will not mine now back where it draws
    /// from, and clear them from the in-flight set.
    async fn requeue(&self, txs: &[Transaction], stream_type: StreamType) {
        if txs.is_empty() {
            return;
        }
        let pools = StreamPools {
            a: (self.stream_a_pool.clone(), self.stream_a_pool_size.clone()),
            b: (self.stream_b_pool.clone(), self.stream_b_pool_size.clone()),
            c: (self.stream_c_pool.clone(), self.stream_c_pool_size.clone()),
        };
        return_to_pool(
            txs.iter(),
            stream_type,
            &pools,
            &self.pool_tx_hashes,
            &self.in_flight_txs,
        )
        .await;
    }

    /// ARC-008: Evict expired transactions from all pools based on TTL
    /// Called periodically at the start of block assembly
    async fn evict_expired_transactions(&self) {
        let now = Instant::now();

        // A mark goes when its block is done with. Any left behind ends here, well after
        // the block: one block alone may hold 10,000 marks, so a count says nothing.
        self.in_flight_txs.write().await.retain(|_, submitted_at| {
            now.duration_since(*submitted_at).as_secs() < 2 * TX_TTL_SECS
        });

        // Evict from Stream A pool
        {
            let mut expired_hashes = Vec::new();
            {
                let pool = self.stream_a_pool.read().await;
                for pt in pool.iter() {
                    if now.duration_since(pt.submitted_at).as_secs() >= TX_TTL_SECS {
                        expired_hashes.push(pt.tx.hash);
                    }
                }
            }
            if !expired_hashes.is_empty() {
                let mut pool = self.stream_a_pool.write().await;
                let before = pool.len();
                pool.retain(|pt| now.duration_since(pt.submitted_at).as_secs() < TX_TTL_SECS);
                let evicted = before - pool.len();
                if evicted > 0 {
                    self.stream_a_pool_size
                        .fetch_sub(evicted, Ordering::Release);
                    // Remove expired hashes from pool_tx_hashes
                    let mut hashes = self.pool_tx_hashes.write().await;
                    for hash in &expired_hashes {
                        hashes.remove(hash);
                    }
                    debug!(
                        "ARC-008: Evicted {} expired transactions from Stream A pool",
                        evicted
                    );
                }
            }
        }

        // Evict from Stream B pool
        {
            let mut expired_hashes = Vec::new();
            {
                let pool = self.stream_b_pool.read().await;
                for pt in pool.iter() {
                    if now.duration_since(pt.submitted_at).as_secs() >= TX_TTL_SECS {
                        expired_hashes.push(pt.tx.hash);
                    }
                }
            }
            if !expired_hashes.is_empty() {
                let mut pool = self.stream_b_pool.write().await;
                let before = pool.len();
                pool.retain(|pt| now.duration_since(pt.submitted_at).as_secs() < TX_TTL_SECS);
                let evicted = before - pool.len();
                if evicted > 0 {
                    self.stream_b_pool_size
                        .fetch_sub(evicted, Ordering::Release);
                    let mut hashes = self.pool_tx_hashes.write().await;
                    for hash in &expired_hashes {
                        hashes.remove(hash);
                    }
                    debug!(
                        "ARC-008: Evicted {} expired transactions from Stream B pool",
                        evicted
                    );
                }
            }
        }

        // Evict from Stream C pool
        {
            let mut expired_hashes = Vec::new();
            {
                let pool = self.stream_c_pool.read().await;
                for pt in pool.iter() {
                    if now.duration_since(pt.submitted_at).as_secs() >= TX_TTL_SECS {
                        expired_hashes.push(pt.tx.hash);
                    }
                }
            }
            if !expired_hashes.is_empty() {
                let mut pool = self.stream_c_pool.write().await;
                let before = pool.len();
                pool.retain(|pt| now.duration_since(pt.submitted_at).as_secs() < TX_TTL_SECS);
                let evicted = before - pool.len();
                if evicted > 0 {
                    self.stream_c_pool_size
                        .fetch_sub(evicted, Ordering::Release);
                    let mut hashes = self.pool_tx_hashes.write().await;
                    for hash in &expired_hashes {
                        hashes.remove(hash);
                    }
                    debug!(
                        "ARC-008: Evicted {} expired transactions from Stream C pool",
                        evicted
                    );
                }
            }
        }

        // Evict from legacy pool
        {
            let mut expired_hashes = Vec::new();
            {
                let pool = self.tx_pool.read().await;
                for pt in pool.iter() {
                    if now.duration_since(pt.submitted_at).as_secs() >= TX_TTL_SECS {
                        expired_hashes.push(pt.tx.hash);
                    }
                }
            }
            if !expired_hashes.is_empty() {
                let mut pool = self.tx_pool.write().await;
                let before = pool.len();
                pool.retain(|pt| now.duration_since(pt.submitted_at).as_secs() < TX_TTL_SECS);
                let evicted = before - pool.len();
                if evicted > 0 {
                    self.tx_pool_size.fetch_sub(evicted, Ordering::Release);
                    let mut hashes = self.pool_tx_hashes.write().await;
                    for hash in &expired_hashes {
                        hashes.remove(hash);
                    }
                    debug!(
                        "ARC-008: Evicted {} expired transactions from legacy pool",
                        evicted
                    );
                }
            }
        }

        // Arrival times older than the pool TTL belong to transactions that are gone.
        let cutoff = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_sub(ARRIVAL_WINDOW_SECS);
        self.fairness_analyzer.write().await.clear_old_data(cutoff);
        self.ordering_context.write().await.prune_before(cutoff);

        // Queued transactions whose earlier nonce a peer's block applied go to the
        // pool first, so they are not cleaned up as stale below.
        self.promote_ready_future_txs().await;

        // ARC-008: Also clean up stale future-nonce transactions
        self.cleanup_stale_future_txs().await;
    }

    /// Move queued future-nonce transactions whose sender's nonce has caught up into
    /// the pool. This node's own blocks promote them as they apply, but a peer's
    /// block or a branch switch applies the earlier nonce without passing through
    /// this manager, and the queued transaction then waited until it expired.
    // shortcut: one chain read per queued sender on every template; batch the reads
    // if the future queue regularly holds thousands of senders.
    async fn promote_ready_future_txs(&self) {
        let senders: Vec<Address> = self
            .future_txs
            .read()
            .await
            .queues
            .keys()
            .copied()
            .collect();
        for sender in senders {
            self.promote_future_txs(sender).await;
        }
    }

    /// QUA-009: Add transaction directly to pool (internal helper)
    /// This bypasses nonce checking and is used for promoting future txs
    /// ARC-008: Implements fee-based eviction (lowest-fee-first when the pool is at a limit)
    /// Returns why, with the pools unchanged, if the pool is full and holds nothing
    /// cheaper, or holds one with the same sender and nonce that this one does not
    /// outbid. A transaction that goes in has its hash in `pool_tx_hashes`.
    async fn add_to_pool_inner(&self, pooled_tx: PooledTransaction) -> Result<(), &'static str> {
        // Route to a stream that is mining: Stream A in single-stream mode, else the
        // mining streams take turns, or the one with room if the other is full.
        // Stream C is never mined (peers reject its blocks), so nothing goes to its
        // pool.
        let mining = if self.single_stream_mode.load(Ordering::Acquire) {
            0b01
        } else {
            self.mining_streams.load(Ordering::Acquire)
        };
        let to_stream_a = match mining {
            0b10 => false,
            0b11 => {
                let a_full = self
                    .stream_a_pool
                    .read()
                    .await
                    .is_full(STREAM_A_POOL_LIMITS);
                let b_full = self
                    .stream_b_pool
                    .read()
                    .await
                    .is_full(STREAM_B_POOL_LIMITS);
                if a_full == b_full {
                    self.tx_distribution_counter
                        .fetch_add(1, Ordering::AcqRel)
                        .is_multiple_of(2)
                } else {
                    b_full
                }
            }
            _ => true,
        };
        // Both pools, A first, so that two transactions with one nonce cannot pass the
        // check below side by side.
        let mut pool_a = self.stream_a_pool.write().await;
        let mut pool_b = self.stream_b_pool.write().await;

        // Only one transaction per sender and nonce can apply, so a second one has to
        // replace the first. The higher fee keeps repeats from costing nothing.
        // shortcut: reads both pools for each add; index them by sender and nonce if
        // admission gets slow.
        let (hash, sender, nonce) = (pooled_tx.tx.hash, pooled_tx.tx.from, pooled_tx.tx.nonce);
        let same_nonce = |p: &PooledTransaction| p.tx.from == sender && p.tx.nonce == nonce;
        let mut waiting = pool_a.iter().chain(pool_b.iter()).filter(|p| same_nonce(p));
        if waiting.any(|p| pooled_tx.tx.fee <= p.tx.fee.saturating_add(p.tx.fee / 10)) {
            return Err(
                "a transaction with this nonce is waiting; replacing it takes a fee more than 10% higher",
            );
        }

        let (pool, pool_size, limits) = if to_stream_a {
            (&mut *pool_a, &self.stream_a_pool_size, STREAM_A_POOL_LIMITS)
        } else {
            (&mut *pool_b, &self.stream_b_pool_size, STREAM_B_POOL_LIMITS)
        };

        // ARC-008: At a limit of the pool, a new transaction needs cheaper ones to
        // replace. Checked under the pool's lock, so adds at once cannot pass it.
        let Some(evicted) = pool.make_room(&pooled_tx.tx, limits) else {
            return Err("pool full and the fee is not above the lowest in it");
        };
        pool_size.fetch_sub(evicted.len(), Ordering::Release);
        {
            let mut hashes = self.pool_tx_hashes.write().await;
            for (pool, size) in [
                (&mut *pool_a, &self.stream_a_pool_size),
                (&mut *pool_b, &self.stream_b_pool_size),
            ] {
                pool.retain(|p| {
                    let replaced = same_nonce(p);
                    if replaced {
                        hashes.remove(&p.tx.hash);
                        size.fetch_sub(1, Ordering::Release);
                    }
                    !replaced
                });
            }
            for tx in &evicted {
                hashes.remove(&tx.hash); // it may be sent again
            }
            hashes.insert(hash);
        }
        let mut pool = if to_stream_a { pool_a } else { pool_b };
        pool.push(pooled_tx);
        pool_size.fetch_add(1, Ordering::Release);

        debug!(
            "Transaction {} added to pool (nonce {})",
            hex::encode(&hash.0[..8]),
            nonce
        );
        Ok(())
    }

    /// QUA-009: Promote future-nonce transactions that are now executable
    /// Called after a transaction is added to pool or after block commit
    async fn promote_future_txs(&self, sender: Address) {
        let mut futures = self.future_txs.write().await;
        if futures.queue(&sender).is_none() {
            return;
        }
        let mut next_nonce = self.get_sender_nonce(sender).await;
        let mut promoted = 0;

        while let Some(pooled_tx) = futures.queue(&sender).and_then(|q| q.get(&next_nonce)) {
            // Refused, as with the pool full, it waits in the queue; the next template
            // tries again (`promote_ready_future_txs`).
            if self.add_to_pool_inner(pooled_tx.clone()).await.is_err() {
                break;
            }
            futures.remove(&sender, next_nonce);
            promoted += 1;
            next_nonce += 1;
        }

        if promoted > 0 {
            debug!(
                "Promoted {} future-nonce tx(s) for sender {} (starting at nonce {})",
                promoted,
                hex::encode(&sender.0[..8]),
                next_nonce - promoted as u64
            );
        }
    }

    /// QUA-009: Clean up stale future-nonce transactions (older than TTL)
    pub async fn cleanup_stale_future_txs(&self) {
        let mut futures = self.future_txs.write().await;
        let evicted_hashes = futures.remove_stale(Instant::now());

        // Clean up pool_tx_hashes for evicted transactions
        if !evicted_hashes.is_empty() {
            let mut pool_hashes = self.pool_tx_hashes.write().await;
            for hash in &evicted_hashes {
                pool_hashes.remove(hash);
            }
        }

        if !evicted_hashes.is_empty() {
            debug!(
                "Cleaned up {} stale future-nonce transactions",
                evicted_hashes.len()
            );
        }
    }

    /// The admission check, on a blocking thread and without the chain lock: a
    /// post-quantum signature check takes long enough to hold up a block waiting for
    /// the write lock, and it would stall the async worker it ran on.
    async fn precheck_off_lock(
        &self,
        rules: crate::blockchain::AdmissionRules,
        tx: Transaction,
    ) -> crate::error::BlockchainResult<Transaction> {
        let slot = tx_check_slots().acquire().await.map_err(|_| {
            crate::error::BlockchainError::Validation("signature checks closed".to_string())
        })?;
        #[cfg(test)]
        let before_check = self
            .before_signature_check
            .lock()
            .ok()
            .and_then(|mut hook| hook.take());
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            #[cfg(test)]
            if let Some(hook) = before_check {
                hook();
            }
            Blockchain::precheck_with(rules, &tx).map(|()| tx)
        })
        .await
        .unwrap_or_else(|e| {
            Err(crate::error::BlockchainError::Validation(format!(
                "signature check did not finish: {e}"
            )))
        })
    }

    /// Add transaction to pool
    pub async fn add_transaction(&self, tx: Transaction) -> crate::error::BlockchainResult<()> {
        // Mempool logging disabled to reduce console noise

        // Checks that need no signature come first. A relayed transaction refused for a
        // reason a peer could not know costs that peer nothing, so it must cost this node
        // a lookup, not a post-quantum signature check.
        //
        // A block can only take a transaction whose fee covers its base fee times
        // its gas limit, and no base fee is below the floor, so refuse anything that
        // could never be mined.
        if !covers_base_fee(&tx, MIN_BASE_FEE_PER_GAS) {
            return Err(crate::error::BlockchainError::Validation(format!(
                "fee {} below minimum base fee {} times gas limit {}",
                tx.fee, MIN_BASE_FEE_PER_GAS, tx.gas_limit
            )));
        }
        // A transaction declares at least the gas its data and signature cost, so the
        // gas a block declares, which sets the next base fee, follows the bytes it
        // carries. A block rule from Fork 6 on (TX-15), refused here at any height.
        // A peer on older code relays such transactions in good faith, so this costs
        // it nothing. One below the gas its signature scheme needs breaks an older
        // block rule, and the signature check below refuses it as invalid.
        let surcharge = signature_surcharge(&tx);
        let needed = data_and_signature_gas(&tx);
        let below_block_rule =
            surcharge > 0 && tx.gas_limit < NATIVE_TRANSFER_GAS.saturating_add(surcharge);
        if tx.gas_limit < needed && !below_block_rule {
            return Err(crate::error::BlockchainError::PoolRejected(format!(
                "gas limit {} is below the {} this transaction's data and signature need",
                tx.gas_limit, needed
            )));
        }
        if let (Some(max_fee), Some(tip)) = (tx.max_fee_per_gas, tx.max_priority_fee_per_gas) {
            if tip > max_fee {
                return Err(crate::error::BlockchainError::PoolRejected(format!(
                    "max priority fee per gas {tip} is above max fee per gas {max_fee}"
                )));
            }
        }
        if self.pool_tx_hashes.read().await.contains(&tx.hash) {
            return Err(crate::error::BlockchainError::PoolRejected(
                "duplicate transaction".to_string(),
            ));
        }
        let (balance, chain_nonce, rules) = {
            let chain = self.blockchain.read().await;
            (
                chain.get_balance(tx.from),
                chain.get_nonce(tx.from),
                chain.admission_rules(),
            )
        };
        // A place in the pool takes funds: without them, free keys naming any fee could
        // push paying transactions out of a full pool. This node may not have the block
        // that funds the sender yet, so it is no fault of a peer that relayed it.
        if balance < tx.value.saturating_add(tx.fee) {
            return Err(crate::error::BlockchainError::PoolRejected(
                "sender cannot pay the value and fee".to_string(),
            ));
        }
        if tx.nonce < chain_nonce {
            return Err(crate::error::BlockchainError::PoolRejected(
                "nonce too low".to_string(),
            ));
        }

        // Admission check: signature (post-quantum only), hash, chain ID and bounds.
        // Transactions arrive here from RPC and from gossip; nothing unchecked may be
        // relayed or offered to miners.
        let tx = self.precheck_off_lock(rules, tx).await?;

        // QUA-003: Check pool-level deduplication before insertion
        let tx_hash = tx.hash;
        {
            let mut pool_hashes = self.pool_tx_hashes.write().await;
            if !pool_hashes.insert(tx_hash) {
                debug!(
                    "Duplicate transaction {} rejected at pool insertion",
                    hex::encode(&tx_hash.0[..8])
                );
                return Err(crate::error::BlockchainError::PoolRejected(
                    "duplicate transaction".to_string(),
                ));
            }
        }

        // Arrival time, for fairness analysis and ordering. It is recorded only once
        // the pool or the future-nonce queue takes the transaction: both maps are
        // bounded, and a refused one would push out the record of one that waits.
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // QUA-009: Check nonce to determine if tx is ready or should be queued
        let expected_nonce = self.get_sender_nonce(tx.from).await;
        let sender = tx.from;

        if tx.nonce == expected_nonce {
            // Ready to execute - add to pool and promote any unblocked future txs
            if let Err(reason) = self.add_to_pool_inner(PooledTransaction::new(tx)).await {
                self.pool_tx_hashes.write().await.remove(&tx_hash);
                return Err(crate::error::BlockchainError::PoolRejected(
                    reason.to_string(),
                ));
            }
            self.record_arrival(tx_hash, timestamp).await;
            // Check if any future txs are now unblocked
            self.promote_future_txs(sender).await;
            return Ok(());
        } else if tx.nonce > expected_nonce
            && tx.nonce <= expected_nonce.saturating_add(MAX_FUTURE_NONCE_GAP)
        {
            // Future nonce within reasonable gap - queue it
            let mut futures = self.future_txs.write().await;
            let (queued, nonce_taken) = futures
                .queue(&sender)
                .map_or((0, false), |q| (q.len(), q.contains_key(&tx.nonce)));

            // Limit per-sender future queue to prevent memory abuse
            if queued >= MAX_FUTURE_TXS_PER_SENDER {
                // Remove from pool_tx_hashes since we're rejecting
                self.pool_tx_hashes.write().await.remove(&tx_hash);
                return Err(crate::error::BlockchainError::PoolRejected(
                    "too many future-nonce transactions queued for sender".to_string(),
                ));
            }

            // Check if this nonce is already queued
            if nonce_taken {
                self.pool_tx_hashes.write().await.remove(&tx_hash);
                return Err(crate::error::BlockchainError::PoolRejected(
                    "transaction with this nonce already queued".to_string(),
                ));
            }

            if !futures.has_room_for(&tx) {
                self.pool_tx_hashes.write().await.remove(&tx_hash);
                return Err(crate::error::BlockchainError::PoolRejected(
                    "future-nonce queue full".to_string(),
                ));
            }

            debug!(
                "Queued future-nonce tx from {} nonce {} (expected {})",
                hex::encode(&sender.0[..8]),
                tx.nonce,
                expected_nonce
            );
            futures.insert(PooledTransaction::new(tx));
            drop(futures);
            self.record_arrival(tx_hash, timestamp).await;
            return Ok(());
        } else if tx.nonce < expected_nonce {
            // Nonce too low - reject
            self.pool_tx_hashes.write().await.remove(&tx_hash);
            return Err(crate::error::BlockchainError::PoolRejected(
                "nonce too low".to_string(),
            ));
        } else {
            // Nonce too far ahead - reject
            self.pool_tx_hashes.write().await.remove(&tx_hash);
            return Err(crate::error::BlockchainError::PoolRejected(
                "nonce too far ahead".to_string(),
            ));
        }
    }

    /// Note when a transaction the pool or future queue took arrived.
    async fn record_arrival(&self, tx_hash: Hash, timestamp: u64) {
        self.fairness_analyzer
            .write()
            .await
            .record_transaction_arrival(tx_hash, timestamp);
        self.ordering_context
            .write()
            .await
            .record_arrival(tx_hash, timestamp);
    }

    /// Get fairness metrics for a block
    pub async fn get_fairness_metrics(&self, block: &Block) -> fairness::FairnessMetrics {
        let analyzer = self.fairness_analyzer.read().await;
        analyzer.analyze_block(block)
    }

    /// Get pending transactions count
    pub async fn pending_count(&self) -> usize {
        self.stream_a_pool_size.load(Ordering::Acquire)
            + self.stream_b_pool_size.load(Ordering::Acquire)
            + self.stream_c_pool_size.load(Ordering::Acquire)
    }

    /// Get mempool sizes for all streams (for Prometheus metrics)
    /// Returns (total, stream_a, stream_b, stream_c)
    pub fn get_mempool_sizes(&self) -> (usize, usize, usize, usize) {
        let stream_a = self.stream_a_pool_size.load(Ordering::Acquire);
        let stream_b = self.stream_b_pool_size.load(Ordering::Acquire);
        let stream_c = self.stream_c_pool_size.load(Ordering::Acquire);
        (stream_a + stream_b + stream_c, stream_a, stream_b, stream_c)
    }

    /// Get individual stream pool sizes (for direct access)
    pub fn get_stream_a_pool_size(&self) -> usize {
        self.stream_a_pool_size.load(Ordering::Acquire)
    }

    pub fn get_stream_b_pool_size(&self) -> usize {
        self.stream_b_pool_size.load(Ordering::Acquire)
    }

    pub fn get_stream_c_pool_size(&self) -> usize {
        self.stream_c_pool_size.load(Ordering::Acquire)
    }

    /// The pooled transactions a compact block's short IDs name, by short ID. Each
    /// pool gives at most a block's worth of bytes: past that the block is invalid.
    pub async fn transactions_by_short_id(
        &self,
        short_ids: &[[u8; 6]],
        nonce: u64,
    ) -> std::collections::HashMap<[u8; 6], Transaction> {
        let mut found = std::collections::HashMap::new();
        for pool in [
            &self.stream_a_pool,
            &self.stream_b_pool,
            &self.stream_c_pool,
        ] {
            let pool = pool.read().await;
            found.extend(crate::network::sync::find_transactions_by_short_ids(
                pool.iter().map(|pooled| &pooled.tx),
                short_ids,
                nonce,
                crate::blockchain::MAX_BLOCK_SIZE,
            ));
        }
        found
    }

    /// Which of `hashes` the pool holds, by its membership set (`pool_tx_hashes`):
    /// every transaction the pool admitted and has not dropped, queued future-nonce
    /// ones and ones in a block template not yet applied included. Compact block
    /// relay asks this for a block's transactions, one lookup each, instead of
    /// copying every pooled hash under the pool locks for each block.
    pub async fn pooled_among(
        &self,
        hashes: impl IntoIterator<Item = crate::types::Hash>,
    ) -> std::collections::HashSet<crate::types::Hash> {
        let pooled = self.pool_tx_hashes.read().await;
        hashes.into_iter().filter(|h| pooled.contains(h)).collect()
    }

    /// Get mempool transaction hashes as a HashSet (for compact block creation)
    ///
    /// Returns hashes from all pools (legacy + per-stream) for CompactBlock::from_block()
    /// QUA-004: Uses read locks for non-destructive iteration - no longer drains pools.
    pub async fn get_mempool_hashes(&self) -> std::collections::HashSet<crate::types::Hash> {
        let mut hashes = std::collections::HashSet::new();

        // Collect from legacy shared pool using read lock (non-destructive)
        let pool = self.tx_pool.read().await;
        for pooled in pool.iter() {
            hashes.insert(pooled.tx.hash);
        }
        drop(pool);

        // Collect from Stream A pool using read lock (non-destructive)
        let pool = self.stream_a_pool.read().await;
        for pooled in pool.iter() {
            hashes.insert(pooled.tx.hash);
        }
        drop(pool);

        // Collect from Stream B pool using read lock (non-destructive)
        let pool = self.stream_b_pool.read().await;
        for pooled in pool.iter() {
            hashes.insert(pooled.tx.hash);
        }
        drop(pool);

        // Collect from Stream C pool using read lock (non-destructive)
        let pool = self.stream_c_pool.read().await;
        for pooled in pool.iter() {
            hashes.insert(pooled.tx.hash);
        }
        drop(pool);

        hashes
    }

    /// Start mining all streams (A and B). Stream C is not mined: it has no proof
    /// of work, and peers reject its blocks.
    pub async fn start_mining(&self) {
        self.start_mining_streams(true, true).await;
    }

    /// Start mining with only Stream A (single-stream mode)
    /// This reduces CPU usage significantly - useful for resource-constrained VPS
    pub async fn start_mining_single_stream(&self) {
        info!("Starting single-stream mining (Stream A only)");
        info!("This mode reduces CPU usage by ~66%");
        // Task 50: Enable single-stream mode for TX distribution. Only when this
        // start goes ahead: a node already mining both streams keeps routing to both.
        if self.start_mining_streams(true, false).await {
            self.single_stream_mode.store(true, Ordering::Release);
        }
    }

    /// Start mining again after `stop_mining`, with the streams this node mined
    /// before: a single-stream node stays on Stream A. A node that never mined
    /// starts both streams. Does nothing while mining runs.
    pub async fn resume_mining(&self) -> bool {
        let streams = self.mining_streams.load(Ordering::Acquire);
        self.start_mining_streams(streams & 0b01 != 0, streams & 0b10 != 0)
            .await
    }

    /// Start mining specific streams
    /// stream_a: ASIC mining (Blake3, 10s blocks, 50 IDAG reward)
    /// stream_b: CPU mining (Argon2d, 5s blocks, 25 IDAG reward); GPU planned
    /// New transactions go only to the pools of the streams started here.
    ///
    /// One set of mining loops runs at a time: while mining is on this does
    /// nothing and returns false. It returns true when it started the loops.
    pub async fn start_mining_streams(&self, stream_a: bool, stream_b: bool) -> bool {
        // Checked and set under one lock, so two starts at once cannot both go ahead.
        let generation = {
            let mut is_mining = self.is_mining.write().await;
            if *is_mining {
                info!("Mining is already running; start ignored");
                return false;
            }
            *is_mining = true;
            // Loops of an earlier start that have not yet seen its stop exit on this.
            self.mining_generation.fetch_add(1, Ordering::AcqRel) + 1
        };
        self.mining_streams.store(
            u8::from(stream_a) | (u8::from(stream_b) << 1),
            Ordering::Release,
        );

        // Clone the MiningManager for each enabled stream
        if stream_a {
            let self_a = self.clone_for_mining();
            let running = MiningTaskGuard::new(&self.mining_tasks);
            tokio::spawn(async move {
                let _running = running;
                self_a.mine_stream_a(generation).await;
            });
        } else {
            warn!("Stream A disabled");
        }

        if stream_b {
            let self_b = self.clone_for_mining();
            let running = MiningTaskGuard::new(&self.mining_tasks);
            tokio::spawn(async move {
                let _running = running;
                self_b.mine_stream_b(generation).await;
            });
        } else {
            warn!("Stream B disabled");
        }

        // Spawn background pruning task
        let blockchain_prune = self.blockchain.clone();
        let is_mining_prune = self.is_mining.clone();
        let generation_prune = self.mining_generation.clone();
        let prune_interval = self.prune_interval_secs;
        let keep_red = self.keep_red_blocks;
        let batch_size = self.prune_batch_size;
        let running = MiningTaskGuard::new(&self.mining_tasks);

        tokio::spawn(async move {
            let _running = running;
            let mut interval = tokio::time::interval(Duration::from_secs(prune_interval));
            let mut last_pruned_height: u64 = 0;

            loop {
                interval.tick().await;

                // Check if mining is still active, and still this start's
                if !*is_mining_prune.read().await
                    || generation_prune.load(Ordering::Acquire) != generation
                {
                    break;
                }

                let start_time = std::time::Instant::now();
                let mut blocks_pruned: usize = 0;
                let mut bytes_freed: usize = 0;

                // Step 1: Get finalized height and current height
                let (finalized_height, current_height) = {
                    let blockchain = blockchain_prune.read().await;
                    let finalized = blockchain
                        .get_finalized_block_number()
                        .unwrap_or(None)
                        .unwrap_or(0);
                    let current = blockchain.latest_block_number();
                    (finalized, current)
                };

                // Skip if no finalized blocks yet or no progress since last prune
                if finalized_height == 0 || finalized_height <= last_pruned_height {
                    debug!(
                        "Pruning cycle: no new finalized blocks (finalized: {}, last_pruned: {})",
                        finalized_height, last_pruned_height
                    );
                    continue;
                }

                // Step 2: evict old blocks from GhostDAG's storage cache (memory only)
                if !keep_red {
                    let blockchain = blockchain_prune.read().await;
                    if let Some(dag) = blockchain.ghostdag() {
                        if let Ok(mut dag) = dag.try_write() {
                            dag.evict_old_cached_blocks(current_height);
                        }
                    }
                }

                // Step 3: Sled disk pruning - delete red blocks below finality
                // Only if keep_red is false
                if !keep_red {
                    // Blocks between last_pruned_height and finalized_height that
                    // GhostDAG marks red (never blue blocks that left its memory window)
                    let red_blocks = {
                        let blockchain = blockchain_prune.read().await;
                        blockchain.red_blocks_to_prune(last_pruned_height, finalized_height)
                    };

                    for chunk in red_blocks.chunks(batch_size) {
                        let hashes_to_delete = chunk.to_vec();

                        // Delete in spawn_blocking to avoid starving tokio
                        if !hashes_to_delete.is_empty() {
                            let blockchain_clone = blockchain_prune.clone();
                            let deleted = tokio::task::spawn_blocking(move || {
                                let mut count = 0usize;
                                let mut freed = 0usize;

                                // Use block_in_place pattern for accessing blockchain from blocking context
                                let rt = tokio::runtime::Handle::current();
                                let blockchain = rt.block_on(blockchain_clone.read());

                                for (hash, size) in &hashes_to_delete {
                                    if blockchain.delete_block_from_storage(hash).unwrap_or(false) {
                                        count += 1;
                                        freed += size;
                                    }
                                }
                                (count, freed)
                            })
                            .await
                            .unwrap_or((0, 0));

                            blocks_pruned += deleted.0;
                            bytes_freed += deleted.1;
                        }

                        // Yield between batches
                        tokio::task::yield_now().await;
                    }
                }

                last_pruned_height = finalized_height;

                let duration = start_time.elapsed();
                if blocks_pruned > 0 {
                    info!(
                        "Pruning cycle: {} red blocks deleted, ~{} bytes freed, took {:?} (finalized height: {})",
                        blocks_pruned, bytes_freed, duration, finalized_height
                    );
                } else {
                    debug!(
                        "Pruning cycle: no red blocks to prune (finalized height: {}, took {:?})",
                        finalized_height, duration
                    );
                }
            }
        });

        info!(
            "Background pruning task started (interval: {}s, keep_red_blocks: {}, batch_size: {})",
            prune_interval, keep_red, batch_size
        );
        true
    }

    /// Whether the loops of start `generation` should keep running: mining is on
    /// and no later start has replaced them.
    async fn still_mining(&self, generation: u64) -> bool {
        *self.is_mining.read().await && self.mining_generation.load(Ordering::Acquire) == generation
    }

    /// Mining loops (stream and pruning tasks) running now.
    #[cfg(test)]
    pub(crate) fn running_mining_tasks(&self) -> usize {
        self.mining_tasks.load(Ordering::Acquire)
    }

    /// Stop mining
    pub async fn stop_mining(&self) {
        *self.is_mining.write().await = false;
    }

    /// SYNC-001: Pause mining during Initial Block Download (IBD)
    /// This prevents locally-mined blocks from creating DAG tips that
    /// diverge from the peer's chain, which would cause all synced blocks
    /// to become orphans.
    pub fn pause_for_sync(&self, current: u64) {
        self.syncing.begin(current);
        info!("Mining paused during initial block download");
    }

    /// SYNC-001: End a sync session started with `pause_for_sync`. Mining resumes
    /// once no session is open, unless `failed`: a session that found the peer
    /// ahead and stopped short of its tip holds mining for `SYNC_RETRY_HOLD`.
    pub fn resume_after_sync(&self, failed: bool) {
        let now = unix_now_ms();
        self.syncing.end(failed, now);
        if failed {
            info!(
                "Sync stopped short: mining stays paused for {}s",
                SYNC_RETRY_HOLD.as_secs()
            );
        } else if !self.syncing.is_paused(now) {
            info!("Mining resumed after sync complete");
        }
    }

    /// SYNC-001: Keep mining paused for at least `duration` from now.
    pub fn hold_mining_for(&self, duration: Duration) {
        self.syncing
            .hold_until(unix_now_ms() + duration.as_millis() as u64);
    }

    /// A sync session paused for sync downloaded a block numbered `number`.
    pub fn sync_saw_block(&self, number: u64) {
        self.syncing.saw_block(number);
    }

    /// While this node is catching up (a sync session has paused mining): the
    /// block number it started from and the highest it has downloaded.
    pub fn sync_progress(&self) -> Option<(u64, u64)> {
        self.syncing.progress()
    }

    /// SYNC-001: Whether mining is paused for sync
    pub fn is_syncing(&self) -> bool {
        self.syncing.is_paused(unix_now_ms())
    }

    /// Check if mining is active
    pub fn is_mining(&self) -> &Arc<RwLock<bool>> {
        &self.is_mining
    }

    /// BPR-004: Request graceful shutdown of mining operations
    pub fn shutdown(&self) {
        info!("Mining shutdown requested");
        self.shutdown_token.store(true, Ordering::Relaxed);
    }

    /// Mine Stream A blocks (ASIC, 10s blocks, 10,000 txs, 50 IDAG reward)
    /// ACTUAL PROOF-OF-WORK IMPLEMENTATION (not timer-based)
    async fn mine_stream_a(&self, generation: u64) {
        debug!("Stream A: Starting mining loop");
        // Stagger startup to avoid lock contention
        sleep(Duration::from_millis(100)).await;

        while self.still_mining(generation).await {
            // BPR-004: Check for shutdown signal
            if self.shutdown_token.load(Ordering::Relaxed) {
                info!("Mining stream A shutting down gracefully");
                break;
            }

            // SYNC-001: Check if we're syncing - skip mining to prevent DAG tip contamination
            if self.is_syncing() {
                debug!("Stream A: Skipping mining round - sync in progress");
                sleep(Duration::from_millis(100)).await;
                continue;
            }

            // Wait for blockchain to be loaded before mining
            {
                let bc = self.blockchain.read().await;
                if !bc.is_ready() {
                    drop(bc);
                    sleep(Duration::from_millis(500)).await;
                    continue;
                }
            }

            // ARC-008: Evict expired transactions before assembling block
            self.evict_expired_transactions().await;

            // eprintln!("🔄 Stream Loop iteration");

            let mut txs = {
                // Task 50: Pop transactions from Stream A's dedicated pool
                // ERR-005: Check TTL at dequeue time
                // QUA-004: Use write lock to drain transactions from front of Vec
                // BPR-005: Sort by fee descending (highest fee first) for priority ordering
                let now = Instant::now();
                let count = self
                    .stream_a_pool_size
                    .load(Ordering::Acquire)
                    .min(STREAM_A_MAX_TXS);
                if count > 0 {
                    debug!("Stream A: Found {} txs in pool", count);
                }
                let mut txs = Vec::with_capacity(count);

                // Drain up to count transactions from front of pool
                // ERR-005: Skip expired transactions at dequeue time
                // SEC-015: Skip transactions already in-flight in another stream
                // Task #24: Collect cross-stream cleanup hashes before dropping lock
                let mut to_cleanup: Vec<Hash> = Vec::new();
                {
                    let mut pool = self.stream_a_pool.write().await;

                    // BPR-005: highest rank first. `pop()` takes from the end in O(1)
                    // and keeps the order (`swap_remove(0)` moved the lowest fee
                    // to the front, so every pick after the first was the cheapest).
                    sort_highest_rank_last(&mut pool.txs);

                    let mut drained = 0;
                    while drained < count {
                        let Some(pooled) = pool.pop() else { break };
                        let tx_hash = pooled.tx.hash;
                        if pooled.is_expired(now) {
                            warn!(
                                "Stream A: Transaction {} expired after {}s, dropping",
                                hex::encode(tx_hash),
                                now.duration_since(pooled.submitted_at).as_secs()
                            );
                            self.stream_a_pool_size.fetch_sub(1, Ordering::Release);
                            // QUA-003: Remove from pool membership set on expiry
                            self.pool_tx_hashes.write().await.remove(&tx_hash);
                            continue; // Skip expired transaction
                        }

                        // SEC-015: Check if transaction is already being assembled by another stream
                        {
                            let mut in_flight = self.in_flight_txs.write().await;
                            if in_flight.insert(tx_hash, pooled.submitted_at).is_some() {
                                // Transaction already being assembled by another stream — skip it
                                debug!("Stream A: Skipping transaction {} — already in-flight in another stream", hex::encode(&tx_hash.0[..8]));
                                self.stream_a_pool_size.fetch_sub(1, Ordering::Release);
                                // QUA-003: Remove from pool membership set since it's being handled by another stream
                                self.pool_tx_hashes.write().await.remove(&tx_hash);
                                continue;
                            }
                        }

                        // Collect hash for cross-stream cleanup after dropping pool lock
                        to_cleanup.push(tx_hash);

                        debug!("Stream A: pulling tx {:?}", tx_hash);
                        txs.push(pooled.tx);
                        self.stream_a_pool_size.fetch_sub(1, Ordering::Release);
                        // QUA-003: Remove from pool membership set on successful dequeue
                        self.pool_tx_hashes.write().await.remove(&tx_hash);
                        drained += 1;
                    }
                } // pool lock dropped here

                // Task #24: Cross-stream cleanup after dropping stream A pool lock
                // SEC-015: Remove from other stream pools to prevent cross-stream double-inclusion
                if !to_cleanup.is_empty() {
                    let cleanup_set: HashSet<Hash> = to_cleanup.iter().copied().collect();
                    {
                        let mut b_pool = self.stream_b_pool.write().await;
                        let before = b_pool.len();
                        b_pool.retain(|p| !cleanup_set.contains(&p.tx.hash));
                        let removed = before - b_pool.len();
                        if removed > 0 {
                            self.stream_b_pool_size
                                .fetch_sub(removed, Ordering::Release);
                        }
                    }
                    {
                        let mut c_pool = self.stream_c_pool.write().await;
                        let before = c_pool.len();
                        c_pool.retain(|p| !cleanup_set.contains(&p.tx.hash));
                        let removed = before - c_pool.len();
                        if removed > 0 {
                            self.stream_c_pool_size
                                .fetch_sub(removed, Ordering::Release);
                        }
                    }
                }

                // Apply ordering policy if we have transactions
                if !txs.is_empty() {
                    let policy = *self.ordering_policy.read().await;
                    // PER-003: Update atomic timestamp without lock
                    self.last_update_time.store(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64,
                        Ordering::Relaxed,
                    );
                    match tokio::time::timeout(
                        Duration::from_millis(10),
                        self.ordering_context.write(),
                    )
                    .await
                    {
                        Ok(mut context) => {
                            txs = ordering::order_transactions(txs, policy, &mut context);
                        }
                        Err(_) => {
                            let mut temp_context = ordering::OrderingContext::new();
                            txs = ordering::order_transactions(txs, policy, &mut temp_context);
                        }
                    }
                }

                txs
            };

            // Use GhostDAG tips for parent selection if available, otherwise fall back to parent coordinator
            let parent_hashes = if let Some(ref ghostdag) = self.ghostdag {
                // The best tips by fork choice, up to the parent cap. The chain's
                // tip set answers without scanning every block.
                let max_parents = ghostdag.read().await.max_parents();
                let tips = self.blockchain.read().await.ranked_tips(max_parents);

                if tips.is_empty() {
                    // GhostDAG has no tips yet, fall back to parent coordinator
                    self.parent_coordinator
                        .select_parents(&self.blockchain, StreamType::StreamA)
                        .await
                } else {
                    // Use GhostDAG tips as parents
                    tips
                }
            } else {
                // GhostDAG not set, use parent coordinator (backward compatible)
                self.parent_coordinator
                    .select_parents(&self.blockchain, StreamType::StreamA)
                    .await
            };
            // D3c: leave out tips the merge bounds would refuse, so no tip, honest
            // or planted, can make this block invalid.
            let parent_hashes = self
                .blockchain
                .read()
                .await
                .mergeable_parents(&parent_hashes);
            if parent_hashes.is_empty() {
                // No parents available yet (GhostDAG not ready or chain empty)
                self.requeue(&txs, StreamType::StreamA).await;
                sleep(Duration::from_millis(200)).await;
                continue;
            }
            // D1: the difficulty is fixed by the parents' ancestry (LWMA), not chosen here,
            // and the number is the highest parent's plus one. None means an ancestor is
            // not available locally; retry like invalid parents.
            // Fork 1: the header commits the work these parents give at that difficulty.
            // H-2: and the state digest of its selected parent.
            let (
                expected_difficulty,
                expected_number,
                expected_base_fee,
                expected_work,
                expected_state_root,
            ) = {
                let chain = self.blockchain.read().await;
                let difficulty = chain.expected_difficulty(&parent_hashes, StreamType::StreamA);
                (
                    difficulty,
                    chain.expected_block_number(&parent_hashes),
                    chain.expected_base_fee(&parent_hashes, StreamType::StreamA),
                    difficulty.and_then(|d| {
                        chain.expected_cumulative_work(&parent_hashes, StreamType::StreamA, d)
                    }),
                    chain.expected_state_root(&parent_hashes),
                )
            };
            if !parent_hashes.is_empty() {
                let valid = self
                    .parent_coordinator
                    .are_parents_valid(&self.blockchain, &parent_hashes)
                    .await
                    && expected_difficulty.is_some()
                    && expected_number.is_some()
                    && expected_base_fee.is_some()
                    && expected_work.is_some()
                    && expected_state_root.is_some();
                if !valid {
                    self.requeue(&txs, StreamType::StreamA).await;
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
            let (
                Some(difficulty),
                Some(block_number),
                Some(base_fee),
                Some(cumulative_work),
                Some(state_root),
            ) = (
                expected_difficulty,
                expected_number,
                expected_base_fee,
                expected_work,
                expected_state_root,
            )
            else {
                continue; // unreachable: checked with the parents above
            };

            let mut header_template = BlockHeader::new(
                parent_hashes.clone(),
                block_number,
                StreamType::StreamA,
                difficulty,
                base_fee,
            );
            header_template.cumulative_work = cumulative_work;
            header_template.state_root = state_root;
            header_template.hash_version = self
                .blockchain
                .read()
                .await
                .forks()
                .rules_version(block_number);
            header_template.coinbase = self.miner_address; // D2: every node pays the reward here
            if let Some(ref keypair) = self.dilithium_keypair {
                // Committed before the work, so no relayer can re-sign with another key.
                header_template.miner_key_hash =
                    BlockHeader::miner_key_hash_for(keypair.public_key());
            }
            self.stamp_not_before_median_time_past(&mut header_template)
                .await;
            let header_template_clone = header_template.clone(); // preserve timestamp for final header

            debug!(
                "Stream A: assembling candidate block #{}, txs: {}",
                block_number,
                txs.len()
            );

            // Pre-PoW block size validation - prevent wasted mining on oversized blocks
            // QUA-006 + ARC-008: Use shared trim helper with O(log n) binary search
            txs = self
                .take_for_template(txs, StreamType::StreamA, base_fee, &parent_hashes)
                .await;
            txs = self
                .trim_to_block_size(&header_template_clone, txs, StreamType::StreamA, "Stream A")
                .await;
            // The proof of work commits to the trimmed transactions and their witnesses
            let transactions_root = pow::transactions_commitment(&txs);

            // MINE THE BLOCK - ACTUAL PROOF-OF-WORK
            // Mine for at most STREAM_A_TEMPLATE_REFRESH, then rebuild the template so
            // the block names the newest tips (D3c: stale Stream A blocks caused branch
            // switches). A random start avoids repeating nonces if the template is unchanged.

            // Run mining in a blocking task (PoW is CPU-intensive)
            let start_nonce = rand::random::<u64>();
            let mining_result = tokio::task::spawn_blocking(move || {
                pow::mine_stream_a_until(
                    &header_template,
                    &transactions_root,
                    start_nonce,
                    std::time::Instant::now() + STREAM_A_TEMPLATE_REFRESH,
                )
            })
            .await;

            match mining_result {
                Ok(Some((nonce, block_hash))) => {
                    // Mining successful! Create block with found nonce
                    let mut header = header_template_clone.clone();
                    header.nonce = nonce; // keep original timestamp used during PoW
                    let mut block = Block::new(header, txs.clone());

                    // Use the mined hash (from PoW) instead of calculated hash
                    // This ensures the hash matches what was actually mined
                    block.hash = block_hash;

                    // PQ Signature: sign the block header with the ML-DSA-87 key
                    if let Some(ref dilithium_keypair) = self.dilithium_keypair {
                        let (purpose, message) = block.miner_signed_message();
                        match dilithium_keypair.sign(purpose, &message) {
                            Ok(pq_sig) => {
                                block.header.pq_signature = Some(pq_sig);
                                debug!("Stream A: Block {} signed with ML-DSA-87", block_number);
                            }
                            Err(e) => {
                                error!("SEC: Failed to sign block with ML-DSA-87: {}", e);
                            }
                        }
                    }

                    // Send block to processor
                    let _ = self.block_sender.send(BlockSubmission {
                        block,
                        stream_type: StreamType::StreamA,
                        reward: STREAM_A_REWARD,
                        fees: 0,
                    });

                    // Mining stream logging disabled

                    // Block time tracking disabled

                    // Prevent lock starvation in dev mode
                    sleep(Duration::from_millis(100)).await;
                }
                Ok(None) => {
                    debug!(
                        "Stream A: no solution for block #{} in this round; rebuilding the template",
                        block_number
                    );
                    self.requeue(&txs, StreamType::StreamA).await;
                    // Minimal pause; the outer loop builds a fresh template
                    sleep(Duration::from_millis(10)).await;
                }
                Err(e) => {
                    error!("Stream A: Mining error: {:?}", e);
                    self.requeue(&txs, StreamType::StreamA).await;
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// Mine Stream B blocks (CPU, 1s blocks, 5,000 txs, 25 IDAG reward) — GPU via OpenCL planned
    /// ACTUAL PROOF-OF-WORK IMPLEMENTATION (not timer-based)
    async fn mine_stream_b(&self, generation: u64) {
        debug!("Stream B: Starting mining loop");
        // Stagger startup to avoid lock contention
        sleep(Duration::from_millis(200)).await;

        while self.still_mining(generation).await {
            // BPR-004: Check for shutdown signal
            if self.shutdown_token.load(Ordering::Relaxed) {
                info!("Mining stream B shutting down gracefully");
                break;
            }

            // SYNC-001: Check if we're syncing - skip mining to prevent DAG tip contamination
            if self.is_syncing() {
                debug!("Stream B: Skipping mining round - sync in progress");
                sleep(Duration::from_millis(100)).await;
                continue;
            }

            // Wait for blockchain to be loaded before mining
            {
                let bc = self.blockchain.read().await;
                if !bc.is_ready() {
                    drop(bc);
                    sleep(Duration::from_millis(500)).await;
                    continue;
                }
            }

            // ARC-008: Evict expired transactions before assembling block
            self.evict_expired_transactions().await;

            debug!("Stream B: Loop iteration (checking for txs)");
            let _mining_start = Instant::now();
            let mut txs = {
                // Task 50: Pop transactions from Stream B's dedicated pool
                // ERR-005: Check TTL at dequeue time
                // QUA-004: Use write lock to drain transactions from front of Vec
                // BPR-005: Sort by fee descending (highest fee first) for priority ordering
                let now = Instant::now();
                let count = self
                    .stream_b_pool_size
                    .load(Ordering::Acquire)
                    .min(STREAM_B_MAX_TXS);
                if count > 0 {
                    debug!("Stream B: Found {} txs in pool", count);
                }
                let mut txs = Vec::with_capacity(count);

                // Drain up to count transactions from front of pool
                // ERR-005: Skip expired transactions at dequeue time
                // SEC-015: Skip transactions already in-flight in another stream
                // Task #24: Collect cross-stream cleanup hashes before dropping lock
                let mut to_cleanup: Vec<Hash> = Vec::new();
                {
                    let mut pool = self.stream_b_pool.write().await;

                    // BPR-005: highest rank first. `pop()` takes from the end in O(1)
                    // and keeps the order (`swap_remove(0)` moved the lowest fee
                    // to the front, so every pick after the first was the cheapest).
                    sort_highest_rank_last(&mut pool.txs);

                    let mut drained = 0;
                    while drained < count {
                        let Some(pooled) = pool.pop() else { break };
                        let tx_hash = pooled.tx.hash;
                        if pooled.is_expired(now) {
                            warn!(
                                "Stream B: Transaction {} expired after {}s, dropping",
                                hex::encode(tx_hash),
                                now.duration_since(pooled.submitted_at).as_secs()
                            );
                            self.stream_b_pool_size.fetch_sub(1, Ordering::Release);
                            // QUA-003: Remove from pool membership set on expiry
                            self.pool_tx_hashes.write().await.remove(&tx_hash);
                            continue; // Skip expired transaction
                        }

                        // SEC-015: Check if transaction is already being assembled by another stream
                        {
                            let mut in_flight = self.in_flight_txs.write().await;
                            if in_flight.insert(tx_hash, pooled.submitted_at).is_some() {
                                // Transaction already being assembled by another stream — skip it
                                debug!("Stream B: Skipping transaction {} — already in-flight in another stream", hex::encode(&tx_hash.0[..8]));
                                self.stream_b_pool_size.fetch_sub(1, Ordering::Release);
                                // QUA-003: Remove from pool membership set since it's being handled by another stream
                                self.pool_tx_hashes.write().await.remove(&tx_hash);
                                continue;
                            }
                        }

                        // Collect hash for cross-stream cleanup after dropping pool lock
                        to_cleanup.push(tx_hash);

                        debug!("Stream B: pulling tx {:?}", tx_hash);
                        txs.push(pooled.tx);
                        self.stream_b_pool_size.fetch_sub(1, Ordering::Release);
                        // QUA-003: Remove from pool membership set on successful dequeue
                        self.pool_tx_hashes.write().await.remove(&tx_hash);
                        drained += 1;
                    }
                } // pool lock dropped here

                // Task #24: Cross-stream cleanup after dropping stream B pool lock
                // SEC-015: Remove from other stream pools to prevent cross-stream double-inclusion
                if !to_cleanup.is_empty() {
                    let cleanup_set: HashSet<Hash> = to_cleanup.iter().copied().collect();
                    {
                        let mut a_pool = self.stream_a_pool.write().await;
                        let before = a_pool.len();
                        a_pool.retain(|p| !cleanup_set.contains(&p.tx.hash));
                        let removed = before - a_pool.len();
                        if removed > 0 {
                            self.stream_a_pool_size
                                .fetch_sub(removed, Ordering::Release);
                        }
                    }
                    {
                        let mut c_pool = self.stream_c_pool.write().await;
                        let before = c_pool.len();
                        c_pool.retain(|p| !cleanup_set.contains(&p.tx.hash));
                        let removed = before - c_pool.len();
                        if removed > 0 {
                            self.stream_c_pool_size
                                .fetch_sub(removed, Ordering::Release);
                        }
                    }
                }

                // Apply ordering policy if we have transactions
                // Use try_write to avoid deadlock - if context is busy, skip ordering update
                if !txs.is_empty() {
                    let policy = *self.ordering_policy.read().await;
                    // PER-003: Update atomic timestamp without lock
                    self.last_update_time.store(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64,
                        Ordering::Relaxed,
                    );
                    // Use timeout to avoid deadlock - if context is busy, skip update
                    match tokio::time::timeout(
                        Duration::from_millis(10),
                        self.ordering_context.write(),
                    )
                    .await
                    {
                        Ok(mut context) => {
                            txs = ordering::order_transactions(txs, policy, &mut context);
                        }
                        Err(_) => {
                            // Context is busy, order without updating context (non-critical)
                            let mut temp_context = ordering::OrderingContext::new();
                            txs = ordering::order_transactions(txs, policy, &mut temp_context);
                        }
                    }
                }

                txs
            };

            let parent_hashes = if let Some(ref ghostdag) = self.ghostdag {
                // The best tips by fork choice, up to the parent cap. The chain's
                // tip set answers without scanning every block.
                let max_parents = ghostdag.read().await.max_parents();
                let tips = self.blockchain.read().await.ranked_tips(max_parents);
                if tips.is_empty() {
                    self.parent_coordinator
                        .select_parents(&self.blockchain, StreamType::StreamB)
                        .await
                } else {
                    tips
                }
            } else {
                self.parent_coordinator
                    .select_parents(&self.blockchain, StreamType::StreamB)
                    .await
            };
            // D3c: leave out tips the merge bounds would refuse, so no tip, honest
            // or planted, can make this block invalid.
            let parent_hashes = self
                .blockchain
                .read()
                .await
                .mergeable_parents(&parent_hashes);
            if parent_hashes.is_empty() {
                // No parents available yet (GhostDAG not ready or chain empty)
                self.requeue(&txs, StreamType::StreamB).await;
                sleep(Duration::from_millis(200)).await;
                continue;
            }
            // D1: the difficulty is fixed by the parents' ancestry (LWMA), not chosen here,
            // and the number is the highest parent's plus one. None means an ancestor is
            // not available locally; retry like invalid parents.
            // Fork 1: the header commits the work these parents give at that difficulty.
            // H-2: and the state digest of its selected parent.
            let (
                expected_difficulty,
                expected_number,
                expected_base_fee,
                expected_work,
                expected_state_root,
            ) = {
                let chain = self.blockchain.read().await;
                let difficulty = chain.expected_difficulty(&parent_hashes, StreamType::StreamB);
                (
                    difficulty,
                    chain.expected_block_number(&parent_hashes),
                    chain.expected_base_fee(&parent_hashes, StreamType::StreamB),
                    difficulty.and_then(|d| {
                        chain.expected_cumulative_work(&parent_hashes, StreamType::StreamB, d)
                    }),
                    chain.expected_state_root(&parent_hashes),
                )
            };
            if !parent_hashes.is_empty() {
                let valid = self
                    .parent_coordinator
                    .are_parents_valid(&self.blockchain, &parent_hashes)
                    .await
                    && expected_difficulty.is_some()
                    && expected_number.is_some()
                    && expected_base_fee.is_some()
                    && expected_work.is_some()
                    && expected_state_root.is_some();
                if !valid {
                    self.requeue(&txs, StreamType::StreamB).await;
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
            let (
                Some(difficulty),
                Some(block_number),
                Some(base_fee),
                Some(cumulative_work),
                Some(state_root),
            ) = (
                expected_difficulty,
                expected_number,
                expected_base_fee,
                expected_work,
                expected_state_root,
            )
            else {
                continue; // unreachable: checked with the parents above
            };

            let mut header_template = BlockHeader::new(
                parent_hashes.clone(),
                block_number,
                StreamType::StreamB,
                difficulty,
                base_fee,
            );
            header_template.cumulative_work = cumulative_work;
            header_template.state_root = state_root;
            header_template.hash_version = self
                .blockchain
                .read()
                .await
                .forks()
                .rules_version(block_number);
            header_template.coinbase = self.miner_address; // D2: every node pays the reward here
            if let Some(ref keypair) = self.dilithium_keypair {
                // Committed before the work, so no relayer can re-sign with another key.
                header_template.miner_key_hash =
                    BlockHeader::miner_key_hash_for(keypair.public_key());
            }
            self.stamp_not_before_median_time_past(&mut header_template)
                .await;
            let header_template_clone = header_template.clone();

            // Pre-PoW block size validation - prevent wasted mining on oversized blocks
            // QUA-006 + ARC-008: Use shared trim helper with O(log n) binary search
            txs = self
                .take_for_template(txs, StreamType::StreamB, base_fee, &parent_hashes)
                .await;
            txs = self
                .trim_to_block_size(&header_template_clone, txs, StreamType::StreamB, "Stream B")
                .await;
            // The proof of work commits to the trimmed transactions and their witnesses
            let transactions_root = pow::transactions_commitment(&txs);

            // MINE THE BLOCK - ACTUAL PROOF-OF-WORK using configured mining backend
            // Mining stream logging disabled

            // Clone the backend Arc for use in spawn_blocking
            let backend = self.mining_backend.clone();
            let mining_result = tokio::task::spawn_blocking(move || {
                backend.mine(&header_template, &transactions_root, None)
            })
            .await;

            match mining_result {
                Ok(Some((nonce, block_hash))) => {
                    // Mining successful!
                    let mut header = header_template_clone.clone();
                    header.nonce = nonce;
                    // The mined hash: recomputing it would cost another Stream B hash.
                    let mut block = Block::with_hash(header, txs.clone(), block_hash);

                    // PQ Signature: sign the block header with the ML-DSA-87 key
                    if let Some(ref dilithium_keypair) = self.dilithium_keypair {
                        let (purpose, message) = block.miner_signed_message();
                        match dilithium_keypair.sign(purpose, &message) {
                            Ok(pq_sig) => {
                                block.header.pq_signature = Some(pq_sig);
                                debug!("Stream B: Block {} signed with ML-DSA-87", block_number);
                            }
                            Err(e) => {
                                error!("SEC: Failed to sign block with ML-DSA-87: {}", e);
                            }
                        }
                    }

                    let _ = self.block_sender.send(BlockSubmission {
                        block,
                        stream_type: StreamType::StreamB,
                        reward: STREAM_B_REWARD,
                        fees: 0,
                    });

                    // Mining stream logging disabled

                    // Block time tracking disabled

                    // Prevent lock starvation in dev mode
                    sleep(Duration::from_millis(100)).await;
                }
                Ok(None) => {
                    // 8 000-nonce batch found no solution. Retry with a fresh template
                    // (new parents and timestamp, so the required difficulty is recomputed).
                    debug!(
                        "Stream B: no solution in this batch for block #{} (difficulty {})",
                        block_number, difficulty
                    );
                    self.requeue(&txs, StreamType::StreamB).await;
                    // Minimal pause; the outer loop builds a fresh template + fresh timestamp
                    sleep(Duration::from_millis(10)).await;
                }
                Err(e) => {
                    error!("Stream B: Mining error: {:?}", e);
                    self.requeue(&txs, StreamType::StreamB).await;
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Process blocks from channel - serializes block additions to prevent deadlock
async fn process_blocks(
    mut receiver: mpsc::UnboundedReceiver<BlockSubmission>,
    blockchain: Arc<RwLock<Blockchain>>,
    metrics: Arc<std::sync::OnceLock<crate::metrics::MetricsHandle>>,
    network: Arc<RwLock<Option<Arc<crate::network::NetworkManager>>>>,
    _parent_coordinator: Arc<ParentHashCoordinator>,
    in_flight_txs: Arc<RwLock<InFlight>>, // SEC-015: In-flight transactions to clear on commit
    pool_tx_hashes: Arc<RwLock<HashSet<Hash>>>, // QUA-003: Pool membership set to clear on commit
    future_txs: Arc<RwLock<FutureTxs>>,   // QUA-009: Future-nonce queue
    stream_pools: StreamPools,            // Where returned and promoted transactions go
) {
    // Transactions of a block that is not added, and future-nonce transactions that
    // become executable, go back to the stream pools (return_to_pool), never to the legacy tx_pool, which no stream loop reads.

    while let Some(submission) = receiver.recv().await {
        let BlockSubmission {
            block,
            stream_type,
            reward: _,
            fees,
        } = submission;
        let block_number = block.header.block_number;

        // A block's number is its highest parent's plus one (consensus rule). The loop
        // took it from the same parents, so a mismatch means a bug; peers would refuse
        // the block, so it is not added.
        let (expected_number, forks) = {
            let chain = blockchain.read().await;
            (
                chain.expected_block_number(&block.header.parent_hashes),
                chain.forks(),
            )
        };
        if block_number > 0 && expected_number != Some(block_number) {
            warn!(
                "MiningManager: block number {} does not follow its parents (expected {:?})",
                block_number, expected_number
            );
            return_to_pool(
                block.transactions.iter(),
                stream_type,
                &stream_pools,
                &pool_tx_hashes,
                &in_flight_txs,
            )
            .await;
            continue;
        }

        // The reward if the block ends up blue. The reward and fee split are paid to
        // block.header.coinbase by every node while executing the block (D2,
        // Blockchain::credit_coinbase), not here, and a block the k-cluster rule
        // makes red (Fork 3) is paid nothing. The supply cap (RWD-5) is not counted.
        let hash_version = block.header.hash_version;
        let actual_reward = block_reward(block_number, stream_type, hash_version);
        let era = block_number / halving_interval(hash_version);
        if era > 0 {
            info!(
                "Block {} reward: {} IDAG (halving era {})",
                block_number,
                actual_reward as f64 / 1e18,
                era
            );
        }

        // Finding 5 + L-1: run the peer pre-check (limits, difficulty floor, miner
        // signature, transaction hashes, block hash) BEFORE taking the blockchain write
        // lock, in a blocking thread, so Stream A and sync go on meanwhile. The lock is
        // then held only for the checks that need the parents and for state changes.
        let verify_block = block.clone();
        // A Stream B block waits for a pool permit here, not in a blocked thread.
        let permit = match block.header.stream_type {
            StreamType::StreamB => Some(pow::stream_b_pool().permit().await),
            _ => None,
        };
        let checked = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Blockchain::check_block(verify_block, &forks).map_err(|e| e.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));

        let checked = match checked {
            Ok(checked) => checked,
            Err(reason) => {
                error!(
                "MiningManager: Block #{} stream {:?} failed the block pre-check ({}), discarding",
                block_number, stream_type, reason
            );
                return_to_pool(
                    block.transactions.iter(),
                    stream_type,
                    &stream_pools,
                    &pool_tx_hashes,
                    &in_flight_txs,
                )
                .await;
                continue;
            }
        };

        // Add block to blockchain - CRITICAL: minimize lock hold time
        let add_result = {
            let mut blockchain = blockchain.write().await;
            blockchain.add_block_pre_verified(checked).await
        };
        if let Err(e) = add_result {
            error!(
                "MiningManager: Block validation failed for Stream {:?} block #{}: {}",
                stream_type, block_number, e
            );
            // D3a: the block left no state behind, so its other transactions
            // are still valid. The one that made it invalid (on its own, not
            // against the state: those are skipped since D3b-1) would do the
            // same to every later block, so it is dropped, not retried.
            let failed_tx = match &e {
                crate::error::BlockchainError::TransactionFailed { tx_hash, .. } => Some(*tx_hash),
                _ => None,
            };
            if let Some(tx_hash) = failed_tx {
                warn!(
                    "MiningManager: Dropping transaction {} from the pool: it made block #{} invalid",
                    tx_hash, block_number
                );
                in_flight_txs.write().await.remove(&tx_hash);
            }
            // The rest go back to where the stream loops draw from.
            return_to_pool(
                block
                    .transactions
                    .iter()
                    .filter(|tx| Some(tx.hash) != failed_tx),
                stream_type,
                &stream_pools,
                &pool_tx_hashes,
                &in_flight_txs,
            )
            .await;
            continue;
        }

        // D3b-3: this block's transactions go back to the pool if it is on a losing
        // branch: it is stored and applies once a later block merges it, and a copy
        // mined before then is skipped there. (Transactions a branch switch undid
        // are returned by the node's own task, `Node::return_reorged_transactions`.)
        let block_applied = blockchain.read().await.is_block_applied(&block.hash);
        if !block_applied && !block.transactions.is_empty() {
            return_to_pool(
                block.transactions.iter(),
                stream_type,
                &stream_pools,
                &pool_tx_hashes,
                &in_flight_txs,
            )
            .await;
        }

        // SEC-015 + QUA-003: an applied block's transactions are no longer in flight
        // or in a pool.
        if block_applied && !block.transactions.is_empty() {
            for tx in &block.transactions {
                in_flight_txs.write().await.remove(&tx.hash);
                pool_tx_hashes.write().await.remove(&tx.hash);
            }
        }

        // QUA-009: Promote future-nonce transactions that are now executable
        // Collect unique senders from the block
        if block_applied && !block.transactions.is_empty() {
            let senders: std::collections::HashSet<Address> =
                block.transactions.iter().map(|tx| tx.from).collect();
            let applied: HashSet<Hash> = {
                let bc = blockchain.read().await;
                block
                    .transactions
                    .iter()
                    .filter(|tx| bc.transaction_applied_in(&tx.hash, &block.hash))
                    .map(|tx| tx.hash)
                    .collect()
            };

            for sender in senders {
                // Get the current nonce for this sender
                let current_nonce = {
                    let bc = blockchain.read().await;
                    bc.get_nonce(sender)
                };

                let mut futures = future_txs.write().await;

                // D3b-1: the block kept transactions that did not apply. One waits in
                // the future queue, like any future-nonce transaction, if it ran before
                // an earlier nonce of its sender: its nonce is still ahead of the
                // sender's, or equals it and a later transaction of the sender applied
                // in this block (blocks are filled by fee, not nonce). The rest were
                // copies of applied transactions, or failed at their turn (balance,
                // execution), and are dropped.
                for (index, tx) in block.transactions.iter().enumerate() {
                    if tx.from != sender || applied.contains(&tx.hash) {
                        continue;
                    }
                    let ran_too_early = tx.nonce > current_nonce
                        || (tx.nonce == current_nonce
                            && block.transactions[index + 1..].iter().any(|later| {
                                later.from == sender && applied.contains(&later.hash)
                            }));
                    if ran_too_early {
                        // Even past the queue's limit: this node had already taken it.
                        futures.insert(PooledTransaction::new(tx.clone()));
                    }
                }

                // Try to promote consecutive transactions from future queue
                let mut next_nonce = current_nonce;
                let mut promoted = 0;

                // With the pool full they wait in the queue, for
                // `promote_ready_future_txs`.
                while !stream_pools.is_full(stream_type).await {
                    let Some(pooled_tx) = futures.remove(&sender, next_nonce) else {
                        break;
                    };
                    // Into the pool of the stream that mined this block.
                    pool_tx_hashes.write().await.insert(pooled_tx.tx.hash);
                    stream_pools.push(stream_type, pooled_tx).await;

                    promoted += 1;
                    next_nonce += 1;
                }

                if promoted > 0 {
                    debug!(
                        "Promoted {} future-nonce tx(s) for sender {} after block commit",
                        promoted,
                        hex::encode(&sender.0[..8])
                    );
                }
            }
        }

        // CRITICAL: Broadcast block to network peers OUTSIDE the blockchain lock
        // This prevents network latency from blocking mining
        {
            let network_lock = network.read().await;
            if let Some(ref network_manager) = *network_lock {
                debug!("Broadcasting block #{} to network peers", block_number);
                if let Err(e) = network_manager.broadcast_block(&block, true).await {
                    warn!("Failed to broadcast block: {}", e);
                }
            }
        }

        // Record metrics
        if let Some(metrics) = metrics.get() {
            if let Ok(m) = (*metrics).lock() {
                let stream_name = match stream_type {
                    StreamType::StreamA => "A",
                    StreamType::StreamB => "B",
                    StreamType::StreamC => "C",
                };
                m.record_block_mined(stream_name, block.encoded_size(), actual_reward);
            }
        }

        // Print success message
        let stream_name = match stream_type {
            StreamType::StreamA => "A",
            StreamType::StreamB => "B",
            StreamType::StreamC => "C",
        };
        let reward_str = if fees > 0 {
            format!("fees: {} IDAG", fees / 1_000_000_000_000_000_000)
        } else {
            format!(
                "reward if blue: {} IDAG",
                actual_reward / 1_000_000_000_000_000_000
            )
        };

        info!(
            "Stream {}: Mined block #{} ({} txs) - {}",
            stream_name,
            block_number,
            block.transactions.len(),
            reward_str
        );
    }

    // ERR-006: Log warning when process_blocks task exits due to channel closure
    warn!("process_blocks task exiting: channel closed");
}

#[cfg(test)]
mod halving_tests {
    use super::*;

    #[test]
    fn test_halving_era_0() {
        assert_eq!(get_block_reward(0, StreamType::StreamA), STREAM_A_REWARD);
        assert_eq!(get_block_reward(0, StreamType::StreamB), STREAM_B_REWARD);
        assert_eq!(get_block_reward(0, StreamType::StreamC), 0);
    }

    #[test]
    fn test_halving_era_1() {
        assert_eq!(
            get_block_reward(HALVING_INTERVAL, StreamType::StreamA),
            STREAM_A_REWARD / 2
        );
        assert_eq!(
            get_block_reward(HALVING_INTERVAL, StreamType::StreamB),
            STREAM_B_REWARD / 2
        );
    }

    #[test]
    fn test_halving_era_2() {
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 2, StreamType::StreamA),
            STREAM_A_REWARD / 4
        );
    }

    #[test]
    fn test_halving_era_3() {
        // Third halving: reward is 1/8 of original
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 3, StreamType::StreamA),
            STREAM_A_REWARD / 8
        );
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 3, StreamType::StreamB),
            STREAM_B_REWARD / 8
        );
    }

    #[test]
    fn test_halving_exhaustion() {
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 64, StreamType::StreamA),
            0
        );
    }

    #[test]
    fn test_halving_boundary() {
        // Last block before halving gets full reward
        assert_eq!(
            get_block_reward(HALVING_INTERVAL - 1, StreamType::StreamA),
            STREAM_A_REWARD
        );
        // First block after halving gets half
        assert_eq!(
            get_block_reward(HALVING_INTERVAL, StreamType::StreamA),
            STREAM_A_REWARD / 2
        );
    }

    // =========================================================================
    // Additional Halving Edge Case Tests (TEST-07)
    // =========================================================================

    #[test]
    fn test_halvings_come_every_four_years_from_fork7() {
        use crate::consensus::forks::{RULES_VERSION_FORK6, RULES_VERSION_FORK7};
        let a = |number, version| block_reward(number, StreamType::StreamA, version);
        // Below Fork 7 the old schedule holds, and genesis earns nothing under any.
        for number in [1, HALVING_INTERVAL - 1, HALVING_INTERVAL, u64::MAX] {
            assert_eq!(
                a(number, RULES_VERSION_FORK6),
                get_block_reward(number, StreamType::StreamA)
            );
        }
        assert_eq!(a(0, RULES_VERSION_FORK6), 0);
        assert_eq!(a(0, RULES_VERSION_FORK7), 0);

        // Four years of 365 days at a number every 4 seconds.
        assert_eq!(HALVING_INTERVAL_FORK7 * 4, 4 * 365 * 24 * 3600);
        assert_eq!(a(HALVING_INTERVAL, RULES_VERSION_FORK7), STREAM_A_REWARD);
        let first = HALVING_INTERVAL_FORK7;
        assert_eq!(a(first - 1, RULES_VERSION_FORK7), STREAM_A_REWARD);
        assert_eq!(a(first, RULES_VERSION_FORK7), STREAM_A_REWARD / 2);
        assert_eq!(a(3 * first, RULES_VERSION_FORK7), STREAM_A_REWARD / 8);
        assert_eq!(a(64 * first, RULES_VERSION_FORK7), 0);
        assert_eq!(
            block_reward(first, StreamType::StreamB, RULES_VERSION_FORK7),
            STREAM_B_REWARD / 2
        );
        assert_eq!(MAX_SUPPLY, 2_500_000_000 * 10u128.pow(18));
    }

    #[test]
    fn test_halving_stream_b() {
        // Stream B has different base reward but same halving schedule
        assert_eq!(get_block_reward(0, StreamType::StreamB), STREAM_B_REWARD);
        assert_eq!(
            get_block_reward(HALVING_INTERVAL, StreamType::StreamB),
            STREAM_B_REWARD / 2
        );
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 2, StreamType::StreamB),
            STREAM_B_REWARD / 4
        );
    }

    #[test]
    fn test_halving_stream_c_always_zero() {
        // Stream C is fee-only, should always return 0
        assert_eq!(get_block_reward(0, StreamType::StreamC), 0);
        assert_eq!(get_block_reward(HALVING_INTERVAL, StreamType::StreamC), 0);
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 64, StreamType::StreamC),
            0
        );
        assert_eq!(get_block_reward(u64::MAX, StreamType::StreamC), 0);
    }

    #[test]
    fn test_halving_era_4() {
        // Fourth halving: reward is 1/16 of original
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 4, StreamType::StreamA),
            STREAM_A_REWARD / 16
        );
    }

    #[test]
    fn test_halving_era_10() {
        // 10th halving: reward is 1/1024 of original
        let expected = STREAM_A_REWARD >> 10;
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 10, StreamType::StreamA),
            expected
        );
    }

    #[test]
    fn test_halving_just_before_exhaustion() {
        // Block just before 64th halving should have tiny reward
        let reward = get_block_reward(HALVING_INTERVAL * 63, StreamType::StreamA);
        assert!(reward > 0, "Should still have some reward at era 63");
        assert_eq!(reward, STREAM_A_REWARD >> 63);
    }

    #[test]
    fn test_halving_at_exhaustion() {
        // At 64th halving, reward should be 0
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 64, StreamType::StreamA),
            0
        );
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 64, StreamType::StreamB),
            0
        );
    }

    #[test]
    fn test_halving_past_exhaustion() {
        // Past 64th halving, reward should remain 0
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 65, StreamType::StreamA),
            0
        );
        assert_eq!(
            get_block_reward(HALVING_INTERVAL * 100, StreamType::StreamA),
            0
        );
        assert_eq!(get_block_reward(u64::MAX, StreamType::StreamA), 0);
    }

    #[test]
    fn test_halving_all_boundary_blocks() {
        // Test all halving boundary transitions
        for era in 1..=5 {
            let before = get_block_reward(HALVING_INTERVAL * era - 1, StreamType::StreamA);
            let after = get_block_reward(HALVING_INTERVAL * era, StreamType::StreamA);

            // Before should be double the after (for first few eras)
            if era < 64 {
                assert_eq!(
                    before,
                    STREAM_A_REWARD >> (era - 1),
                    "Era {} before boundary",
                    era
                );
                assert_eq!(after, STREAM_A_REWARD >> era, "Era {} after boundary", era);
            }
        }
    }

    #[test]
    fn test_halving_reward_never_increases() {
        // Verify reward never increases across halvings
        let mut prev_reward = STREAM_A_REWARD;
        for era in 1..=70 {
            let height = HALVING_INTERVAL * era;
            let reward = get_block_reward(height, StreamType::StreamA);
            assert!(
                reward <= prev_reward,
                "Reward should never increase: era {} reward {} > previous {}",
                era,
                reward,
                prev_reward
            );
            prev_reward = reward;
        }
    }

    #[test]
    fn test_halving_within_era() {
        // Blocks within the same era should have the same reward
        let era = 2;
        let start_height = HALVING_INTERVAL * era;
        let end_height = HALVING_INTERVAL * (era + 1) - 1;
        let expected_reward = STREAM_A_REWARD >> era;

        // Check first, middle, and last block of era
        assert_eq!(
            get_block_reward(start_height, StreamType::StreamA),
            expected_reward
        );
        assert_eq!(
            get_block_reward(start_height + HALVING_INTERVAL / 2, StreamType::StreamA),
            expected_reward
        );
        assert_eq!(
            get_block_reward(end_height, StreamType::StreamA),
            expected_reward
        );
    }
}

#[cfg(test)]
mod block_processor_tests {
    use super::*;
    use crate::pqc::PqAccount;

    const RECEIVER: Address = Address([2u8; 20]);
    /// The minimum base fee for 21,000 gas, the lowest fee a block can take.
    const FEE: u128 = 21_000 * MIN_BASE_FEE_PER_GAS;
    /// Enough for a few transactions of 1,000 plus `FEE`.
    const FUNDS: u128 = 10 * FEE;

    /// A chain with genesis added, and the accounts funded with the given balances.
    async fn funded_chain(balances: &[(&PqAccount, u128)]) -> (Arc<RwLock<Blockchain>>, Hash) {
        let genesis = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let genesis_hash = genesis.hash;
        let mut chain = Blockchain::new();
        chain.add_block_unchecked(genesis).await.unwrap();
        for (account, balance) in balances {
            chain.set_balance(account.address(), *balance).unwrap();
        }
        (Arc::new(RwLock::new(chain)), genesis_hash)
    }

    /// A manager that routes every transaction to Stream A, like single-stream mining.
    fn single_stream_manager(blockchain: &Arc<RwLock<Blockchain>>) -> MiningManager {
        let manager = MiningManager::new(blockchain.clone(), Address([9u8; 20]));
        manager.single_stream_mode.store(true, Ordering::Release);
        manager
    }

    /// A transfer of 1,000 to RECEIVER that the pool admits.
    fn signed(account: &PqAccount, nonce: u64) -> Transaction {
        let mut tx = Transaction::new(account.address(), RECEIVER, 1_000, FEE, nonce);
        tx.max_fee_per_gas = Some(1_000_000_000);
        tx.max_priority_fee_per_gas = Some(1_000_000_000);
        tx.with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(account)
            .unwrap()
    }

    /// What a stream loop does when it takes the whole Stream A pool for a block.
    async fn take_stream_a_pool(manager: &MiningManager) -> Vec<Transaction> {
        let pooled = std::mem::take(&mut *manager.stream_a_pool.write().await).txs;
        manager
            .stream_a_pool_size
            .fetch_sub(pooled.len(), Ordering::Release);
        let mut txs = Vec::new();
        for pooled_tx in pooled {
            manager
                .pool_tx_hashes
                .write()
                .await
                .remove(&pooled_tx.tx.hash);
            manager
                .in_flight_txs
                .write()
                .await
                .insert(pooled_tx.tx.hash, pooled_tx.submitted_at);
            txs.push(pooled_tx.tx);
        }
        txs
    }

    /// Hand a Stream A block to the block processor the way a stream loop does: the
    /// consensus difficulty and base fee for its parent, the work that follows, a
    /// nonce that meets the difficulty and the manager's signature. The processor
    /// runs the peer checks on it (L-1). The parent must be in the chain.
    async fn submit(
        manager: &MiningManager,
        parent: Hash,
        number: u64,
        txs: Vec<Transaction>,
    ) -> Block {
        let stream = StreamType::StreamA;
        let mut header = {
            let chain = manager.blockchain.read().await;
            let difficulty = chain
                .expected_difficulty(&[parent], stream)
                .expect("parent known");
            let base_fee = chain
                .expected_base_fee(&[parent], stream)
                .expect("parent known");
            let mut header = BlockHeader::new(vec![parent], number, stream, difficulty, base_fee);
            header.cumulative_work = chain
                .expected_cumulative_work(&[parent], stream, difficulty)
                .expect("parent known");
            header.state_root = chain
                .expected_state_root(&[parent])
                .expect("parent applied");
            header
        };
        let keypair = manager
            .dilithium_keypair
            .as_ref()
            .expect("the manager signs its blocks");
        header.miner_key_hash = BlockHeader::miner_key_hash_for(keypair.public_key());
        let mut block = Block::new(header, txs);
        while !pow::meets_difficulty(&block.hash, block.header.difficulty) {
            block.header.nonce += 1;
            block.hash = block.calculate_hash();
        }
        block.header.pq_signature = Some(
            keypair
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &block.header.calculate_signing_hash(),
                )
                .expect("ML-DSA signing"),
        );
        manager
            .block_sender
            .send(BlockSubmission {
                block: block.clone(),
                stream_type: StreamType::StreamA,
                reward: STREAM_A_REWARD,
                fees: 0,
            })
            .unwrap();
        block
    }

    /// A mined block reaches the metrics, with its real size, though the handle is
    /// set after the block processor started.
    /// The pool checks a transaction's signature without holding the chain lock, so
    /// a block can take the write lock while a check runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_chain_can_be_written_while_a_signature_is_checked() {
        let account = PqAccount::new_dilithium3();
        let (chain, _) = funded_chain(&[(&account, FUNDS)]).await;
        let manager = Arc::new(single_stream_manager(&chain));
        let (started, wait_started) = std::sync::mpsc::channel();
        let (resume, wait_resume) = std::sync::mpsc::channel::<()>();
        *manager.before_signature_check.lock().unwrap() = Some(Box::new(move || {
            started.send(()).unwrap();
            let _ = wait_resume.recv();
        }));

        let tx = signed(&account, 0);
        let tx_hash = tx.hash;
        let adding = tokio::spawn({
            let manager = manager.clone();
            async move { manager.add_transaction(tx).await }
        });
        tokio::task::spawn_blocking(move || wait_started.recv())
            .await
            .unwrap()
            .unwrap();
        let write = tokio::time::timeout(Duration::from_secs(5), chain.write()).await;
        let written = write.is_ok();
        drop(write);
        resume.send(()).unwrap();

        assert!(
            written,
            "the chain lock was held during the signature check"
        );
        adding.await.unwrap().unwrap();
        assert!(manager.pool_tx_hashes.read().await.contains(&tx_hash));
    }

    #[tokio::test]
    async fn test_mined_block_is_recorded_in_the_metrics() {
        let (blockchain, genesis) = funded_chain(&[]).await;
        let manager = single_stream_manager(&blockchain);
        let metrics = crate::metrics::create_metrics().unwrap();
        manager.set_metrics(metrics.clone());
        let block = submit(&manager, genesis, 1, vec![]).await;
        for _ in 0..200 {
            if metrics.lock().unwrap().blocks_mined.get() > 0.0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let metrics = metrics.lock().unwrap();
        assert_eq!(metrics.blocks_mined.get(), 1.0);
        assert_eq!(metrics.blocks_mined_stream_a.get(), 1.0);
        assert_eq!(metrics.block_size.get_sample_count(), 1);
        assert_eq!(
            metrics.block_size.get_sample_sum(),
            block.encoded_size() as f64
        );
        assert_eq!(
            metrics.mining_rewards.get(),
            get_block_reward(1, StreamType::StreamA) as f64
        );
    }

    /// Transactions cut to fit the block size limit go back to the stream's pool
    /// and leave the in-flight set, instead of being lost.
    #[tokio::test]
    async fn test_trimmed_transactions_return_to_the_pool() {
        let (blockchain, genesis) = funded_chain(&[]).await;
        let manager = single_stream_manager(&blockchain);
        // 40 transactions of about 120 KB each: about 4.8 MB, over the 4 MB limit.
        let txs: Vec<Transaction> = (0..40)
            .map(|nonce| {
                Transaction::with_data(
                    Address([1u8; 20]),
                    RECEIVER,
                    0,
                    FEE,
                    nonce,
                    vec![7u8; 120 * 1024],
                    21_000,
                )
            })
            .collect();
        manager
            .in_flight_txs
            .write()
            .await
            .extend(txs.iter().map(|tx| (tx.hash, Instant::now())));
        let header = BlockHeader::new(vec![genesis], 1, StreamType::StreamA, 4, 1_000_000_000);

        let kept = manager
            .trim_to_block_size(&header, txs.clone(), StreamType::StreamA, "Stream A")
            .await;

        assert!(!kept.is_empty() && kept.len() < txs.len());
        let hashes = |txs: &[Transaction]| txs.iter().map(|tx| tx.hash).collect::<Vec<_>>();
        assert_eq!(hashes(&kept), hashes(&txs[..kept.len()]));
        let cut: HashSet<Hash> = txs[kept.len()..].iter().map(|tx| tx.hash).collect();
        assert_eq!(stream_a_pool_hashes(&manager).await, cut);
        let in_flight = manager.in_flight_txs.read().await;
        assert!(cut.iter().all(|h| !in_flight.contains_key(h)));
        assert!(kept.iter().all(|tx| in_flight.contains_key(&tx.hash)));
    }

    /// Trimming fills the block whatever order the sizes come in: the first
    /// transaction cut is one that no longer fits. The count used to be capped by the
    /// average size, so small transactions ahead of large ones were cut too early.
    #[tokio::test]
    async fn test_trimming_fills_the_block_when_sizes_differ() {
        let (blockchain, genesis) = funded_chain(&[]).await;
        let manager = single_stream_manager(&blockchain);
        let header = BlockHeader::new(vec![genesis], 1, StreamType::StreamA, 4, 1_000_000_000);
        let (small, large) = (vec![3 * 1024; 400], vec![120 * 1024; 40]);
        for sizes in [
            [small.clone(), large.clone()].concat(),
            [large, small].concat(),
        ] {
            let txs: Vec<Transaction> = (0u64..)
                .zip(&sizes)
                .map(|(nonce, &size)| {
                    Transaction::with_data(
                        Address([1u8; 20]),
                        RECEIVER,
                        0,
                        FEE,
                        nonce,
                        vec![7u8; size],
                        21_000,
                    )
                })
                .collect();

            let kept = manager
                .trim_to_block_size(&header, txs.clone(), StreamType::StreamA, "Stream A")
                .await;

            let size = |count: usize| {
                let header = manager.with_signature_room(&header);
                Block::with_hash(header, txs[..count].to_vec(), Hash::zero()).encoded_size()
            };
            assert!(size(kept.len()) <= MAX_BLOCK_SIZE);
            assert!(
                size(kept.len() + 1) > MAX_BLOCK_SIZE,
                "kept {} of {} transactions, {} bytes",
                kept.len(),
                txs.len(),
                size(kept.len())
            );
        }
    }

    /// LIM-1: a full block holds 563 plain ML-DSA-87 transfers, and 865 from Fork 7 on,
    /// where their public keys don't count. The miner counts as the block checks do.
    #[tokio::test]
    async fn test_a_full_block_holds_more_transfers_from_fork7() {
        use crate::consensus::forks::{RULES_VERSION_FORK6, RULES_VERSION_FORK7};
        let (blockchain, genesis) = funded_chain(&[]).await;
        let manager = single_stream_manager(&blockchain);
        let account = crate::pqc::PqAccount::new_ml_dsa_87();
        let tx = Transaction::new(account.address(), RECEIVER, 1, FEE, 0)
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&account)
            .unwrap();
        let txs = vec![tx; 1000];
        let mut header = BlockHeader::new(vec![genesis], 1, StreamType::StreamA, 4, 1_000_000_000);
        for (version, most) in [(RULES_VERSION_FORK6, 563), (RULES_VERSION_FORK7, 865)] {
            header.hash_version = version;
            let header = manager.with_signature_room(&header);
            assert_eq!(transactions_that_fit(&header, &txs), most);
            let size = |count: usize| {
                Block::with_hash(header.clone(), txs[..count].to_vec(), Hash::zero()).limited_size()
            };
            assert!(size(most) <= MAX_BLOCK_SIZE && size(most + 1) > MAX_BLOCK_SIZE);
        }
    }

    /// A block trimmed to the size limit still fits once the miner adds its ML-DSA-87
    /// header signature. The 2026-12-13 load test filled blocks to 4,198,589 bytes,
    /// and the node discarded every block it mined.
    #[tokio::test]
    async fn test_trimmed_block_fits_with_the_header_signature() {
        let (blockchain, genesis) = funded_chain(&[]).await;
        let manager = single_stream_manager(&blockchain);
        // 3 KB transactions, so the trimmed block ends within 3 KB of the limit,
        // less than the signature and public key add.
        let txs: Vec<Transaction> = (0..1600)
            .map(|nonce| {
                Transaction::with_data(
                    Address([1u8; 20]),
                    RECEIVER,
                    0,
                    FEE,
                    nonce,
                    vec![7u8; 3 * 1024],
                    21_000,
                )
            })
            .collect();
        let header = BlockHeader::new(vec![genesis], 1, StreamType::StreamA, 4, 1_000_000_000);

        let kept = manager
            .trim_to_block_size(&header, txs.clone(), StreamType::StreamA, "Stream A")
            .await;
        assert!(kept.len() < txs.len());

        let mut block = Block::new(header, kept);
        let keypair = manager.dilithium_keypair.as_ref().unwrap();
        block.header.pq_signature = Some(
            keypair
                .sign(
                    crate::pqc::SignaturePurpose::BlockHeader,
                    &block.header.calculate_signing_hash(),
                )
                .unwrap(),
        );
        let size = bincode::serialized_size(&block).unwrap();
        assert!(
            size <= MAX_BLOCK_SIZE as u64,
            "the signed block is {} bytes, over {}",
            size,
            MAX_BLOCK_SIZE
        );
    }

    async fn stream_a_pool_hashes(manager: &MiningManager) -> HashSet<Hash> {
        manager
            .stream_a_pool
            .read()
            .await
            .iter()
            .map(|p| p.tx.hash)
            .collect()
    }

    /// Fill Stream A's pool to its cap with transactions paying `fee`.
    async fn fill_stream_a_pool(manager: &MiningManager, fee: u128) {
        let filler = Transaction::new(Address([7u8; 20]), RECEIVER, 1, fee, 0);
        let mut pool = manager.stream_a_pool.write().await;
        while pool.len() < MAX_STREAM_A_POOL_SIZE {
            pool.push(PooledTransaction::new(filler.clone()));
        }
        manager
            .stream_a_pool_size
            .store(MAX_STREAM_A_POOL_SIZE, Ordering::Release);
    }

    /// Stream A's pool and its size counter agree; returns the size.
    async fn stream_a_pool_len(manager: &MiningManager) -> usize {
        let len = manager.stream_a_pool.read().await.len();
        assert_eq!(manager.stream_a_pool_size.load(Ordering::Acquire), len);
        len
    }

    async fn wait_until<F, Fut>(what: &str, condition: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        for _ in 0..1000 {
            if condition().await {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting until {}", what);
    }

    /// Bytes in the classical signature fields change neither a transaction's hash nor
    /// its post-quantum signature, so anyone could pad one it passes on. The pool
    /// refuses the padded copy and still takes the real one.
    #[tokio::test]
    async fn test_pool_refuses_a_padded_copy() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, _) = funded_chain(&[(&sender, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let tx = signed(&sender, 0);
        let mut padded_signature = tx.clone();
        padded_signature.signature = vec![1; 1024 * 1024];
        let mut padded_key = tx.clone();
        padded_key.public_key = vec![1; 1024 * 1024];
        for padded in [padded_signature, padded_key] {
            assert_eq!(padded.calculate_hash(), tx.hash);
            assert!(padded.verify_signature(1).unwrap());
            assert!(matches!(
                manager.add_transaction(padded).await,
                Err(crate::error::BlockchainError::PoolRejected(_))
            ));
        }
        manager.add_transaction(tx).await.unwrap();
        assert_eq!(stream_a_pool_len(&manager).await, 1);
    }

    /// D3b-4: a transaction a branch switch undid comes back through the pool's
    /// admission checks, as the node's return task does it.
    #[tokio::test]
    async fn test_undone_transaction_returns_to_the_pool() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&sender, FUNDS)]).await;
        let tx = signed(&sender, 0);
        // Each block commits the work of its past, so it is built once the chain
        // holds its parents.
        let block = |chain: &Blockchain,
                     parents: Vec<Hash>,
                     number: u64,
                     difficulty: u64,
                     txs: Vec<Transaction>| {
            let mut header = BlockHeader::new(
                parents,
                number,
                StreamType::StreamA,
                difficulty,
                1_000_000_000,
            );
            header.cumulative_work = chain
                .expected_cumulative_work(&header.parent_hashes, StreamType::StreamA, difficulty)
                .expect("parents known");
            Block::new(header, txs)
        };
        {
            let mut chain = blockchain.write().await;
            let a1 = block(&chain, vec![genesis], 1, 10, vec![tx.clone()]);
            chain.add_block_unchecked(a1).await.unwrap();
            let b1 = block(&chain, vec![genesis], 1, 5, vec![]);
            let b1_hash = b1.hash;
            chain.add_block_unchecked(b1).await.unwrap();
            let b2 = block(&chain, vec![b1_hash], 2, 20, vec![]);
            chain.add_block_unchecked(b2).await.unwrap();
            // The heavier b-branch replaced a1: the transfer is undone.
            assert_eq!(chain.get_nonce(sender.address()), 0);
        }

        let manager = single_stream_manager(&blockchain);
        let reorged = blockchain.write().await.take_reorged_transactions();
        assert_eq!(
            reorged.iter().map(|t| t.hash).collect::<Vec<_>>(),
            vec![tx.hash]
        );
        for t in reorged {
            manager.add_transaction(t).await.unwrap();
        }
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([tx.hash])
        );
        // Taken once: nothing left to return.
        assert!(blockchain
            .write()
            .await
            .take_reorged_transactions()
            .is_empty());
    }

    /// A transaction another block already applied is left out of the next block
    /// and dropped from the pool, instead of being mined again as a skipped copy.
    /// A transaction from the same sender with the next nonce is still taken.
    #[tokio::test]
    async fn test_applied_transaction_is_not_mined_again() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&sender, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let (applied, next) = (signed(&sender, 0), signed(&sender, 1));
        manager.add_transaction(applied.clone()).await.unwrap();

        // Another block applies it while this node's pool still holds it.
        let block = submit(&manager, genesis, 1, vec![applied.clone()]).await;
        wait_until("the block is added", || async {
            blockchain.read().await.has_block_hash(&block.hash)
        })
        .await;
        assert_eq!(blockchain.read().await.get_nonce(sender.address()), 1);
        manager.add_transaction(next.clone()).await.unwrap();

        let drawn = take_stream_a_pool(&manager).await;
        assert_eq!(drawn.len(), 2);
        let kept = manager
            .take_for_template(
                drawn,
                StreamType::StreamA,
                MIN_BASE_FEE_PER_GAS,
                &[block.hash],
            )
            .await;

        assert_eq!(
            kept.iter().map(|tx| tx.hash).collect::<Vec<_>>(),
            vec![next.hash]
        );
        assert!(stream_a_pool_hashes(&manager).await.is_empty());
        assert!(!manager
            .in_flight_txs
            .read()
            .await
            .contains_key(&applied.hash));
    }

    /// A transaction in a side block that the next block merges is left out of it:
    /// the side block's copy runs first. It stays in the pool, and a block that does
    /// not merge the side block takes it.
    #[tokio::test]
    async fn test_transaction_in_a_merged_block_is_not_mined_again() {
        let (first, second) = (PqAccount::new_dilithium3(), PqAccount::new_dilithium3());
        let (blockchain, genesis) = funded_chain(&[(&first, FUNDS), (&second, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let (in_side, new) = (signed(&first, 0), signed(&second, 0));

        // Two blocks on genesis: the one with more work is applied, the other is not.
        let child = |chain: &Blockchain, difficulty, txs| {
            let mut header = BlockHeader::new(
                vec![genesis],
                1,
                StreamType::StreamA,
                difficulty,
                MIN_BASE_FEE_PER_GAS,
            );
            header.cumulative_work = chain
                .expected_cumulative_work(&[genesis], StreamType::StreamA, difficulty)
                .expect("parent known");
            Block::new(header, txs)
        };
        let (main, side) = {
            let mut chain = blockchain.write().await;
            let main = child(&chain, 10, vec![]);
            let side = child(&chain, 5, vec![in_side.clone()]);
            chain.add_block_unchecked(main.clone()).await.unwrap();
            chain.add_block_unchecked(side.clone()).await.unwrap();
            assert!(chain.is_block_applied(&main.hash));
            assert!(!chain.is_block_applied(&side.hash));
            (main, side)
        };
        manager.add_transaction(in_side.clone()).await.unwrap();
        manager.add_transaction(new.clone()).await.unwrap();

        let hashes = |txs: Vec<Transaction>| txs.iter().map(|tx| tx.hash).collect::<HashSet<_>>();
        let drawn = take_stream_a_pool(&manager).await;
        let merging = manager
            .take_for_template(
                drawn.clone(),
                StreamType::StreamA,
                MIN_BASE_FEE_PER_GAS,
                &[main.hash, side.hash],
            )
            .await;
        assert_eq!(hashes(merging), HashSet::from([new.hash]));
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([in_side.hash])
        );
        assert!(!manager
            .in_flight_txs
            .read()
            .await
            .contains_key(&in_side.hash));

        let not_merging = manager
            .take_for_template(
                drawn,
                StreamType::StreamA,
                MIN_BASE_FEE_PER_GAS,
                &[main.hash],
            )
            .await;
        assert_eq!(hashes(not_merging), HashSet::from([in_side.hash, new.hash]));
    }

    /// New transactions go only to the pools of streams that mine: A and B take
    /// turns, Stream A alone when only it mines, and Stream C's pool gets nothing.
    #[tokio::test]
    async fn test_transactions_go_only_to_mining_streams() {
        let accounts: Vec<PqAccount> = (0..6).map(|_| PqAccount::new_dilithium3()).collect();
        let funded: Vec<(&PqAccount, u128)> = accounts.iter().map(|a| (a, FUNDS)).collect();
        let (blockchain, _) = funded_chain(&funded).await;
        let manager = MiningManager::new(blockchain.clone(), Address([9u8; 20]));
        let sizes = |m: &MiningManager| {
            (
                m.stream_a_pool_size.load(Ordering::Acquire),
                m.stream_b_pool_size.load(Ordering::Acquire),
                m.stream_c_pool_size.load(Ordering::Acquire),
            )
        };

        // Before mining starts, and with A and B mining: they take turns.
        for account in &accounts[..4] {
            manager.add_transaction(signed(account, 0)).await.unwrap();
        }
        assert_eq!(sizes(&manager), (2, 2, 0));

        // Only Stream A mining: everything goes to it.
        manager.mining_streams.store(0b01, Ordering::Release);
        for account in &accounts[4..] {
            manager.add_transaction(signed(account, 0)).await.unwrap();
        }
        assert_eq!(sizes(&manager), (4, 2, 0));
    }

    /// D3b-1: a transaction that cannot pay is skipped, not a reason to reject the
    /// block. The block is mined with the others, and the skipped one is dropped.
    #[tokio::test]
    async fn test_transaction_that_cannot_pay_is_skipped_and_dropped() {
        let (good_1, good_2, broke) = (
            PqAccount::new_dilithium3(),
            PqAccount::new_dilithium3(),
            PqAccount::new_dilithium3(),
        );
        let (blockchain, genesis) =
            funded_chain(&[(&good_1, FUNDS), (&good_2, FUNDS), (&broke, FUNDS)]).await;
        let (tx_1, tx_2, doomed) = (signed(&good_1, 0), signed(&good_2, 0), signed(&broke, 0));

        let manager = single_stream_manager(&blockchain);
        for tx in [&tx_1, &doomed, &tx_2] {
            manager.add_transaction(tx.clone()).await.unwrap();
        }
        // The pool checks the balance when it takes a transaction. This account's is
        // gone by the time the block executes.
        blockchain
            .write()
            .await
            .set_balance(broke.address(), 5)
            .unwrap();
        assert_eq!(take_stream_a_pool(&manager).await.len(), 3);
        let block = submit(
            &manager,
            genesis,
            1,
            vec![tx_1.clone(), doomed.clone(), tx_2.clone()],
        )
        .await;
        wait_until("the block is added", || async {
            blockchain.read().await.has_block_hash(&block.hash)
        })
        .await;

        let chain = blockchain.read().await;
        assert_eq!(chain.get_balance(RECEIVER), 2_000);
        assert_eq!(chain.get_nonce(good_1.address()), 1);
        assert_eq!(chain.get_nonce(good_2.address()), 1);
        assert_eq!(chain.get_balance(broke.address()), 5);
        assert_eq!(chain.get_nonce(broke.address()), 0);
        drop(chain);
        // Nothing is waiting to be mined again.
        assert!(stream_a_pool_hashes(&manager).await.is_empty());
        assert!(manager.future_txs.read().await.queues.is_empty());
        assert!(manager.in_flight_txs.read().await.is_empty());
        assert!(!manager.pool_tx_hashes.read().await.contains(&doomed.hash));
    }

    /// Relay asks the pool which of a block's transactions it holds: a pooled one
    /// is named, one the pool never took is not, and a queued future-nonce one is.
    #[tokio::test]
    async fn pooled_among_names_only_what_the_pool_holds() {
        let account = PqAccount::new_dilithium3();
        let (blockchain, _) = funded_chain(&[(&account, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let pooled = signed(&account, 0);
        let queued = signed(&account, 2);
        let unknown = signed(&account, 1);
        manager.add_transaction(pooled.clone()).await.unwrap();
        manager.add_transaction(queued.clone()).await.unwrap();

        let found = manager
            .pooled_among([pooled.hash, queued.hash, unknown.hash])
            .await;
        assert_eq!(found, HashSet::from([pooled.hash, queued.hash]));
        assert!(manager.pooled_among([]).await.is_empty());
    }

    /// A transaction that goes back to the pool keeps its submission time, so one that
    /// no block takes (here: it cannot pay the base fee) still expires.
    #[tokio::test]
    async fn test_returned_transaction_keeps_its_submission_time() {
        let account = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&account, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let tx = signed(&account, 0);
        manager.add_transaction(tx.clone()).await.unwrap();
        let submitted_at = manager.stream_a_pool.read().await.txs[0].submitted_at;

        tokio::time::sleep(Duration::from_millis(5)).await;
        let drawn = take_stream_a_pool(&manager).await;
        assert!(manager.in_flight_txs.read().await.contains_key(&tx.hash));
        let taken = manager
            .take_for_template(drawn, StreamType::StreamA, u128::MAX, &[genesis])
            .await;

        assert!(taken.is_empty());
        let pool = manager.stream_a_pool.read().await;
        assert_eq!(pool.txs.len(), 1);
        assert_eq!(pool.txs[0].submitted_at, submitted_at);
        assert!(manager.in_flight_txs.read().await.is_empty());
        assert!(manager.pool_tx_hashes.read().await.contains(&tx.hash));
    }

    /// D3a: a transaction that makes a block invalid on its own (here: time-locked
    /// past the block) is dropped after that one block. The block's other
    /// transactions go back to the stream's pool and are mined in the next block.
    #[tokio::test]
    async fn test_invalid_transaction_is_dropped_and_others_are_mined() {
        let (good_1, good_2, locked_sender) = (
            PqAccount::new_dilithium3(),
            PqAccount::new_dilithium3(),
            PqAccount::new_dilithium3(),
        );
        let (blockchain, genesis) =
            funded_chain(&[(&good_1, FUNDS), (&good_2, FUNDS), (&locked_sender, FUNDS)]).await;
        let (tx_1, tx_2) = (signed(&good_1, 0), signed(&good_2, 0));
        let mut locked = Transaction::new(locked_sender.address(), RECEIVER, 1_000, FEE, 0)
            .with_execute_at_block(100);
        locked.max_fee_per_gas = Some(1_000_000_000);
        locked.max_priority_fee_per_gas = Some(1_000_000_000);
        let locked = locked
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&locked_sender)
            .unwrap();

        let manager = single_stream_manager(&blockchain);
        for tx in [&tx_1, &tx_2] {
            manager.add_transaction(tx.clone()).await.unwrap();
        }

        // First block: the pool's two transactions with the locked one between them.
        assert_eq!(take_stream_a_pool(&manager).await.len(), 2);
        submit(
            &manager,
            genesis,
            1,
            vec![tx_1.clone(), locked.clone(), tx_2.clone()],
        )
        .await;
        wait_until("the valid transactions are back in the pool", || async {
            manager.stream_a_pool_size.load(Ordering::Acquire) == 2
        })
        .await;

        // The block was rejected and left nothing behind.
        {
            let chain = blockchain.read().await;
            assert_eq!(chain.latest_block_number(), 0);
            assert_eq!(chain.get_balance(RECEIVER), 0);
            assert_eq!(chain.get_nonce(good_1.address()), 0);
        }
        // The locked transaction is in no pool; the others are where Stream A mines from.
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([tx_1.hash, tx_2.hash])
        );
        assert!(manager.tx_pool.read().await.is_empty());
        assert!(manager.in_flight_txs.read().await.is_empty());
        assert!(!manager.pool_tx_hashes.read().await.contains(&locked.hash));

        // Second block: what the pool holds now. It is accepted.
        let txs = take_stream_a_pool(&manager).await;
        assert_eq!(txs.len(), 2);
        let block = submit(&manager, genesis, 1, txs).await;
        wait_until("the second block is added", || async {
            blockchain.read().await.has_block_hash(&block.hash)
        })
        .await;
        let chain = blockchain.read().await;
        assert_eq!(chain.get_balance(RECEIVER), 2_000);
        assert_eq!(chain.get_nonce(good_1.address()), 1);
        assert_eq!(chain.get_nonce(good_2.address()), 1);
        assert_eq!(chain.get_nonce(locked_sender.address()), 0);
        assert_eq!(manager.pending_count().await, 0);
    }

    /// D3b-1: blocks are filled by fee, not nonce, so a sender's nonce 1 can come
    /// before its nonce 0. Nonce 1 is then skipped; it waits for nonce 0 like any
    /// future-nonce transaction, goes back to the pool once nonce 0 is applied, and
    /// is mined in the next block.
    #[tokio::test]
    async fn test_skipped_future_nonce_transaction_is_mined_later() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&sender, FUNDS)]).await;
        let (first, second) = (signed(&sender, 0), signed(&sender, 1));
        let manager = single_stream_manager(&blockchain);
        manager.add_transaction(first.clone()).await.unwrap();

        take_stream_a_pool(&manager).await;
        let block_1 = submit(&manager, genesis, 1, vec![second.clone(), first.clone()]).await;
        wait_until("the skipped transaction is back in the pool", || async {
            manager.stream_a_pool_size.load(Ordering::Acquire) == 1
        })
        .await;
        assert!(blockchain.read().await.has_block_hash(&block_1.hash));
        assert_eq!(blockchain.read().await.get_nonce(sender.address()), 1);
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([second.hash])
        );
        assert!(manager.future_txs.read().await.queues.is_empty());

        let txs = take_stream_a_pool(&manager).await;
        let block_2 = submit(&manager, block_1.hash, 2, txs).await;
        wait_until("the second block is added", || async {
            blockchain.read().await.has_block_hash(&block_2.hash)
        })
        .await;
        let chain = blockchain.read().await;
        assert_eq!(chain.get_balance(RECEIVER), 2_000);
        assert_eq!(chain.get_nonce(sender.address()), 2);
    }

    /// A block the processor discards before execution (here: its number is not its
    /// parent's plus one) gives its transactions back to the stream's pool, where
    /// they are mined, not to the legacy pool, where they would be stranded.
    #[tokio::test]
    async fn test_discarded_block_returns_transactions_to_stream_pool() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&sender, FUNDS)]).await;
        let tx = signed(&sender, 0);
        let manager = single_stream_manager(&blockchain);
        manager.add_transaction(tx.clone()).await.unwrap();

        // The block says 2; its only parent is genesis, so it must be 1.
        let txs = take_stream_a_pool(&manager).await;
        submit(&manager, genesis, 2, txs).await;
        wait_until("the transaction is back in the pool", || async {
            manager.stream_a_pool_size.load(Ordering::Acquire) == 1
        })
        .await;
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([tx.hash])
        );
        assert!(manager.tx_pool.read().await.is_empty());
        assert!(manager.in_flight_txs.read().await.is_empty());
        assert_eq!(blockchain.read().await.latest_block_number(), 0);

        // It is mined in the next block.
        let txs = take_stream_a_pool(&manager).await;
        let block = submit(&manager, genesis, 1, txs).await;
        wait_until("the block is added", || async {
            blockchain.read().await.has_block_hash(&block.hash)
        })
        .await;
        assert_eq!(blockchain.read().await.get_balance(RECEIVER), 1_000);
    }

    /// A transaction waiting for an earlier nonce moves into the stream's pool once
    /// the block with that nonce is committed, and is mined in the next block.
    #[tokio::test]
    async fn test_promoted_future_transaction_is_mined() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&sender, FUNDS)]).await;
        let (first, second) = (signed(&sender, 0), signed(&sender, 1));
        let manager = single_stream_manager(&blockchain);
        manager.add_transaction(first.clone()).await.unwrap();
        // Nonce 1 is not executable yet: it waits in the future queue.
        manager.add_transaction(second.clone()).await.unwrap();
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([first.hash])
        );

        let txs = take_stream_a_pool(&manager).await;
        let block_1 = submit(&manager, genesis, 1, txs).await;
        wait_until("the waiting transaction is promoted", || async {
            manager.stream_a_pool_size.load(Ordering::Acquire) == 1
        })
        .await;
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([second.hash])
        );
        assert!(manager.tx_pool.read().await.is_empty());
        assert!(manager.future_txs.read().await.queues.is_empty());

        let txs = take_stream_a_pool(&manager).await;
        let block_2 = submit(&manager, block_1.hash, 2, txs).await;
        wait_until("the second block is added", || async {
            blockchain.read().await.has_block_hash(&block_2.hash)
        })
        .await;
        let chain = blockchain.read().await;
        assert_eq!(chain.get_balance(RECEIVER), 2_000);
        assert_eq!(chain.get_nonce(sender.address()), 2);
    }

    /// A transaction waiting for an earlier nonce moves into the pool when a peer's
    /// block applies that nonce, not only when this node's own block does. Without
    /// it the transaction sat in the future queue until it expired: under load a
    /// relayed transaction often arrives before the block with its predecessor, and
    /// the 2026-12-13 load test lost 520 transfers this way.
    #[tokio::test]
    async fn test_future_transaction_is_promoted_after_a_peer_block() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&sender, FUNDS)]).await;
        let (first, second) = (signed(&sender, 0), signed(&sender, 1));
        let manager = single_stream_manager(&blockchain);
        // Relayed before this node has the block with nonce 0: it waits.
        manager.add_transaction(second.clone()).await.unwrap();
        assert!(stream_a_pool_hashes(&manager).await.is_empty());

        // A peer's block applies nonce 0, without passing through this node's pool
        // or block processor.
        {
            let mut chain = blockchain.write().await;
            let mut header =
                BlockHeader::new(vec![genesis], 1, StreamType::StreamA, 10, 1_000_000_000);
            header.cumulative_work = chain
                .expected_cumulative_work(&[genesis], StreamType::StreamA, 10)
                .expect("parent known");
            chain
                .add_block_unchecked(Block::new(header, vec![first]))
                .await
                .unwrap();
            assert_eq!(chain.get_nonce(sender.address()), 1);
        }

        // What each stream loop runs before it draws a block template.
        manager.evict_expired_transactions().await;

        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([second.hash])
        );
        assert!(manager.future_txs.read().await.queues.is_empty());
        // A second copy is still a duplicate.
        assert!(matches!(
            manager.add_transaction(second).await,
            Err(crate::error::BlockchainError::PoolRejected(_))
        ));
        assert_eq!(stream_a_pool_len(&manager).await, 1);
    }

    /// A full pool refuses a transaction that does not pay more than the cheapest
    /// one it holds, and forgets its hash so it can be sent again. It used to take it
    /// and grow past the cap; transfers that all pay the same fee never evicted any.
    #[tokio::test]
    async fn test_full_pool_refuses_a_transaction_it_has_no_room_for() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, _) = funded_chain(&[(&sender, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let tx = signed(&sender, 0);

        fill_stream_a_pool(&manager, FEE).await;
        assert!(matches!(
            manager.add_transaction(tx.clone()).await,
            Err(crate::error::BlockchainError::PoolRejected(_))
        ));
        assert_eq!(stream_a_pool_len(&manager).await, MAX_STREAM_A_POOL_SIZE);
        assert!(!manager.pool_tx_hashes.read().await.contains(&tx.hash));

        // With cheaper ones in the pool it takes the place of one of them.
        *manager.stream_a_pool.write().await = TxPool::default();
        fill_stream_a_pool(&manager, FEE - 1).await;
        manager.add_transaction(tx.clone()).await.unwrap();
        assert_eq!(stream_a_pool_len(&manager).await, MAX_STREAM_A_POOL_SIZE);
        assert!(stream_a_pool_hashes(&manager).await.contains(&tx.hash));
        assert!(manager.pool_tx_hashes.read().await.contains(&tx.hash));
    }

    /// The pool holds one transaction per sender and nonce: only one can apply. A
    /// second replaces it for a clearly higher fee, whichever stream's pool it is in.
    #[tokio::test]
    async fn test_pool_holds_one_transaction_per_nonce() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, _) = funded_chain(&[(&sender, 100 * FEE)]).await;
        let manager = MiningManager::new(blockchain, Address([9u8; 20]));
        // Both streams mine, so adds take turns between the two pools.
        manager.mining_streams.store(0b11, Ordering::Release);
        let with_fee = |fee: u128| {
            Transaction::new(sender.address(), RECEIVER, 1_000, fee, 0)
                .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign_pq(&sender)
                .unwrap()
        };
        let pooled = || async {
            let a = manager.stream_a_pool.read().await;
            let b = manager.stream_b_pool.read().await;
            assert_eq!(manager.stream_a_pool_size.load(Ordering::Acquire), a.len());
            assert_eq!(manager.stream_b_pool_size.load(Ordering::Acquire), b.len());
            a.iter()
                .chain(b.iter())
                .map(|p| p.tx.hash)
                .collect::<Vec<_>>()
        };

        let first = with_fee(2 * FEE);
        manager.add_transaction(first.clone()).await.unwrap();
        for fee in [FEE, 2 * FEE + 1, 2 * FEE + FEE / 5] {
            let second = with_fee(fee);
            assert!(matches!(
                manager.add_transaction(second.clone()).await,
                Err(crate::error::BlockchainError::PoolRejected(_))
            ));
            assert!(!manager.pool_tx_hashes.read().await.contains(&second.hash));
            assert_eq!(pooled().await, [first.hash]);
        }

        let better = with_fee(3 * FEE);
        manager.add_transaction(better.clone()).await.unwrap();
        assert_eq!(pooled().await, [better.hash]);
        assert!(!manager.pool_tx_hashes.read().await.contains(&first.hash));
    }

    /// The marks of a full block are kept: 10,000 and more are not a leak. Only a mark
    /// left long after its transaction expired goes.
    #[tokio::test]
    async fn test_in_flight_marks_outlast_a_full_block() {
        let (blockchain, _) = funded_chain(&[]).await;
        let manager = single_stream_manager(&blockchain);
        let now = Instant::now();
        let marks = STREAM_A_MAX_TXS + STREAM_B_MAX_TXS;
        for i in 0..marks as u64 {
            let mut hash = Hash([0; 32]);
            hash.0[..8].copy_from_slice(&i.to_le_bytes());
            manager.in_flight_txs.write().await.insert(hash, now);
        }
        manager.evict_expired_transactions().await;
        assert_eq!(manager.in_flight_txs.read().await.len(), marks);

        // A clock that started recently cannot name a time that long ago.
        if let Some(old) = now.checked_sub(Duration::from_secs(2 * TX_TTL_SECS)) {
            let stale = Hash([0xff; 32]);
            manager.in_flight_txs.write().await.insert(stale, old);
            manager.evict_expired_transactions().await;
            assert_eq!(manager.in_flight_txs.read().await.len(), marks);
        }
    }

    /// A sender that cannot pay gets no place in the pool or the future-nonce queue,
    /// whatever fee it names. It used to, so free keys could push paying transactions
    /// out of a full pool.
    #[tokio::test]
    async fn test_pool_refuses_a_sender_that_cannot_pay() {
        let sender = PqAccount::new_dilithium3();
        let cost = 1_000 + FEE;
        let (blockchain, _) = funded_chain(&[(&sender, cost - 1)]).await;
        let manager = single_stream_manager(&blockchain);
        fill_stream_a_pool(&manager, FEE - 1).await;
        let (ready, queued) = (signed(&sender, 0), signed(&sender, 1));

        for tx in [&ready, &queued] {
            assert!(matches!(
                manager.add_transaction(tx.clone()).await,
                Err(crate::error::BlockchainError::PoolRejected(_))
            ));
            assert!(!manager.pool_tx_hashes.read().await.contains(&tx.hash));
            // Nor a record of its arrival, which could push out a waiting one's.
            assert!(!manager.ordering_context.read().await.has_arrival(&tx.hash));
        }
        // Nothing was evicted for it.
        assert!(manager
            .stream_a_pool
            .read()
            .await
            .iter()
            .all(|pooled| pooled.tx.fee == FEE - 1));
        assert_eq!(stream_a_pool_len(&manager).await, MAX_STREAM_A_POOL_SIZE);

        // Once the account holds the cost, both are taken.
        blockchain
            .write()
            .await
            .set_balance(sender.address(), cost)
            .unwrap();
        manager.add_transaction(ready.clone()).await.unwrap();
        manager.add_transaction(queued.clone()).await.unwrap();
        assert!(stream_a_pool_hashes(&manager).await.contains(&ready.hash));
        for tx in [&ready, &queued] {
            assert!(manager.ordering_context.read().await.has_arrival(&tx.hash));
        }
    }

    /// A transaction the pool would refuse anyway is refused before its signature is
    /// checked. These have none, and the reason given is the cheap one.
    #[tokio::test]
    async fn test_cheap_refusals_come_before_the_signature_check() {
        use crate::error::BlockchainError::PoolRejected;
        let (poor, spent, funded) = (
            PqAccount::new_dilithium3(),
            PqAccount::new_dilithium3(),
            PqAccount::new_dilithium3(),
        );
        let (blockchain, _) = funded_chain(&[(&spent, FUNDS), (&funded, FUNDS)]).await;
        blockchain
            .write()
            .await
            .set_nonce(spent.address(), 1)
            .unwrap();
        let manager = single_stream_manager(&blockchain);
        let unsigned = |account: &PqAccount, nonce: u64| {
            let mut tx = signed(account, nonce);
            tx.pq_signature = None;
            tx
        };

        // Signed by nobody, and the signature check says so: a fault, not a refusal.
        let refused = manager.add_transaction(unsigned(&funded, 0)).await;
        assert!(
            matches!(refused, Err(ref e) if !matches!(e, PoolRejected(_))),
            "{:?}",
            refused
        );
        manager.add_transaction(signed(&funded, 0)).await.unwrap();

        for (tx, reason) in [
            (unsigned(&poor, 0), "sender cannot pay the value and fee"),
            (unsigned(&spent, 0), "nonce too low"),
            (unsigned(&funded, 0), "duplicate transaction"),
        ] {
            match manager.add_transaction(tx).await {
                Err(PoolRejected(given)) => assert_eq!(given, reason),
                other => panic!("expected {:?}, got {:?}", reason, other),
            }
        }
    }

    /// With both streams mining and one pool full, transactions go to the other one
    /// instead of every second one being refused.
    #[tokio::test]
    async fn test_transactions_go_to_the_stream_with_room() {
        let accounts: Vec<PqAccount> = (0..4).map(|_| PqAccount::new_dilithium3()).collect();
        let funded: Vec<(&PqAccount, u128)> = accounts.iter().map(|a| (a, FUNDS)).collect();
        let (blockchain, _) = funded_chain(&funded).await;
        let manager = MiningManager::new(blockchain.clone(), Address([9u8; 20]));
        fill_stream_a_pool(&manager, FEE).await;

        for account in &accounts {
            manager.add_transaction(signed(account, 0)).await.unwrap();
        }
        assert_eq!(stream_a_pool_len(&manager).await, MAX_STREAM_A_POOL_SIZE);
        assert_eq!(manager.stream_b_pool_size.load(Ordering::Acquire), 4);
    }

    /// A queued transaction whose turn comes while the pool is full waits in the
    /// queue, both when this node's own block applies the earlier nonce and when the
    /// next template looks for ready ones. It enters the pool once there is room.
    #[tokio::test]
    async fn test_queued_transaction_waits_while_the_pool_is_full() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, genesis) = funded_chain(&[(&sender, FUNDS)]).await;
        let (first, second) = (signed(&sender, 0), signed(&sender, 1));
        let manager = single_stream_manager(&blockchain);
        manager.add_transaction(second.clone()).await.unwrap();
        fill_stream_a_pool(&manager, FEE).await;

        submit(&manager, genesis, 1, vec![first]).await;
        wait_until("nonce 0 applies", || async {
            blockchain.read().await.get_nonce(sender.address()) == 1
        })
        .await;
        // Long enough for the block processor to get past its promotion step.
        sleep(Duration::from_millis(200)).await;
        manager.promote_ready_future_txs().await;
        assert_eq!(stream_a_pool_len(&manager).await, MAX_STREAM_A_POOL_SIZE);
        assert_eq!(
            manager.future_txs.read().await.queues[&sender.address()].len(),
            1,
            "the queued transaction must still wait"
        );
        assert!(manager.pool_tx_hashes.read().await.contains(&second.hash));

        take_stream_a_pool(&manager).await;
        manager.promote_ready_future_txs().await;
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([second.hash])
        );
        assert!(manager.future_txs.read().await.queues.is_empty());
        assert!(manager.pool_tx_hashes.read().await.contains(&second.hash));
    }

    /// A pool at its memory limit takes a transaction only in place of ones that
    /// together pay less, and the total follows every change.
    #[test]
    fn test_pool_makes_room_by_memory_and_fee() {
        let tx = |fee, data| {
            let mut tx = Transaction::new(Address([7u8; 20]), RECEIVER, 1, fee, 0);
            tx.data = vec![0; data];
            tx
        };
        let total = |pool: &TxPool| pool.iter().map(|p| tx_bytes(&p.tx)).sum::<usize>();
        let fees = |pool: &TxPool| {
            let mut fees: Vec<u128> = pool.iter().map(|p| p.tx.fee).collect();
            fees.sort_unstable();
            fees
        };
        let mut pool = TxPool::default();
        for fee in [40, 10, 30, 20] {
            pool.push(PooledTransaction::new(tx(fee, 10_000)));
        }
        let limits = PoolLimits {
            txs: 100,
            bytes: pool.bytes,
        };
        assert!(pool.is_full(limits));

        // It needs the place of three, which pay 60 together.
        let large = |fee| tx(fee, 30_000);
        assert!(pool.make_room(&large(60), limits).is_none());
        assert_eq!(fees(&pool), [10, 20, 30, 40]);
        let evicted = pool.make_room(&large(61), limits).unwrap();
        assert_eq!(evicted.len(), 3);
        pool.push(PooledTransaction::new(large(61)));
        assert_eq!(fees(&pool), [40, 61]);
        assert_eq!(pool.bytes, total(&pool));
        assert!(pool.bytes <= limits.bytes);

        // Past the limit, as after a block's transactions came back, one goes for one.
        let over = PoolLimits { txs: 100, bytes: 1 };
        assert_eq!(pool.make_room(&tx(41, 10_000), over).unwrap().len(), 1);
        assert_eq!(fees(&pool), [61]);
        assert_eq!(pool.bytes, total(&pool));

        pool.push(PooledTransaction::new(tx(5, 10)));
        pool.retain(|p| p.tx.fee > 5);
        assert_eq!(pool.bytes, total(&pool));
        pool.pop().unwrap();
        assert_eq!(pool.bytes, 0);
    }

    /// The node's own pool stops at its memory limit: a transaction that does not pay
    /// more than the cheapest one is refused, and one that does replaces it.
    #[tokio::test]
    async fn test_stream_pool_stops_at_its_memory_limit() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, _) = funded_chain(&[(&sender, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let tx = signed(&sender, 0);
        let mut filler = tx.clone();
        filler.hash = Hash([7u8; 32]);
        filler.from = Address([7u8; 20]);
        {
            let mut pool = manager.stream_a_pool.write().await;
            pool.push(PooledTransaction::new(filler.clone()));
            // As if the rest of the limit were taken.
            pool.bytes = STREAM_A_POOL_LIMITS.bytes;
        }
        manager.stream_a_pool_size.store(1, Ordering::Release);

        assert!(matches!(
            manager.add_transaction(tx.clone()).await,
            Err(crate::error::BlockchainError::PoolRejected(_))
        ));
        assert_eq!(stream_a_pool_len(&manager).await, 1);

        manager.stream_a_pool.write().await.txs[0].tx.fee = tx.fee - 1;
        manager.add_transaction(tx.clone()).await.unwrap();
        assert_eq!(stream_a_pool_len(&manager).await, 1);
        assert_eq!(
            stream_a_pool_hashes(&manager).await,
            HashSet::from([tx.hash])
        );
    }

    /// The future-nonce queue stops at its memory limit, however many senders share
    /// it: past that a transaction is refused and its hash forgotten. It had a limit
    /// for each sender only, and keys are free.
    #[tokio::test]
    async fn test_future_queue_stops_at_its_memory_limit() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, _) = funded_chain(&[(&sender, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let tx = signed(&sender, 1);

        // Other senders, each with one transaction of the largest size allowed.
        let filler = |i: u32| {
            let mut from = [0u8; 20];
            from[..4].copy_from_slice(&i.to_be_bytes());
            let mut tx = Transaction::new(Address(from), RECEIVER, 1, FEE, 1);
            tx.data = vec![0; crate::blockchain::MAX_TX_DATA_SIZE];
            tx
        };
        let mut fillers = 0;
        {
            let mut futures = manager.future_txs.write().await;
            while futures.has_room_for(&tx) {
                futures.insert(PooledTransaction::new(filler(fillers)));
                fillers += 1;
            }
        }
        assert!(matches!(
            manager.add_transaction(tx.clone()).await,
            Err(crate::error::BlockchainError::PoolRejected(_))
        ));
        assert!(!manager.pool_tx_hashes.read().await.contains(&tx.hash));

        // With room again the same transaction is queued.
        manager
            .future_txs
            .write()
            .await
            .remove(&filler(0).from, 1)
            .unwrap();
        manager.add_transaction(tx.clone()).await.unwrap();

        // The running total follows what is queued, down to nothing.
        let mut futures = manager.future_txs.write().await;
        let one = tx_bytes(&filler(0));
        assert_eq!(futures.bytes, (fillers as usize - 1) * one + tx_bytes(&tx));
        futures.insert(PooledTransaction::new(tx.clone()));
        let later = Instant::now() + Duration::from_secs(FUTURE_TX_TTL_SECS + 1);
        assert_eq!(futures.remove_stale(later).len(), fillers as usize);
        assert_eq!(futures.bytes, 0);
        assert!(futures.queues.is_empty());
    }

    /// A transaction declares at least the gas its data and signature cost. One with
    /// 128 KiB of data and little more than a transfer's gas is refused, saying what
    /// it needs; with that gas it is taken.
    #[tokio::test]
    async fn test_pool_refuses_gas_below_what_the_data_costs() {
        let sender = PqAccount::new_dilithium3();
        let data = vec![1u8; crate::blockchain::MAX_TX_DATA_SIZE];
        let needed = 21_000 + 16 * data.len() as u64;
        let fee = u128::from(needed) * MIN_BASE_FEE_PER_GAS;
        let (blockchain, _) = funded_chain(&[(&sender, 2 * fee)]).await;
        let manager = single_stream_manager(&blockchain);
        let with_gas = |gas_limit: u64| {
            let mut tx = Transaction::new(sender.address(), RECEIVER, 0, fee, 0);
            tx.data = data.clone();
            tx.gas_limit = gas_limit;
            tx.with_chain_id(crate::types::DEFAULT_CHAIN_ID)
                .sign_pq(&sender)
                .unwrap()
        };

        let refused = manager.add_transaction(with_gas(27_000)).await;
        assert!(
            matches!(
                &refused,
                Err(crate::error::BlockchainError::PoolRejected(reason))
                    if reason.contains(&needed.to_string())
            ),
            "{refused:?}"
        );
        manager.add_transaction(with_gas(needed)).await.unwrap();
        assert_eq!(stream_a_pool_len(&manager).await, 1);
    }

    /// The intrinsic gas of a contract creation adds 32,000 and 2 per word of init
    /// code; zero bytes cost 4.
    #[test]
    fn test_intrinsic_gas() {
        let mut tx = Transaction::new(Address([1; 20]), RECEIVER, 0, FEE, 0);
        assert_eq!(crate::blockchain::intrinsic_gas(&tx), 21_000);
        tx.data = vec![0, 0, 1];
        assert_eq!(crate::blockchain::intrinsic_gas(&tx), 21_000 + 4 + 4 + 16);
        tx.to = Address::zero();
        tx.data = vec![1; 33];
        assert_eq!(
            crate::blockchain::intrinsic_gas(&tx),
            21_000 + 33 * 16 + 32_000 + 2 * 2
        );
    }

    /// EIP-1559: the priority fee is part of the most a sender pays per gas, so one
    /// above `max_fee_per_gas` is refused.
    #[tokio::test]
    async fn test_pool_refuses_a_priority_fee_above_the_max_fee() {
        let sender = PqAccount::new_dilithium3();
        let (blockchain, _) = funded_chain(&[(&sender, FUNDS)]).await;
        let manager = single_stream_manager(&blockchain);
        let mut tx = Transaction::new(sender.address(), RECEIVER, 1_000, FEE, 0);
        tx.max_fee_per_gas = Some(MIN_BASE_FEE_PER_GAS);
        tx.max_priority_fee_per_gas = Some(MIN_BASE_FEE_PER_GAS + 1);
        let tx = tx
            .with_chain_id(crate::types::DEFAULT_CHAIN_ID)
            .sign_pq(&sender)
            .unwrap();
        let refused = manager.add_transaction(tx).await;
        assert!(
            matches!(
                &refused,
                Err(crate::error::BlockchainError::PoolRejected(reason))
                    if reason.contains("priority")
            ),
            "{refused:?}"
        );
        assert_eq!(stream_a_pool_len(&manager).await, 0);
    }

    /// Transactions are taken by what they pay per gas. A large total fee spread
    /// over a large gas limit, or a priority fee above what the fee covers, does not
    /// put a transaction ahead of one that pays more per gas.
    #[test]
    fn test_inclusion_goes_by_what_a_transaction_pays_per_gas() {
        let paying = Transaction::new(Address([1; 20]), RECEIVER, 0, 2 * FEE, 0);
        let mut bulky = Transaction::new(Address([3; 20]), RECEIVER, 0, 10 * FEE, 0);
        bulky.gas_limit = 210_000;
        let mut inflated = Transaction::new(Address([4; 20]), RECEIVER, 0, FEE, 0);
        inflated.max_fee_per_gas = Some(u128::MAX);
        inflated.max_priority_fee_per_gas = Some(u128::MAX / 2);

        let mut pool: Vec<PooledTransaction> = [&bulky, &inflated, &paying]
            .into_iter()
            .map(|tx| PooledTransaction::new(tx.clone()))
            .collect();
        sort_highest_rank_last(&mut pool);
        assert_eq!(pool.pop().unwrap().tx.hash, paying.hash);

        for policy in [
            ordering::OrderingPolicy::FeeBased,
            ordering::OrderingPolicy::TimeWeighted,
        ] {
            let ordered = ordering::order_transactions(
                vec![bulky.clone(), inflated.clone(), paying.clone()],
                policy,
                &mut ordering::OrderingContext::new(),
            );
            assert_eq!(ordered[0].hash, paying.hash, "{}", policy.name());
        }
    }
}

#[cfg(test)]
mod block_gas_tests {
    use super::*;

    #[test]
    fn test_template_keeps_within_block_gas() {
        let base_fee = MIN_BASE_FEE_PER_GAS;
        let with_gas = |nonce: u64, gas: u64| {
            let fee = base_fee * u128::from(gas);
            let mut tx = Transaction::new(Address([1u8; 20]), Address([2u8; 20]), 0, fee, nonce);
            tx.gas_limit = gas;
            tx
        };
        let gas = |txs: &[Transaction]| txs.iter().map(|tx| tx.gas_limit).collect::<Vec<_>>();

        // 15M does not fit after 20M, but the 10M behind it does; then nothing fits.
        let (fit, rest) = split_for_template(
            vec![
                with_gas(0, 20_000_000),
                with_gas(1, 15_000_000),
                with_gas(2, 10_000_000),
                with_gas(3, 21_000),
            ],
            base_fee,
        );
        assert_eq!(gas(&fit), vec![20_000_000, 10_000_000]);
        assert_eq!(gas(&rest), vec![15_000_000, 21_000]);
        assert!(fit.iter().map(|tx| tx.gas_limit).sum::<u64>() <= MAX_BLOCK_GAS);

        // A fee one unit short of base fee times gas limit is passed over, even with room.
        let mut short = with_gas(4, 21_000);
        short.fee -= 1;
        let (fit, rest) = split_for_template(vec![short, with_gas(5, 21_000)], base_fee);
        assert_eq!(fit.iter().map(|tx| tx.nonce).collect::<Vec<_>>(), vec![5]);
        assert_eq!(rest.iter().map(|tx| tx.nonce).collect::<Vec<_>>(), vec![4]);
    }
}

#[cfg(test)]
mod sync_pause_tests {
    use super::*;

    const RETRY_MS: u64 = SYNC_RETRY_HOLD.as_millis() as u64;

    /// One session ending does not resume mining while another is open
    /// (testnet, 2026-12-07: a node mined its own branch between syncs).
    #[test]
    fn overlapping_sessions_keep_mining_paused_until_the_last_ends() {
        let pause = SyncPause::default();
        assert!(!pause.is_paused(1_000));
        pause.begin(0);
        pause.begin(0);
        pause.end(false, 1_000);
        assert!(pause.is_paused(1_000));
        pause.end(false, 1_000);
        assert!(!pause.is_paused(1_000));
        // An extra end does not underflow into a permanent pause.
        pause.end(false, 1_000);
        pause.begin(0);
        assert!(pause.is_paused(1_000));
        pause.end(false, 1_000);
        assert!(!pause.is_paused(1_000));
    }

    /// While a session is open, progress gives the block number the first session
    /// began at and the highest downloaded; with none open there is none.
    #[test]
    fn progress_spans_the_open_sessions() {
        let pause = SyncPause::default();
        assert_eq!(pause.progress(), None);
        pause.begin(100);
        pause.saw_block(400);
        pause.saw_block(250);
        // A second session does not move the starting point.
        pause.begin(300);
        assert_eq!(pause.progress(), Some((100, 400)));
        pause.end(false, 1_000);
        assert_eq!(pause.progress(), Some((100, 400)));
        pause.end(false, 1_000);
        assert_eq!(pause.progress(), None);
        // A held pause is not a sync in progress.
        pause.hold_until(50_000);
        assert_eq!(pause.progress(), None);
        // The next catch-up starts afresh.
        pause.begin(500);
        assert_eq!(pause.progress(), Some((500, 500)));
    }

    /// A failed session holds mining until the retry; a finished one does not.
    #[test]
    fn a_failed_session_holds_mining_for_the_retry() {
        let pause = SyncPause::default();
        pause.begin(0);
        pause.end(true, 1_000);
        assert!(pause.is_paused(1_000));
        assert!(pause.is_paused(1_000 + RETRY_MS - 1));
        assert!(!pause.is_paused(1_000 + RETRY_MS));

        pause.begin(0);
        pause.end(false, 1_000 + RETRY_MS);
        assert!(!pause.is_paused(1_000 + RETRY_MS));
    }

    /// A shorter hold set later does not cut an existing one short.
    #[test]
    fn a_hold_is_never_shortened() {
        let pause = SyncPause::default();
        pause.hold_until(50_000);
        pause.hold_until(10_000);
        assert!(pause.is_paused(49_999));
        assert!(!pause.is_paused(50_000));
    }
}

#[cfg(test)]
mod fee_order_tests {
    use super::*;

    /// Block assembly pops from a fee-sorted pool. Every pick, not just the first,
    /// must be the highest fee left; `swap_remove(0)` on a descending sort took the
    /// highest and then the cheapest.
    #[test]
    fn popping_a_sorted_pool_takes_the_highest_fees_in_order() {
        let mut pool: Vec<PooledTransaction> = [5u128, 1, 9, 3, 7, 2]
            .iter()
            .enumerate()
            .map(|(i, &fee)| {
                PooledTransaction::new(Transaction::new(
                    Address([i as u8 + 1; 20]),
                    Address([0xee; 20]),
                    0,
                    fee,
                    0,
                ))
            })
            .collect();

        sort_highest_rank_last(&mut pool);
        let picked: Vec<u128> = (0..3).map(|_| pool.pop().unwrap().tx.fee).collect();

        assert_eq!(picked, vec![9, 7, 5]);
        let mut left: Vec<u128> = pool.iter().map(|p| p.tx.fee).collect();
        left.sort_unstable();
        assert_eq!(left, vec![1, 2, 3]);
    }
}

#[cfg(test)]
pub(crate) mod mining_start_tests {
    use super::*;

    /// A manager whose chain is not ready, so its mining loops wait without mining.
    pub(crate) fn idle_manager() -> MiningManager {
        let chain = Arc::new(RwLock::new(Blockchain::new()));
        let mut manager = MiningManager::new(chain, Address([7u8; 20]));
        // A pruner sees a stop on its next tick; a short interval makes that soon.
        manager.set_pruning_config(1, true, 100);
        manager
    }

    /// Waits up to 10 s for the running mining loops to settle at `expected`.
    pub(crate) async fn wait_for_tasks(manager: &MiningManager, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while manager.running_mining_tasks() != expected && Instant::now() < deadline {
            sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(manager.running_mining_tasks(), expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_starts_at_once_run_one_set_of_loops() {
        let manager = Arc::new(idle_manager());
        let start = |m: Arc<MiningManager>| tokio::spawn(async move { m.start_mining().await });
        let (one, two) = tokio::join!(start(manager.clone()), start(manager.clone()));
        one.unwrap();
        two.unwrap();
        // Stream A, Stream B and the pruner, once.
        assert_eq!(manager.running_mining_tasks(), 3);

        manager.stop_mining().await;
        wait_for_tasks(&manager, 0).await;
    }

    #[tokio::test]
    async fn a_start_while_mining_does_nothing() {
        let manager = idle_manager();
        assert!(manager.start_mining_streams(true, false).await);
        assert!(!manager.start_mining_streams(true, true).await);
        // Stream A and the pruner: no second set, and Stream B stays off.
        assert_eq!(manager.running_mining_tasks(), 2);
        assert_eq!(manager.mining_streams.load(Ordering::Acquire), 0b01);

        manager.stop_mining().await;
        wait_for_tasks(&manager, 0).await;
    }

    #[tokio::test]
    async fn stop_then_start_leaves_one_set_of_loops() {
        let manager = idle_manager();
        assert!(manager.start_mining_streams(true, true).await);
        manager.stop_mining().await;
        // At once, before the first loops have looked at the flag again. They used
        // to see mining on and keep running beside the new set.
        assert!(manager.start_mining_streams(true, true).await);
        wait_for_tasks(&manager, 3).await;
        // Longer than the loops take to check again: still one set.
        sleep(Duration::from_millis(1500)).await;
        assert_eq!(manager.running_mining_tasks(), 3);

        manager.stop_mining().await;
        wait_for_tasks(&manager, 0).await;
    }

    #[tokio::test]
    async fn resume_keeps_a_single_stream_node_on_stream_a() {
        let manager = idle_manager();
        manager.start_mining_single_stream().await;
        manager.stop_mining().await;
        assert!(manager.resume_mining().await);
        assert_eq!(manager.mining_streams.load(Ordering::Acquire), 0b01);
        wait_for_tasks(&manager, 2).await;

        manager.stop_mining().await;
        wait_for_tasks(&manager, 0).await;
    }
}
