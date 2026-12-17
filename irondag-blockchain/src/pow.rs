//! Proof-of-Work implementation
//!
//! Implements actual cryptographic mining for BraidCore architecture:
//! - Stream A: Blake3 hashing (ASIC-friendly)
//! - Stream B: Argon2d, memory-hard (CPU; GPU via OpenCL planned)
//! - Stream C: no proof of work; consensus refuses Stream C blocks
//!
//! ## Performance Optimizations
//! - Stream B hashes run on a fixed pool, one preallocated buffer per worker
//! - Early termination on difficulty check (check leading bytes first)
//! - Zero-allocation mining loop (nonce update inline)
//! - Parallel mining with per-thread optimized state

use crate::blockchain::BlockHeader;
use crate::types::{Hash, StreamType};
use blake3;
use sha3::{Digest, Keccak256};
use std::sync::Arc;
use tracing::{info, warn};

/// Target block times (in seconds)
pub const STREAM_A_TARGET_TIME: u64 = 10;
/// Stream B: 5s target (reduces Argon2d CPU/memory pressure on 4-core nodes)
pub const STREAM_B_TARGET_TIME: u64 = 5;

/// Difficulty is the expected number of hashes needed to find a block. A block hash
/// is valid when, read as a big-endian 256-bit number, it is at most
/// `(2^256 - 1) / difficulty`. The work a block proves is its difficulty.
///
/// Every block's difficulty is fixed by consensus (`lwma_next_difficulty` over its
/// ancestors); a miner cannot choose it. These starting values are also the floor.
pub const INITIAL_DIFFICULTY_A: u64 = 512;
pub const INITIAL_DIFFICULTY_B: u64 = 32;

/// Number of solve times the difficulty adjustment averages (per stream).
pub const DAA_WINDOW: usize = 60;

/// Solve times are clamped to [1, DAA_MAX_SOLVETIME_FACTOR * target time] so a single
/// block's timestamp can only move the average a bounded amount.
pub const DAA_MAX_SOLVETIME_FACTOR: u64 = 6;

/// Fork 5: how long a stream may have no block before its difficulty eases, in
/// seconds of median time past (`ease_quiet_stream`).
pub const DAA_QUIET_GRACE: u64 = 300;

/// Fork 5: past `DAA_QUIET_GRACE`, the difficulty halves once per this many seconds.
pub const DAA_QUIET_HALVING: u64 = 20;

/// Maximum nonce value (2^64 - 1)
pub const MAX_NONCE: u64 = u64::MAX;

/// Target block time for a mining stream, in seconds
pub fn target_block_time(stream_type: StreamType) -> u64 {
    match stream_type {
        StreamType::StreamB => STREAM_B_TARGET_TIME,
        _ => STREAM_A_TARGET_TIME,
    }
}

/// Starting (and minimum) difficulty for a mining stream
pub fn initial_difficulty(stream_type: StreamType) -> u64 {
    match stream_type {
        StreamType::StreamB => INITIAL_DIFFICULTY_B,
        _ => INITIAL_DIFFICULTY_A,
    }
}

/// Target for a difficulty: the largest valid hash, as big-endian bytes.
/// `(2^256 - 1) / difficulty`. Returns an all-zero target for difficulty 0;
/// `meets_difficulty` rejects 0 outright.
pub fn difficulty_to_target(difficulty: u64) -> [u8; 32] {
    let mut target = [0u8; 32];
    if difficulty == 0 {
        return target;
    }
    let t = primitive_types::U256::MAX / primitive_types::U256::from(difficulty);
    t.to_big_endian(&mut target);
    target
}

/// Check if a hash meets a difficulty (expected number of hashes). Difficulty 0 never does.
pub fn meets_difficulty(hash: &Hash, difficulty: u64) -> bool {
    if difficulty == 0 {
        return false;
    }
    // Big-endian byte comparison equals numeric comparison of 256-bit values.
    hash.0 <= difficulty_to_target(difficulty)
}

/// `difficulty_to_target` worked out once for a loop over many nonces, so the
/// 256-bit division is not repeated per hash. `None` for difficulty 0, which no
/// hash meets.
fn loop_target(difficulty: u64) -> Option<[u8; 32]> {
    (difficulty != 0).then(|| difficulty_to_target(difficulty))
}

/// `meets_difficulty` against a target from `loop_target`.
#[inline]
fn meets_target(hash: &Hash, target: Option<&[u8; 32]>) -> bool {
    target.is_some_and(|t| hash.0 <= *t)
}

/// Bytes every proof-of-work hash commits to, and the offset of the nonce in them.
/// They cover each header field consensus depends on, including the coinbase that
/// is paid (D2), the base fee that sets the fee split, the state root (D0b), the
/// hash of the miner's signing key and the cumulative work the block commits
/// (Fork 1), so changing any of them invalidates the work. Mining loops patch the
/// nonce in place at the offset.
pub fn pow_preimage(header: &BlockHeader, transactions_root: &Hash) -> (Vec<u8>, usize) {
    let mut bytes = Vec::with_capacity(256);
    for parent in &header.parent_hashes {
        bytes.extend_from_slice(parent);
    }
    bytes.extend_from_slice(&header.block_number.to_le_bytes());
    bytes.extend_from_slice(&header.difficulty.to_le_bytes());
    bytes.extend_from_slice(&header.timestamp.to_le_bytes());
    let nonce_offset = bytes.len();
    bytes.extend_from_slice(&header.nonce.to_le_bytes());
    bytes.extend_from_slice(&header.stream_type.to_bytes());
    bytes.extend_from_slice(transactions_root);
    bytes.extend_from_slice(&[header.hash_version]);
    bytes.extend_from_slice(&header.coinbase.0);
    bytes.extend_from_slice(&header.state_root);
    bytes.extend_from_slice(&header.base_fee_per_gas.to_le_bytes());
    bytes.extend_from_slice(&header.miner_key_hash);
    bytes.extend_from_slice(&header.cumulative_work.to_le_bytes());
    (bytes, nonce_offset)
}

/// Hash block header using Blake3 (Stream A - ASIC)
pub fn hash_blake3(header: &BlockHeader, transactions_root: &Hash) -> Hash {
    hash_blake3_from_bytes(&pow_preimage(header, transactions_root).0)
}

/// Stream B proof-of-work hash: Argon2d (RFC 9106) over the PoW preimage, with
/// `STREAM_B_MEMORY_KIB` of memory, one pass and one lane.
///
/// Argon2d picks each block it reads from the value of the block before, so the
/// reads jump around the whole buffer in an order nobody knows in advance. Keeping
/// less than the full buffer means recomputing the blocks that were dropped. That
/// makes it memory-hard; it is still GPU-mineable and gives no lasting ASIC
/// resistance. It replaced B3MemHash, whose sequential reads ran in constant memory
/// (threat model D7). See `docs/STREAM_B_ARGON2D.md`.
///
/// Runs on the Stream B pool (`stream_b_pool`), so however many threads call it, at
/// most one buffer per pool worker exists. Called from a thread outside the pool, it
/// blocks until a worker has run it.
pub fn hash_argon2d(header: &BlockHeader, transactions_root: &Hash) -> Hash {
    stream_b_pool().hash(header, transactions_root)
}

/// Argon2d memory per Stream B hash, in 1 KiB blocks. Part of consensus: changing
/// it changes every Stream B hash.
pub const STREAM_B_MEMORY_KIB: u32 = 64 * 1024;

/// Argon2 salt for Stream B: a fixed domain tag. The nonce and the rest of the
/// header are in the password, so every nonce needs its own full memory fill.
const STREAM_B_SALT: &[u8] = b"IronDAG Stream B PoW v1";

/// Argon2d (version 0x13) with one pass, one lane and a 32-byte output. Part of
/// consensus.
const STREAM_B_PARAMS: argon2::Params =
    match argon2::Params::new(STREAM_B_MEMORY_KIB, 1, 1, Some(32)) {
        Ok(params) => params,
        Err(_) => panic!("invalid Stream B Argon2 parameters"),
    };

fn stream_b_argon2() -> argon2::Argon2<'static> {
    argon2::Argon2::new(
        argon2::Algorithm::Argon2d,
        argon2::Version::V0x13,
        STREAM_B_PARAMS,
    )
}

/// Argon2d over raw preimage bytes with the caller's buffer, which must hold
/// `STREAM_B_MEMORY_KIB` blocks.
fn argon2d_with_buffer(input: &[u8], memory: &mut [argon2::Block]) -> Hash {
    let mut out = [0u8; 32];
    match stream_b_argon2().hash_password_into_with_memory(input, STREAM_B_SALT, &mut out, memory) {
        Ok(()) => Hash(out),
        // Only with a short buffer or a preimage of 4 GiB or more. All ones never
        // meets a target.
        Err(_) => Hash([0xff; 32]),
    }
}

// ============================================================================
// Stream B hash pool
// ============================================================================

/// Most memory all Stream B hash buffers may take together. The pool has one
/// worker per CPU, fewer if their buffers would not fit.
pub const STREAM_B_MEMORY_BUDGET: usize = 1 << 30;

/// Working memory one Stream B hash needs.
pub const STREAM_B_BUFFER_BYTES: usize = STREAM_B_MEMORY_KIB as usize * 1024;

/// Buffers allocated for Stream B hashing in this process. Only pool workers
/// allocate one, each once, so this stays at the pool's size.
static STREAM_B_BUFFERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

thread_local! {
    /// A pool worker's hashing buffer, allocated when the worker starts.
    static STREAM_B_BUFFER: std::cell::RefCell<Vec<argon2::Block>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Hash with this thread's buffer. Only pool workers call this.
fn hash_argon2d_on_worker(header: &BlockHeader, transactions_root: &Hash) -> Hash {
    let (input, _) = pow_preimage(header, transactions_root);
    STREAM_B_BUFFER.with(|buf| {
        let mut memory = buf.borrow_mut();
        if memory.len() != STREAM_B_MEMORY_KIB as usize {
            allocate_stream_b_buffer(&mut memory);
        }
        argon2d_with_buffer(&input, &mut memory)
    })
}

/// Argon2 overwrites the whole buffer on every hash, so it is never cleared.
fn allocate_stream_b_buffer(memory: &mut Vec<argon2::Block>) {
    *memory = vec![argon2::Block::new(); STREAM_B_MEMORY_KIB as usize];
    STREAM_B_BUFFERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Every Stream B hash runs on this pool's fixed set of worker threads, each with
/// one buffer allocated when it starts, so hashing memory never exceeds
/// `size * STREAM_B_BUFFER_BYTES`. Async callers take a permit before queueing
/// work: a permit stands for one worker, so waiting happens in async tasks, not
/// in blocked threads. Mining queues one job per nonce and holds nothing between
/// them, so it cannot keep verification waiting for long: the queue is first in,
/// first out.
pub struct StreamBPool {
    workers: rayon::ThreadPool,
    permits: Arc<tokio::sync::Semaphore>,
    size: usize,
    queued: std::sync::atomic::AtomicUsize,
    jobs: std::sync::atomic::AtomicU64,
    wait_nanos: std::sync::atomic::AtomicU64,
    dropped: std::sync::atomic::AtomicU64,
}

/// A snapshot of the pool's counters, for metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamBPoolStats {
    /// Worker threads, and buffers.
    pub size: usize,
    /// Jobs queued or running now.
    pub queued: usize,
    /// Jobs run since start.
    pub jobs: u64,
    /// Total time jobs waited for a worker, in nanoseconds.
    pub wait_nanos: u64,
    /// Peer blocks dropped because every permit was taken.
    pub dropped: u64,
}

static STREAM_B_POOL: std::sync::OnceLock<StreamBPool> = std::sync::OnceLock::new();

/// The process-wide Stream B pool, started with default settings on first use.
pub fn stream_b_pool() -> &'static StreamBPool {
    start_stream_b_pool(None)
}

/// The pool, started with `workers` (or the default size) if it is not running yet.
fn start_stream_b_pool(workers: Option<usize>) -> &'static StreamBPool {
    STREAM_B_POOL.get_or_init(|| {
        let size = stream_b_pool_size(workers, STREAM_B_MEMORY_BUDGET, STREAM_B_BUFFER_BYTES);
        match StreamBPool::start(size) {
            Ok(pool) => pool,
            Err(e) => panic!("cannot start the Stream B hash pool: {e}"),
        }
    })
}

/// Most workers `--stream-b-workers` may ask for: what the memory budget holds.
pub const MAX_STREAM_B_WORKERS: usize = STREAM_B_MEMORY_BUDGET / STREAM_B_BUFFER_BYTES;

/// Start the Stream B pool at node startup, so its buffers are allocated before
/// the node takes work and a failure stops the node at once. Every worker holds
/// its 64 MiB buffer for the life of the process (N-8); `workers` (the
/// `--stream-b-workers` setting) bounds that, and `None` gives one per CPU.
pub fn init_stream_b_pool(workers: Option<usize>) -> Result<StreamBPoolStats, String> {
    let budget_fits = STREAM_B_BUFFER_BYTES <= STREAM_B_MEMORY_BUDGET;
    if !budget_fits {
        return Err(format!(
            "one Stream B buffer ({STREAM_B_BUFFER_BYTES} bytes) exceeds the \
             {STREAM_B_MEMORY_BUDGET}-byte budget"
        ));
    }
    if let Some(n) = workers {
        if !(1..=MAX_STREAM_B_WORKERS).contains(&n) {
            return Err(format!(
                "--stream-b-workers must be 1 to {MAX_STREAM_B_WORKERS}, got {n}"
            ));
        }
    }
    let pool = start_stream_b_pool(workers);
    // The pool is per process: a second node in the same process shares the first's.
    if let Some(n) = workers {
        if pool.size() != n {
            warn!(
                "Stream B pool already running with {} workers; --stream-b-workers {} ignored",
                pool.size(),
                n
            );
        }
    }
    Ok(pool.stats())
}

/// `requested` workers if set, else one per CPU; never more than the memory budget
/// holds, and at least one.
fn stream_b_pool_size(requested: Option<usize>, budget: usize, buffer: usize) -> usize {
    let wanted = requested.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(1)
    });
    wanted.min(budget / buffer.max(1)).max(1)
}

impl StreamBPool {
    fn start(size: usize) -> Result<Self, String> {
        let workers = rayon::ThreadPoolBuilder::new()
            .num_threads(size)
            .thread_name(|i| format!("stream-b-{i}"))
            .start_handler(|_| {
                STREAM_B_BUFFER.with(|buf| allocate_stream_b_buffer(&mut buf.borrow_mut()))
            })
            // A panicking job must not take the process down. The worker lives on
            // and keeps its buffer; the job's caller sees the failure.
            .panic_handler(|_| warn!("a Stream B hash job panicked"))
            .build()
            .map_err(|e| e.to_string())?;
        // Wait until every worker has started and holds its buffer.
        workers.broadcast(|_| ());
        Ok(Self {
            workers,
            permits: Arc::new(tokio::sync::Semaphore::new(size)),
            size,
            queued: std::sync::atomic::AtomicUsize::new(0),
            jobs: std::sync::atomic::AtomicU64::new(0),
            wait_nanos: std::sync::atomic::AtomicU64::new(0),
            dropped: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Number of workers, and of buffers.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Hash on a worker, blocking this thread until it is done. Async code should
    /// hold a permit first (`permit` or `try_permit`), so that at most `size`
    /// threads ever wait here on its behalf.
    pub fn hash(&self, header: &BlockHeader, transactions_root: &Hash) -> Hash {
        let queued_at = std::time::Instant::now();
        let _queued = self.enqueue();
        self.workers.install(|| {
            self.record_wait(queued_at);
            hash_argon2d_on_worker(header, transactions_root)
        })
    }

    /// Count a job as queued until the guard drops, panics included.
    fn enqueue(&self) -> QueuedJob<'_> {
        self.queued
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        QueuedJob(&self.queued)
    }

    /// Wait for a permit. For work the node asked for: sync and its own blocks.
    pub async fn permit(&self) -> tokio::sync::OwnedSemaphorePermit {
        match self.permits.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => unreachable!("the Stream B permits are never closed"),
        }
    }

    /// A permit if one is free now. For blocks peers push at us: when every
    /// permit is taken the caller drops the block rather than queue it.
    pub fn try_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let permit = self.permits.clone().try_acquire_owned().ok();
        if permit.is_none() {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        permit
    }

    fn record_wait(&self, queued_at: std::time::Instant) {
        use std::sync::atomic::Ordering;
        let waited = queued_at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.jobs.fetch_add(1, Ordering::Relaxed);
        self.wait_nanos.fetch_add(waited, Ordering::Relaxed);
    }

    /// The pool's counters now.
    pub fn stats(&self) -> StreamBPoolStats {
        use std::sync::atomic::Ordering;
        StreamBPoolStats {
            size: self.size,
            queued: self.queued.load(Ordering::Relaxed),
            jobs: self.jobs.load(Ordering::Relaxed),
            wait_nanos: self.wait_nanos.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

struct QueuedJob<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for QueuedJob<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Take a permit, then hash on a Stream B worker without blocking any thread.
/// For async code that must hash and can wait its turn.
pub async fn hash_argon2d_async(header: &BlockHeader, transactions_root: &Hash) -> Hash {
    let pool = stream_b_pool();
    let permit = pool.permit().await;
    let (header, root) = (header.clone(), *transactions_root);
    let (done, result) = tokio::sync::oneshot::channel();
    let queued_at = std::time::Instant::now();
    let _queued = pool.enqueue();
    pool.workers.spawn(move || {
        let _permit = permit;
        pool.record_wait(queued_at);
        let _ = done.send(hash_argon2d_on_worker(&header, &root));
    });
    // An error means the job panicked. All ones never meets a target, so the
    // block fails its check.
    result.await.unwrap_or(Hash([0xff; 32]))
}

/// Buffers allocated for Stream B hashing so far in this process.
pub fn stream_b_buffers_allocated() -> usize {
    STREAM_B_BUFFERS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Mine a block using Proof-of-Work
/// Returns (nonce, hash) if successful, None if mining was cancelled
pub fn mine_block(
    header_template: &BlockHeader,
    transactions_root: &Hash,
    stream_type: StreamType,
    max_iterations: Option<u64>,
) -> Option<(u64, Hash)> {
    let max_nonce = max_iterations.unwrap_or(MAX_NONCE);
    let target = loop_target(header_template.difficulty);

    // Optimization: Pre-compute static parts of header for faster hashing
    // Only nonce changes during mining, so we can cache everything else
    let (mut header_bytes, nonce_offset) = pow_preimage(header_template, transactions_root);

    // Mining loop with optimizations
    let mut nonce = 0u64;

    loop {
        // Update nonce in pre-computed buffer (avoids full header clone)
        header_bytes[nonce_offset..nonce_offset + 8].copy_from_slice(&nonce.to_le_bytes());

        // Hash based on stream type
        let hash = match stream_type {
            StreamType::StreamA => hash_blake3_from_bytes(&header_bytes),
            StreamType::StreamB => {
                // The Stream B pool hashes from the header
                let mut header = header_template.clone();
                header.nonce = nonce;
                hash_argon2d(&header, transactions_root)
            }
            StreamType::StreamC => {
                // Consensus refuses Stream C blocks; hash it anyway so callers get a value
                hash_blake3_from_bytes(&header_bytes)
            }
        };

        // Check if hash meets difficulty (optimized with early termination)
        if meets_target(&hash, target.as_ref()) {
            return Some((nonce, hash));
        }

        // Increment nonce
        nonce += 1;

        // Check if we've exceeded max iterations
        if nonce >= max_nonce {
            return None; // Mining failed (difficulty too high or cancelled)
        }
    }
}

/// Mine a Stream A block from `start_nonce` until `deadline`. Returns `None` when the
/// deadline passes first, so the miner rebuilds its template on the newest tips
/// instead of finishing a block on stale ones (D3c).
pub fn mine_stream_a_until(
    header_template: &BlockHeader,
    transactions_root: &Hash,
    start_nonce: u64,
    deadline: std::time::Instant,
) -> Option<(u64, Hash)> {
    let target = loop_target(header_template.difficulty);
    let (mut header_bytes, nonce_offset) = pow_preimage(header_template, transactions_root);
    let mut nonce = start_nonce;
    for i in 0u64.. {
        if i % 4096 == 0 && std::time::Instant::now() >= deadline {
            return None;
        }
        header_bytes[nonce_offset..nonce_offset + 8].copy_from_slice(&nonce.to_le_bytes());
        let hash = hash_blake3_from_bytes(&header_bytes);
        if meets_target(&hash, target.as_ref()) {
            return Some((nonce, hash));
        }
        nonce = nonce.wrapping_add(1);
    }
    None
}

/// Optimized Blake3 hash from pre-computed byte buffer
/// Avoids header struct overhead in tight mining loop
#[inline]
fn hash_blake3_from_bytes(data: &[u8]) -> Hash {
    let hash = blake3::hash(data);
    let mut result = [0u8; 32];
    result.copy_from_slice(hash.as_bytes());
    Hash(result)
}

/// Batch mine with parallel processing (for multi-core CPUs)
/// Divides nonce space across threads for higher throughput
///
/// # Performance
/// - Zero-allocation inner loop (nonce update inline)
/// - Per-thread optimized state (no shared mutable state)
/// - Lock-free result propagation via atomics
///
/// # Arguments
/// * `header_template` - Block header template
/// * `transactions_root` - Merkle root of transactions
/// * `stream_type` - Mining stream type
/// * `start_nonce` - First nonce to try; the search wraps past `u64::MAX`
/// * `batch_size` - Number of nonces to try per batch (default: 100_000)
/// * `max_batches` - Maximum number of batches to try (None = unlimited)
///
/// # Returns
/// (nonce, hash) if successful, None if max_batches exceeded
pub fn mine_block_parallel(
    header_template: &BlockHeader,
    transactions_root: &Hash,
    stream_type: StreamType,
    start_nonce: u64,
    batch_size: u64,
    max_batches: Option<u64>,
) -> Option<(u64, Hash)> {
    // The first thread to find a nonce sets it with its hash, so the two always match.
    let found = std::sync::OnceLock::new();
    let target = loop_target(header_template.difficulty);

    let mut batch_start = start_nonce;
    let max_batch_count = max_batches.unwrap_or(u64::MAX);
    let mut batch_count = 0u64;

    // Two mining streams (A and B) run simultaneously. Divide available cores by 4
    // so each stream gets ~1 dedicated thread on a 4-core VPS under CPUQuota=200%.
    // Without this, both streams each spawn available/2 threads, oversubscribing
    // the cgroup-limited CPUs and starving the slower Stream B.
    let available = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4);
    let num_threads = (available / 4).max(1);

    while found.get().is_none() && batch_count < max_batch_count {
        // Divide batch across threads
        let nonces_per_thread = batch_size / num_threads as u64;

        std::thread::scope(|s| {
            for thread_id in 0..num_threads {
                let found = &found;
                let tx_root = *transactions_root;
                let start = batch_start.wrapping_add(thread_id as u64 * nonces_per_thread);

                // Clone header ONCE per thread (not per iteration)
                let mut thread_header = header_template.clone();

                // Pre-compute header bytes for Stream A/C (zero-allocation loop)
                let (mut header_bytes, nonce_offset) = pow_preimage(header_template, &tx_root);

                s.spawn(move || {
                    for i in 0..nonces_per_thread {
                        let nonce = start.wrapping_add(i);
                        if found.get().is_some() {
                            return; // Another thread found solution
                        }

                        let hash = match stream_type {
                            StreamType::StreamA | StreamType::StreamC => {
                                // Zero-allocation path: update nonce inline
                                header_bytes[nonce_offset..nonce_offset + 8]
                                    .copy_from_slice(&nonce.to_le_bytes());
                                hash_blake3_from_bytes(&header_bytes)
                            }
                            StreamType::StreamB => {
                                // One pool job per nonce: mining holds nothing between them
                                thread_header.nonce = nonce;
                                hash_argon2d(&thread_header, &tx_root)
                            }
                        };

                        if meets_target(&hash, target.as_ref()) {
                            let _ = found.set((nonce, hash));
                            return;
                        }
                    }
                });
            }
        });

        batch_start = batch_start.wrapping_add(batch_size);
        batch_count += 1;

        // PER-006: Yield CPU between batches to prevent saturation on resource-constrained VPS
        // Using yield_now() instead of sleep(1ms) for better performance while still allowing
        // other threads to run
        std::thread::yield_now();
    }

    found.into_inner()
}

/// Next difficulty for a stream: a linearly weighted moving average (LWMA) of the
/// stream's recent blocks.
///
/// `window` holds `(timestamp, difficulty)` of the stream's most recent blocks in the new
/// block's ancestry, oldest first (at most `DAA_WINDOW + 1` entries). More recent solve
/// times get larger weights. With fewer than two blocks, the stream's initial difficulty
/// applies. The result never drops below the initial difficulty.
///
/// This is consensus code: every node must compute the same value from the same window.
pub fn lwma_next_difficulty(stream_type: StreamType, window: &[(u64, u64)]) -> u64 {
    let floor = initial_difficulty(stream_type);
    if window.len() < 2 {
        return floor;
    }
    let target = target_block_time(stream_type) as u128;
    let max_solvetime = target * DAA_MAX_SOLVETIME_FACTOR as u128;
    let n = (window.len() - 1) as u128;

    let mut weighted_solvetimes: u128 = 0;
    let mut sum_difficulty: u128 = 0;
    for (i, pair) in window.windows(2).enumerate() {
        let solvetime = (pair[1].0.saturating_sub(pair[0].0) as u128).clamp(1, max_solvetime);
        weighted_solvetimes += (i as u128 + 1) * solvetime;
        sum_difficulty += pair[1].1 as u128;
    }

    // next = average difficulty * target / weighted average solve time
    //      = sum_difficulty * target * (n + 1) / (2 * weighted_solvetimes)
    let next = sum_difficulty * target * (n + 1) / (2 * weighted_solvetimes);
    next.clamp(floor as u128, u64::MAX as u128) as u64
}

/// Fork 5: the difficulty of a stream that had no block for `quiet` seconds, given
/// the `difficulty` its window asks for (DAA-5 in SPEC.md).
///
/// Up to `DAA_QUIET_GRACE` nothing changes. Past it the difficulty halves once per
/// `DAA_QUIET_HALVING` seconds, in a straight line between halvings, down to the
/// stream's initial difficulty. Consensus code, like `lwma_next_difficulty`.
pub fn ease_quiet_stream(stream_type: StreamType, difficulty: u64, quiet: u64) -> u64 {
    let over = quiet.saturating_sub(DAA_QUIET_GRACE);
    // 64 halvings or more leave nothing.
    let halvings = (over / DAA_QUIET_HALVING).min(64) as u32;
    let halved = difficulty.checked_shr(halvings).unwrap_or(0);
    let rest = (over % DAA_QUIET_HALVING) as u128;
    let part = halved as u128 * rest / (2 * DAA_QUIET_HALVING) as u128;
    (halved - part as u64).max(initial_difficulty(stream_type))
}

/// Calculate transactions root using binary Merkle tree
///
/// Uses Keccak256. Interior nodes are prefixed 0x01, an odd node is carried up
/// unchanged, and the root is Keccak256(0x02 || leaf count || top node).
pub fn calculate_transactions_root(transaction_hashes: &[Hash]) -> Hash {
    if transaction_hashes.is_empty() {
        // Empty transactions root = hash of empty array
        let mut hasher = Keccak256::new();
        hasher.update(&[0u8; 32]);
        let hash = hasher.finalize();
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        return Hash(result);
    }

    // Build binary Merkle tree. Interior nodes are domain-separated from leaves, an odd
    // node is carried up unchanged (no last-leaf duplication, CVE-2012-2459), and the
    // root commits to the leaf count, so [a, b, c] and [a, b, c, c] get different roots.
    let mut current_level: Vec<Hash> = transaction_hashes.to_vec();

    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));

        for chunk in current_level.chunks(2) {
            if chunk.len() == 1 {
                next_level.push(chunk[0]);
                continue;
            }
            let mut hasher = Keccak256::new();
            hasher.update([0x01u8]);
            hasher.update(&chunk[0]);
            hasher.update(&chunk[1]);
            let mut result = [0u8; 32];
            result.copy_from_slice(&hasher.finalize());
            next_level.push(Hash(result));
        }
        current_level = next_level;
    }

    let mut hasher = Keccak256::new();
    hasher.update([0x02u8]);
    hasher.update((transaction_hashes.len() as u64).to_le_bytes());
    hasher.update(&current_level[0]);
    let mut result = [0u8; 32];
    result.copy_from_slice(&hasher.finalize());
    Hash(result)
}

/// What a block's proof of work commits to about its transactions (Fork 3): the
/// Merkle root of their hashes and the Merkle root of their witnesses
/// (`Transaction::witness_hash`, everything the hash leaves out: signatures, public
/// keys and multisig data), as
/// `Keccak256("IronDAG-block-txs-v1" || transactions root || witness root)`.
///
/// Transaction hashes stay free of signatures, so identifiers are stable even for
/// SQIsign, whose signatures anyone can rewrite into other valid ones. The witness
/// root makes the block fix those bytes: a relayer that rewrites a signature
/// invalidates the block's proof of work instead of making two valid copies of it.
pub fn transactions_commitment(transactions: &[crate::blockchain::Transaction]) -> Hash {
    let tx_hashes: Vec<Hash> = transactions.iter().map(|tx| tx.hash).collect();
    let witness_hashes: Vec<Hash> = transactions.iter().map(|tx| tx.witness_hash()).collect();
    let mut hasher = Keccak256::new();
    hasher.update(b"IronDAG-block-txs-v1");
    hasher.update(calculate_transactions_root(&tx_hashes));
    hasher.update(calculate_transactions_root(&witness_hashes));
    Hash(hasher.finalize().into())
}

/// Mining backend abstraction for runtime-switchable CPU/GPU mining (GPU not yet implemented)
pub trait MiningBackend: Send + Sync {
    /// Mine a block by searching for a valid nonce
    /// Returns Some((nonce, hash)) if found, None if max_iterations exhausted
    fn mine(
        &self,
        header_template: &BlockHeader,
        transactions_root: &Hash,
        max_iterations: Option<u64>,
    ) -> Option<(u64, Hash)>;

    /// Backend name for logging
    fn name(&self) -> &str;
}

/// CPU mining backend wrapping existing mine_block_parallel() logic
pub struct CpuBackend {
    pub num_threads: usize,
}

impl CpuBackend {
    pub fn new() -> Self {
        Self {
            num_threads: num_cpus::get(),
        }
    }
}

impl Default for CpuBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MiningBackend for CpuBackend {
    fn mine(
        &self,
        header_template: &BlockHeader,
        transactions_root: &Hash,
        _max_iterations: Option<u64>,
    ) -> Option<(u64, Hash)> {
        // A batch must stay under the ~4.2 s timestamp freshness window:
        //   median of 11 A blocks at ~2.5 blocks/s ≈ 2.2 s behind current time;
        //   MEDIAN_TOLERANCE_SECS = 2 s → max safe mining = 4.2 s.
        // One 64 MiB Argon2d hash takes about 30 ms on a testnet node (EPYC 9354P)
        // and 44 ms on a desktop core (i5-6600K), so 50 nonces on one thread take
        // 1.5 to 2.2 s, leaving room for a slower host or a busy Stream B pool.
        // Returning None triggers a fresh header + difficulty decrease in mine_stream_b.
        // Two templates built in the same second are identical, so a fixed start would
        // find the same nonce twice and mine a duplicate block. Start at random instead.
        mine_block_parallel(
            header_template,
            transactions_root,
            StreamType::StreamB,
            rand::random::<u64>(),
            50,
            Some(1),
        )
    }
    fn name(&self) -> &str {
        "CPU"
    }
}

/// GPU mining backend (placeholder for OpenCL integration)
/// When the `gpu` feature is enabled, this will use OpenCL for Stream B mining.
/// Currently falls back to CPU mining.
pub struct GpuBackend {
    fallback: CpuBackend,
    pub gpu_available: bool,
}

impl GpuBackend {
    pub fn new() -> Self {
        // Check for GPU availability
        let gpu_available = Self::detect_gpu();
        if gpu_available {
            info!("GPU device detected - GPU mining backend initialized");
        } else {
            // Silently fall back to CPU (this is the normal case)
        }
        Self {
            fallback: CpuBackend::new(),
            gpu_available,
        }
    }

    fn detect_gpu() -> bool {
        // TODO: When `gpu` feature is enabled, use ocl to detect OpenCL devices
        // #[cfg(feature = "gpu")]
        // {
        //     ocl::Platform::list().map(|p| !p.is_empty()).unwrap_or(false)
        // }
        // QUA-010: Log warning that GPU detection is not implemented
        warn!("GPU mining detection not implemented — always returns CPU fallback");
        // For now, always return false (no GPU support yet)
        false
    }
}

impl Default for GpuBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MiningBackend for GpuBackend {
    fn mine(
        &self,
        header_template: &BlockHeader,
        transactions_root: &Hash,
        max_iterations: Option<u64>,
    ) -> Option<(u64, Hash)> {
        if self.gpu_available {
            // TODO: Launch OpenCL kernel for Stream B (Argon2d)
            // 1. Upload header_data to GPU buffer
            // 2. Launch kernel with nonce range [0..max_iterations]
            // 3. Poll for result
            // 4. Return nonce + hash if found
            // For now, fall through to CPU
        }
        self.fallback
            .mine(header_template, transactions_root, max_iterations)
    }
    fn name(&self) -> &str {
        if self.gpu_available {
            "GPU"
        } else {
            "GPU(fallback=CPU)"
        }
    }
}

/// Mining backend configuration
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MiningBackendConfig {
    Cpu,
    Gpu,
    Auto,
}

impl MiningBackendConfig {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "gpu" => Self::Gpu,
            "auto" => Self::Auto,
            _ => Self::Cpu,
        }
    }
}

/// Factory function to create the appropriate mining backend
pub fn create_mining_backend(config: MiningBackendConfig) -> Arc<dyn MiningBackend> {
    match config {
        MiningBackendConfig::Cpu => {
            info!("Using CPU mining backend");
            Arc::new(CpuBackend::new())
        }
        MiningBackendConfig::Gpu => {
            info!("Using GPU mining backend");
            Arc::new(GpuBackend::new())
        }
        MiningBackendConfig::Auto => {
            let gpu = GpuBackend::new();
            if gpu.gpu_available {
                info!("Auto-detected GPU, using GPU mining backend");
                Arc::new(gpu)
            } else {
                info!("No GPU detected, using CPU mining backend");
                Arc::new(CpuBackend::new())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mine_stream_a_until_stops_at_deadline() {
        let root = Hash([0u8; 32]);
        let mut header = BlockHeader::new(
            vec![Hash([1u8; 32])],
            1,
            StreamType::StreamA,
            1,
            1_000_000_000,
        );

        // A deadline already passed: gives up at once, even with a hard target.
        header.difficulty = u64::MAX;
        let now = std::time::Instant::now();
        assert!(mine_stream_a_until(&header, &root, 0, now).is_none());

        // An easy target, starting near the top so the nonce wraps: the result
        // verifies like any Stream A block.
        header.difficulty = 16;
        let deadline = now + std::time::Duration::from_secs(30);
        let (nonce, hash) = mine_stream_a_until(&header, &root, u64::MAX - 3, deadline).unwrap();
        header.nonce = nonce;
        assert_eq!(hash_blake3(&header, &root), hash);
        assert!(meets_difficulty(&hash, 16));
    }

    #[test]
    fn test_difficulty_target() {
        // Difficulty 1: every hash is valid.
        assert_eq!(difficulty_to_target(1), [0xFFu8; 32]);
        // Difficulty 2: top bit must be clear.
        let t = difficulty_to_target(2);
        assert_eq!(t[0], 0x7F);
        assert!(t[1..].iter().all(|b| *b == 0xFF));
        // Difficulty 256: first byte must be zero.
        let t = difficulty_to_target(256);
        assert_eq!(t[0], 0x00);
        assert!(t[1..].iter().all(|b| *b == 0xFF));
    }

    #[test]
    fn test_meets_difficulty() {
        assert!(meets_difficulty(&Hash([0u8; 32]), 8));
        assert!(!meets_difficulty(&Hash([0xFFu8; 32]), 8));
        assert!(meets_difficulty(&Hash([0xFFu8; 32]), 1));
    }

    #[test]
    fn test_meets_difficulty_boundary() {
        // Difficulty 256: target is 0x00FF..FF.
        let mut h = [0xFFu8; 32];
        h[0] = 0x00;
        assert!(
            meets_difficulty(&Hash(h), 256),
            "the target itself is valid"
        );
        let mut h = [0u8; 32];
        h[0] = 0x01;
        assert!(!meets_difficulty(&Hash(h), 256), "target + 1 is not");
    }

    #[test]
    fn test_meets_difficulty_at_u64_max() {
        // (2^256 - 1) / (2^64 - 1) = 2^192 + 2^128 + 2^64 + 1, so byte 7 of the target is 1.
        assert!(meets_difficulty(&Hash([0u8; 32]), u64::MAX));
        let mut h = [0u8; 32];
        h[7] = 1;
        assert!(meets_difficulty(&Hash(h), u64::MAX));
        h[7] = 2;
        assert!(!meets_difficulty(&Hash(h), u64::MAX));
    }

    #[test]
    fn test_difficulty_zero_never_meets() {
        assert!(!meets_difficulty(&Hash([0u8; 32]), 0));
        assert!(!meets_difficulty(&Hash([0xFFu8; 32]), 0));
    }

    /// The mining loops check against a target worked out once. It must accept
    /// exactly the hashes `meets_difficulty` accepts, at the target's edges and
    /// for difficulty 0, where an all-zero target would otherwise pass a zero hash.
    #[test]
    fn test_loop_target_agrees_with_meets_difficulty() {
        let difficulties = [
            0,
            1,
            2,
            3,
            7,
            8,
            16,
            255,
            256,
            1000,
            1 << 32,
            u64::MAX - 1,
            u64::MAX,
        ];
        for difficulty in difficulties {
            let target = loop_target(difficulty);
            let edge = difficulty_to_target(difficulty);
            let edge_num = primitive_types::U256::from_big_endian(&edge);
            let mut hashes = vec![[0u8; 32], [0xFFu8; 32], edge];
            for n in [
                edge_num.saturating_add(1.into()),
                edge_num.saturating_sub(1.into()),
            ] {
                let mut h = [0u8; 32];
                n.to_big_endian(&mut h);
                hashes.push(h);
            }
            for h in hashes {
                let hash = Hash(h);
                assert_eq!(
                    meets_target(&hash, target.as_ref()),
                    meets_difficulty(&hash, difficulty),
                    "difficulty {difficulty}, hash {}",
                    hex::encode(h)
                );
            }
        }
    }

    /// Window of `len` blocks, `step` seconds apart, all at `difficulty`.
    fn steady_window(len: usize, step: u64, difficulty: u64) -> Vec<(u64, u64)> {
        (0..len as u64)
            .map(|i| (1_700_000_000 + i * step, difficulty))
            .collect()
    }

    #[test]
    fn test_lwma_short_window_uses_initial_difficulty() {
        assert_eq!(
            lwma_next_difficulty(StreamType::StreamA, &[]),
            INITIAL_DIFFICULTY_A
        );
        assert_eq!(
            lwma_next_difficulty(StreamType::StreamB, &[(1_700_000_000, 999_999)]),
            INITIAL_DIFFICULTY_B
        );
    }

    #[test]
    fn test_lwma_on_target_keeps_difficulty() {
        let w = steady_window(DAA_WINDOW + 1, STREAM_A_TARGET_TIME, 10_000);
        assert_eq!(lwma_next_difficulty(StreamType::StreamA, &w), 10_000);
        let w = steady_window(DAA_WINDOW + 1, STREAM_B_TARGET_TIME, 10_000);
        assert_eq!(lwma_next_difficulty(StreamType::StreamB, &w), 10_000);
    }

    #[test]
    fn test_lwma_tracks_hashrate() {
        // Blocks twice as fast as target: difficulty doubles.
        let w = steady_window(DAA_WINDOW + 1, STREAM_A_TARGET_TIME / 2, 10_000);
        assert_eq!(lwma_next_difficulty(StreamType::StreamA, &w), 20_000);
        // Blocks twice as slow: difficulty halves.
        let w = steady_window(DAA_WINDOW + 1, STREAM_A_TARGET_TIME * 2, 10_000);
        assert_eq!(lwma_next_difficulty(StreamType::StreamA, &w), 5_000);
    }

    #[test]
    fn test_lwma_clamps_a_single_long_gap() {
        // One timestamp jumps 10^6 seconds ahead. Its solve time counts as 6 x target,
        // so the drop is bounded: 600000 * 10 * 61 / (2 * (10 * 1770 + 60 * 60)) = 8591.
        let mut w = steady_window(DAA_WINDOW + 1, STREAM_A_TARGET_TIME, 10_000);
        w.last_mut().unwrap().0 += 1_000_000;
        assert_eq!(lwma_next_difficulty(StreamType::StreamA, &w), 8_591);
    }

    #[test]
    fn test_lwma_never_below_initial() {
        let w = steady_window(DAA_WINDOW + 1, 10_000, INITIAL_DIFFICULTY_A);
        assert_eq!(
            lwma_next_difficulty(StreamType::StreamA, &w),
            INITIAL_DIFFICULTY_A
        );
    }

    #[test]
    fn test_lwma_equal_timestamps_count_as_one_second() {
        // All blocks in the same second: each solve time is 1, so difficulty rises by
        // the full factor target / 1.
        let w = steady_window(DAA_WINDOW + 1, 0, 1_000);
        assert_eq!(
            lwma_next_difficulty(StreamType::StreamA, &w),
            1_000 * STREAM_A_TARGET_TIME
        );
    }

    #[test]
    fn test_lwma_saturates_at_u64_max() {
        let w = steady_window(DAA_WINDOW + 1, 0, u64::MAX);
        assert_eq!(lwma_next_difficulty(StreamType::StreamA, &w), u64::MAX);
    }

    /// Values computed by an independent implementation (the simulation the rule
    /// was chosen with).
    #[test]
    fn test_ease_quiet_stream_known_values() {
        let a = [
            (59_000_000, 0, 59_000_000),
            (59_000_000, 300, 59_000_000),
            (59_000_000, 301, 57_525_000),
            (59_000_000, 310, 44_250_000),
            (59_000_000, 320, 29_500_000),
            (59_000_000, 347, 12_168_750),
            (59_000_000, 560, 7_202),
            (59_000_000, 640, 512),
            (600, 305, 525),
            (u64::MAX, 307, 15_218_563_860_810_380_083),
            (u64::MAX, 1_000, 536_870_911),
            (u64::MAX, 1_580, 512),
            (u64::MAX, u64::MAX, 512),
        ];
        for (difficulty, quiet, expected) in a {
            let eased = ease_quiet_stream(StreamType::StreamA, difficulty, quiet);
            assert_eq!(eased, expected, "{difficulty} after {quiet} s");
        }
        for (quiet, expected) in [(310, 169), (333, 76), (400, 32)] {
            let eased = ease_quiet_stream(StreamType::StreamB, 225, quiet);
            assert_eq!(eased, expected, "Stream B after {quiet} s");
        }
    }

    #[test]
    fn test_actual_mining_low_difficulty() {
        // Test that we can actually mine a block with low difficulty
        let header = BlockHeader::new(vec![], 1, StreamType::StreamA, 8, 1_000_000_000); // Low difficulty: 8 bits
        let tx_root = calculate_transactions_root(&[]);

        let start = std::time::Instant::now();
        let result = mine_block(&header, &tx_root, StreamType::StreamA, Some(10_000_000));
        let elapsed = start.elapsed();

        assert!(
            result.is_some(),
            "Mining should succeed with low difficulty"
        );
        let (nonce, hash) = result.unwrap();

        // Verify the hash actually meets difficulty. (With difficulty 8, about one hash in
        // eight is valid, so nonce 0 may already succeed.)
        assert!(
            meets_difficulty(&hash, 8),
            "Mined hash should meet difficulty"
        );

        println!(
            "✅ Mined block with nonce: {}, hash: {:02x?}, time: {:?}",
            nonce,
            &hash.0[0..8],
            elapsed
        );
    }

    #[test]
    #[ignore] // Slow PoW test — runs in nightly CI only
    fn test_actual_mining_medium_difficulty() {
        // Test mining with medium difficulty (should take longer)
        let header = BlockHeader::new(vec![], 2, StreamType::StreamA, 16, 1_000_000_000); // Medium difficulty: 16 bits
        let tx_root = calculate_transactions_root(&[]);

        let start = std::time::Instant::now();
        let result = mine_block(&header, &tx_root, StreamType::StreamA, Some(100_000_000));
        let elapsed = start.elapsed();

        assert!(
            result.is_some(),
            "Mining should succeed with medium difficulty"
        );
        let (nonce, hash) = result.unwrap();

        assert!(
            meets_difficulty(&hash, 16),
            "Mined hash should meet difficulty"
        );

        println!(
            "✅ Mined block with nonce: {}, hash: {:02x?}, time: {:?}",
            nonce,
            &hash.0[0..8],
            elapsed
        );
        println!(
            "   This proves actual PoW - nonce {} required {} iterations",
            nonce, nonce
        );
    }

    #[test]
    fn test_mining_requires_work() {
        // Test that different nonces produce different hashes
        let header1 = BlockHeader::with_nonce(vec![], 1, StreamType::StreamA, 8, 0, 1_000_000_000);
        let header2 = BlockHeader::with_nonce(vec![], 1, StreamType::StreamA, 8, 1, 1_000_000_000);
        let tx_root = calculate_transactions_root(&[]);

        let hash1 = hash_blake3(&header1, &tx_root);
        let hash2 = hash_blake3(&header2, &tx_root);

        // Different nonces should produce different hashes
        assert_ne!(
            hash1, hash2,
            "Different nonces should produce different hashes"
        );

        println!("✅ Nonce 0 hash: {:02x?}", &hash1.0[0..8]);
        println!("✅ Nonce 1 hash: {:02x?}", &hash2.0[0..8]);
        println!("   This proves hashing is working correctly");
    }

    #[test]
    #[ignore] // Slow PoW test — runs in nightly CI only
    fn test_difficulty_affects_mining_time() {
        // Test that higher difficulty takes longer to mine
        let header_low = BlockHeader::new(vec![], 1, StreamType::StreamA, 8, 1_000_000_000);
        let header_high = BlockHeader::new(vec![], 2, StreamType::StreamA, 16, 1_000_000_000);
        let tx_root = calculate_transactions_root(&[]);

        let start_low = std::time::Instant::now();
        let result_low = mine_block(&header_low, &tx_root, StreamType::StreamA, Some(10_000_000));
        let time_low = start_low.elapsed();

        let start_high = std::time::Instant::now();
        let result_high = mine_block(
            &header_high,
            &tx_root,
            StreamType::StreamA,
            Some(100_000_000),
        );
        let time_high = start_high.elapsed();

        assert!(result_low.is_some());
        assert!(result_high.is_some());

        println!(
            "✅ Low difficulty (8): {:?}, nonce: {}",
            time_low,
            result_low.unwrap().0
        );
        println!(
            "✅ High difficulty (16): {:?}, nonce: {}",
            time_high,
            result_high.unwrap().0
        );
        println!("   Higher difficulty should generally take longer (may vary due to randomness)");
    }

    #[test]
    fn test_stream_b_mining() {
        // Test Stream B mining (Argon2d)
        let header = BlockHeader::new(vec![], 1, StreamType::StreamB, 8, 1_000_000_000);
        let tx_root = calculate_transactions_root(&[]);

        let start = std::time::Instant::now();
        let result = mine_block(&header, &tx_root, StreamType::StreamB, Some(10_000_000));
        let elapsed = start.elapsed();

        assert!(result.is_some(), "Stream B mining should work");
        let (nonce, hash) = result.unwrap();

        assert!(
            meets_difficulty(&hash, 8),
            "Mined hash should meet difficulty"
        );

        println!(
            "✅ Stream B mined block with nonce: {}, time: {:?}",
            nonce, elapsed
        );
    }

    // =========================================================================
    // PoW Edge Case Tests (TEST-05)
    // =========================================================================

    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn test_atomic_bool_ordering_across_threads() {
        // Test that AtomicBool ordering works correctly for the `found` flag
        // This is critical for the mine_block_parallel function
        let found = Arc::new(AtomicBool::new(false));
        let found_clone = found.clone();

        // Spawn a thread that will set the flag
        let handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(10));
            found_clone.store(true, Ordering::Release);
        });

        // Main thread waits for the flag to be set
        let start = std::time::Instant::now();
        while !found.load(Ordering::Acquire) {
            if start.elapsed() > std::time::Duration::from_secs(1) {
                panic!("Timeout waiting for atomic flag");
            }
            std::thread::yield_now();
        }

        handle.join().unwrap();

        // Verify the flag is set
        assert!(found.load(Ordering::Acquire));
    }

    #[test]
    fn test_parallel_mining_with_max_difficulty() {
        // Test parallel mining at max difficulty - should still work correctly
        use crate::blockchain::BlockHeader;

        let header = BlockHeader::new(
            vec![Hash([0u8; 32])], // parent hash
            1,
            StreamType::StreamA,
            8, // Use difficulty 8 for reasonable test time
            1_000_000_000,
        );
        let tx_root = calculate_transactions_root(&[]);

        // Use small batch size and limited batches for test
        let result = mine_block_parallel(
            &header,
            &tx_root,
            StreamType::StreamA,
            0,        // Start nonce
            1000,     // Small batch
            Some(10), // Max 10 batches
        );

        // Should find a solution or exhaust batches
        // With difficulty 8, it should usually find a solution
        if let Some((nonce, hash)) = result {
            assert!(meets_difficulty(&hash, 8));
            assert!(nonce < 1000 * 10); // Should be within our search space
        }
        // If None, it's acceptable - we limited the search
    }

    /// Two Stream B templates built in the same second are identical. Starting both
    /// searches at nonce 0 found the same nonce twice, and the second block was
    /// refused as "Block already exists". At difficulty 1 the first nonce tried
    /// wins, so the backend's start nonce is what comes back.
    #[test]
    fn stream_b_backend_does_not_mine_the_same_nonce_twice() {
        use crate::blockchain::BlockHeader;

        let header = BlockHeader::new(
            vec![Hash([0u8; 32])],
            1,
            StreamType::StreamB,
            1,
            1_000_000_000,
        );
        let tx_root = calculate_transactions_root(&[]);
        let backend = CpuBackend::new();

        let (first, first_hash) = backend.mine(&header, &tx_root, None).unwrap();
        let (second, _) = backend.mine(&header, &tx_root, None).unwrap();

        assert_ne!(first, second);
        let mut solved = header.clone();
        solved.nonce = first;
        assert_eq!(hash_argon2d(&solved, &tx_root), first_hash);
    }

    #[test]
    fn parallel_mining_wraps_past_the_last_nonce() {
        use crate::blockchain::BlockHeader;

        let header = BlockHeader::new(
            vec![Hash([0u8; 32])],
            1,
            StreamType::StreamA,
            8,
            1_000_000_000,
        );
        let tx_root = calculate_transactions_root(&[]);

        // 1000 nonces per batch starting 5 below u64::MAX: the range must wrap, not overflow.
        let (nonce, hash) = mine_block_parallel(
            &header,
            &tx_root,
            StreamType::StreamA,
            u64::MAX - 5,
            1000,
            Some(10),
        )
        .expect("difficulty 8 is solved well within 10,000 nonces");

        assert!(meets_difficulty(&hash, 8));
        assert!(nonce >= u64::MAX - 5 || nonce < 10_000 - 6);
    }

    #[test]
    fn test_mine_block_early_termination() {
        // Test that mine_block respects max_iterations
        let header = BlockHeader::new(
            vec![Hash([0u8; 32])],
            1,
            StreamType::StreamA,
            u64::MAX, // Very high difficulty - unlikely to find solution
            1_000_000_000,
        );
        let tx_root = calculate_transactions_root(&[]);

        let max_iterations = 1000u64;
        let result = mine_block(&header, &tx_root, StreamType::StreamA, Some(max_iterations));

        // Should return None (didn't find solution) but not exceed iterations
        // We can't directly verify nonce didn't exceed, but function should return
        assert!(result.is_none() || result.unwrap().0 < max_iterations);
    }

    #[test]
    fn test_hash_blake3_deterministic() {
        // Test that Blake3 hashing is deterministic
        let header = BlockHeader::new(
            vec![Hash([0x01u8; 32])],
            1,
            StreamType::StreamA,
            8,
            1_000_000_000,
        );
        let tx_root = calculate_transactions_root(&[]);

        let hash1 = hash_blake3(&header, &tx_root);
        let hash2 = hash_blake3(&header, &tx_root);

        assert_eq!(hash1, hash2, "Blake3 hashing should be deterministic");
    }

    /// A Stream B header with a fixed timestamp (`new` reads the clock), so the
    /// same `n` always gives the same hash.
    fn stream_b_header(n: u64) -> BlockHeader {
        let mut header = BlockHeader::new(
            vec![Hash([0x05u8; 32])],
            n,
            StreamType::StreamB,
            8,
            1_000_000_000,
        );
        header.timestamp = 1_700_000_000;
        // Fixed, so the known-answer hash does not move with STREAM_B_WORK_WEIGHT.
        header.cumulative_work = 176_000;
        header
    }

    /// However many threads hash, only the pool's workers hold a buffer.
    #[test]
    fn stream_b_pool_allocates_one_buffer_per_worker() {
        let pool = stream_b_pool();
        let root = calculate_transactions_root(&[]);
        let expected = hash_argon2d(&stream_b_header(1), &root);
        let threads: Vec<_> = (0..32)
            .map(|_| {
                std::thread::spawn(move || {
                    (0..3).all(|_| hash_argon2d(&stream_b_header(1), &root) == expected)
                })
            })
            .collect();
        for thread in threads {
            assert!(thread.join().unwrap(), "a hash differed between threads");
        }
        assert_eq!(stream_b_buffers_allocated(), pool.size());
        assert!(pool.size() * STREAM_B_BUFFER_BYTES <= STREAM_B_MEMORY_BUDGET);
    }

    /// N-8: `--stream-b-workers` sets the pool size, within the memory budget; with
    /// no setting the pool has one worker per CPU. Out-of-range settings are refused
    /// before any pool starts.
    #[test]
    fn stream_b_workers_setting_sizes_the_pool() {
        let (budget, buffer) = (STREAM_B_MEMORY_BUDGET, STREAM_B_BUFFER_BYTES);
        assert_eq!(MAX_STREAM_B_WORKERS, 16);
        assert_eq!(stream_b_pool_size(Some(1), budget, buffer), 1);
        assert_eq!(stream_b_pool_size(Some(3), budget, buffer), 3);
        assert_eq!(stream_b_pool_size(Some(100), budget, buffer), 16);
        assert_eq!(stream_b_pool_size(Some(0), budget, buffer), 1);
        let cpus = std::thread::available_parallelism().map_or(1, |p| p.get());
        assert_eq!(stream_b_pool_size(None, budget, buffer), cpus.min(16));
        assert_eq!(stream_b_pool_size(None, buffer, buffer), 1);
        for refused in [0, MAX_STREAM_B_WORKERS + 1] {
            let err = init_stream_b_pool(Some(refused)).unwrap_err();
            assert!(err.contains("--stream-b-workers must be 1 to 16"), "{err}");
        }
    }

    /// A job that panics on a worker does not kill the worker or lose its buffer.
    #[test]
    fn stream_b_pool_survives_a_panicking_job() {
        let pool = stream_b_pool();
        let root = calculate_transactions_root(&[]);
        for _ in 0..pool.size() * 2 {
            pool.workers.spawn(|| panic!("test job panics"));
        }
        let first = hash_argon2d(&stream_b_header(2), &root);
        assert_eq!(hash_argon2d(&stream_b_header(2), &root), first);
        assert_eq!(stream_b_buffers_allocated(), pool.size());
    }

    /// Miners queue one nonce at a time, so twice as many mining threads as
    /// workers, hashing without pause, cannot keep verification waiting: each
    /// verification waits behind a few hashes, not behind the mining loop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_b_mining_cannot_starve_verification() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let pool = stream_b_pool();
        let root = calculate_transactions_root(&[]);
        let started = std::time::Instant::now();
        hash_argon2d_async(&stream_b_header(3), &root).await;
        let one_hash = started.elapsed();

        let stop = Arc::new(AtomicBool::new(false));
        let miners: Vec<_> = (0..pool.size() * 2)
            .map(|i| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut header = stream_b_header(4 + i as u64);
                    while !stop.load(Ordering::Relaxed) {
                        header.nonce += 1;
                        hash_argon2d(&header, &root);
                    }
                })
            })
            .collect();
        // Let the miners fill the queue.
        tokio::time::sleep(one_hash * 4).await;

        // Other tests share the pool (the 50-peer flood queues hundreds of
        // hashes), so the bound is generous. A starved verification would wait
        // until the miners stop, which they never do here, so any finite bound
        // catches starvation.
        let bound = one_hash * 50 + std::time::Duration::from_secs(30);
        for n in 0..10 {
            let asked = std::time::Instant::now();
            hash_argon2d_async(&stream_b_header(100 + n), &root).await;
            let waited = asked.elapsed();
            assert!(waited < bound, "verification {n} waited {waited:?}");
        }
        stop.store(true, Ordering::Relaxed);
        for miner in miners {
            miner.join().unwrap();
        }
        assert_eq!(stream_b_buffers_allocated(), pool.size());
    }

    #[test]
    fn test_hash_argon2d_deterministic() {
        // Test that the Stream B hash is deterministic
        let header = BlockHeader::new(
            vec![Hash([0x01u8; 32])],
            1,
            StreamType::StreamB,
            8,
            1_000_000_000,
        );
        let tx_root = calculate_transactions_root(&[]);

        let hash1 = hash_argon2d(&header, &tx_root);
        let hash2 = hash_argon2d(&header, &tx_root);

        assert_eq!(hash1, hash2, "Argon2d should be deterministic");
    }

    /// Pins the Stream B hash of a fixed header. Any change to the algorithm,
    /// version, memory, passes, lanes, salt or PoW preimage changes this value and
    /// is a hard fork.
    #[test]
    fn test_stream_b_hash_known_answer() {
        let root = calculate_transactions_root(&[]);
        let hash = hash_argon2d(&stream_b_header(7), &root);
        assert_eq!(
            hex::encode(hash.0),
            "d553265ce0d19d219504be552716930ad5eaad4c4c4ca352f307526ce61df113"
        );
    }

    #[test]
    fn test_stream_b_needs_the_full_buffer() {
        let input = b"IronDAG Stream B memory check";
        let m = STREAM_B_MEMORY_KIB as usize;
        let mut full = vec![argon2::Block::new(); m];
        let expected = argon2d_with_buffer(input, &mut full);
        assert_ne!(expected, Hash([0xff; 32]));

        // One block short is refused (all ones never meets a target).
        let mut short = vec![argon2::Block::new(); m - 1];
        assert_eq!(argon2d_with_buffer(input, &mut short), Hash([0xff; 32]));

        // A smaller memory setting is a different function, not a cheaper route
        // to the same hash.
        let half = argon2::Argon2::new(
            argon2::Algorithm::Argon2d,
            argon2::Version::V0x13,
            argon2::Params::new(STREAM_B_MEMORY_KIB / 2, 1, 1, Some(32)).unwrap(),
        );
        let mut out = [0u8; 32];
        half.hash_password_into_with_memory(input, STREAM_B_SALT, &mut out, &mut full[..m / 2])
            .unwrap();
        assert_ne!(Hash(out), expected);
    }

    /// B3MemHash read only the block it had just written, so it ran in constant
    /// memory (threat model D7). Argon2d reads a block chosen by the data, anywhere
    /// in the buffer. This replays the RFC 9106 index rule (one lane, one pass) over
    /// a real fill and counts how many reads a miner keeping only the most recent
    /// part of the buffer would miss. Each miss means recomputing that block, and
    /// the blocks it was built from.
    #[test]
    fn test_stream_b_reads_reach_across_the_buffer() {
        let m = STREAM_B_MEMORY_KIB as usize;
        let mut memory = vec![argon2::Block::new(); m];
        stream_b_argon2()
            .fill_memory(b"IronDAG Stream B read check", STREAM_B_SALT, &mut memory)
            .unwrap();

        let (mut beyond_eighth, mut beyond_half) = (0usize, 0usize);
        for i in 2..m {
            // RFC 9106 3.4.2: J1 is the low 32 bits of the previous block's first word.
            let j1 = memory[i - 1].as_ref()[0] & 0xFFFF_FFFF;
            let x = (j1 * j1) >> 32;
            let area = (i - 1) as u64; // every earlier block but the previous one
            let reference = area - 1 - ((area * x) >> 32);
            let distance = i as u64 - reference;
            if distance > (m / 8) as u64 {
                beyond_eighth += 1;
            }
            if distance > (m / 2) as u64 {
                beyond_half += 1;
            }
        }
        let reads = (m - 2) as f64;
        let (eighth, half) = (beyond_eighth as f64 / reads, beyond_half as f64 / reads);
        println!(
            "reads older than the newest 1/8 of memory: {:.1}%, older than half: {:.1}%",
            eighth * 100.0,
            half * 100.0
        );
        // Expected about 42% and 8.6% for uniform J1.
        assert!(
            eighth > 0.35,
            "only {eighth:.3} of reads left the newest eighth"
        );
        assert!(half > 0.05, "only {half:.3} of reads left the newest half");
    }

    #[test]
    fn test_different_headers_produce_different_hashes() {
        // Test that different headers produce different hashes
        let tx_root = calculate_transactions_root(&[]);

        let header1 = BlockHeader::new(
            vec![Hash([0x01u8; 32])],
            1,
            StreamType::StreamA,
            8,
            1_000_000_000,
        );
        let header2 = BlockHeader::new(
            vec![Hash([0x02u8; 32])],
            1,
            StreamType::StreamA,
            8,
            1_000_000_000,
        );

        let hash1 = hash_blake3(&header1, &tx_root);
        let hash2 = hash_blake3(&header2, &tx_root);

        assert_ne!(
            hash1, hash2,
            "Different headers should produce different hashes"
        );
    }
}
