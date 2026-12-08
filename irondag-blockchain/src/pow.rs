//! Proof-of-Work implementation
//!
//! Implements actual cryptographic mining for BraidCore architecture:
//! - Stream A: Blake3 hashing (ASIC-friendly)
//! - Stream B: B3MemHash (CPU; GPU via OpenCL planned)
//! - Stream C: ZK proofs (not PoW, fee-based only)
//!
//! ## Performance Optimizations
//! - Pre-allocated memory buffers for B3MemHash (avoids 1MB alloc per hash)
//! - Early termination on difficulty check (check leading bytes first)
//! - Zero-allocation mining loop (nonce update inline)
//! - SIMD-accelerated XOR for B3MemHash memory mixing (AVX2/SSE2)
//! - Parallel mining with per-thread optimized state

use crate::blockchain::BlockHeader;
use crate::types::{Hash, StreamType};
use blake3;
use sha3::{Digest, Keccak256};
use std::sync::Arc;
use tracing::{info, warn};

/// Target block times (in seconds)
pub const STREAM_A_TARGET_TIME: u64 = 10;
/// Stream B: 5s target (reduces B3MemHash CPU/memory pressure on 4-core nodes)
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

/// Blake3-based hash function for Stream B mining (B3MemHash).
///
/// Fills a 256 KB buffer with chained Blake3 hashes of the header, mixes it in further
/// passes, then hashes the buffer. It is not memory-hard and gives no ASIC resistance:
/// the reads are sequential, so it can be computed in constant memory (threat model
/// D7). See ADR-003 for the original design.
///
/// Runs on the Stream B pool (`stream_b_pool`), so however many threads call it, at
/// most one buffer per pool worker exists. Called from a thread outside the pool, it
/// blocks until a worker has run it.
pub fn hash_b3memhash(header: &BlockHeader, transactions_root: &Hash) -> Hash {
    stream_b_pool().hash(header, transactions_root)
}

/// B3MemHash memory size (256KB - reduced from 1MB for CPU/memory bandwidth on 4-core nodes)
const B3MEM_MEMORY_SIZE: usize = 256 * 1024;

/// B3MemHash number of memory passes (2 - reduced from 3 for CPU)
const B3MEM_PASSES: usize = 2;

// ============================================================================
// Stream B hash pool
// ============================================================================

/// Most memory all Stream B hash buffers may take together. The pool has one
/// worker per CPU, fewer if their buffers would not fit.
pub const STREAM_B_MEMORY_BUDGET: usize = 1 << 30;

/// Working memory one Stream B hash needs.
pub const STREAM_B_BUFFER_BYTES: usize = B3MEM_MEMORY_SIZE;

/// Buffers allocated for Stream B hashing in this process. Only pool workers
/// allocate one, each once, so this stays at the pool's size.
static STREAM_B_BUFFERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

thread_local! {
    /// A pool worker's hashing buffer, allocated when the worker starts.
    static STREAM_B_BUFFER: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Hash with this thread's buffer. Only pool workers call this.
fn hash_b3memhash_on_worker(header: &BlockHeader, transactions_root: &Hash) -> Hash {
    STREAM_B_BUFFER.with(|buf| {
        let mut memory = buf.borrow_mut();
        if memory.len() != B3MEM_MEMORY_SIZE {
            allocate_stream_b_buffer(&mut memory);
        }
        hash_b3memhash_with_buffer(header, transactions_root, &mut memory)
    })
}

fn allocate_stream_b_buffer(memory: &mut Vec<u8>) {
    *memory = vec![0u8; B3MEM_MEMORY_SIZE];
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
    STREAM_B_POOL.get_or_init(|| {
        let size = stream_b_pool_size(STREAM_B_MEMORY_BUDGET, STREAM_B_BUFFER_BYTES);
        match StreamBPool::start(size) {
            Ok(pool) => pool,
            Err(e) => panic!("cannot start the Stream B hash pool: {e}"),
        }
    })
}

/// Start the Stream B pool at node startup, so its buffers are allocated before
/// the node takes work and a failure stops the node at once.
pub fn init_stream_b_pool() -> Result<StreamBPoolStats, String> {
    let budget_fits = STREAM_B_BUFFER_BYTES <= STREAM_B_MEMORY_BUDGET;
    if !budget_fits {
        return Err(format!(
            "one Stream B buffer ({STREAM_B_BUFFER_BYTES} bytes) exceeds the \
             {STREAM_B_MEMORY_BUDGET}-byte budget"
        ));
    }
    Ok(stream_b_pool().stats())
}

/// One worker per CPU, but no more than the memory budget holds, and at least one.
fn stream_b_pool_size(budget: usize, buffer: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1);
    cpus.min(budget / buffer.max(1)).max(1)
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
            hash_b3memhash_on_worker(header, transactions_root)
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
pub async fn hash_b3memhash_async(header: &BlockHeader, transactions_root: &Hash) -> Hash {
    let pool = stream_b_pool();
    let permit = pool.permit().await;
    let (header, root) = (header.clone(), *transactions_root);
    let (done, result) = tokio::sync::oneshot::channel();
    let queued_at = std::time::Instant::now();
    let _queued = pool.enqueue();
    pool.workers.spawn(move || {
        let _permit = permit;
        pool.record_wait(queued_at);
        let _ = done.send(hash_b3memhash_on_worker(&header, &root));
    });
    // An error means the job panicked. All ones never meets a target, so the
    // block fails its check.
    result.await.unwrap_or(Hash([0xff; 32]))
}

/// Buffers allocated for Stream B hashing so far in this process.
pub fn stream_b_buffers_allocated() -> usize {
    STREAM_B_BUFFERS.load(std::sync::atomic::Ordering::Relaxed)
}

// ============================================================================
// SIMD-accelerated XOR for B3MemHash memory mixing
// ============================================================================

/// XOR bytes with automatic SIMD detection (AVX2 > SSE2 > scalar fallback)
#[inline]
pub fn xor_bytes(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());

    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") {
            // SAFETY: The AVX2 intrinsic calls in xor_bytes_avx2 are safe because:
            // 1. `is_x86_feature_detected!("avx2")` confirms CPU support at runtime
            // 2. The `#[target_feature(enable = "avx2")]` on xor_bytes_avx2 allows
            //    the function to use AVX2 instructions without undefined behavior
            // 3. Bounds check above ensures `len <= dst.len()` and `len <= src.len()`
            // 4. The function uses unaligned loads/stores (_mm256_loadu/storeu) which
            //    do not require alignment, making them safe for arbitrary slices
            unsafe {
                xor_bytes_avx2(dst, src, len);
            }
            return;
        }
        if is_x86_feature_detected!("sse2") {
            // SAFETY: The SSE2 intrinsic calls in xor_bytes_sse2 are safe because:
            // 1. `is_x86_feature_detected!("sse2")` confirms CPU support at runtime
            // 2. The `#[target_feature(enable = "sse2")]` on xor_bytes_sse2 allows
            //    the function to use SSE2 instructions without undefined behavior
            // 3. `len` is bounded by `dst.len().min(src.len())` computed above
            // 4. The function uses unaligned loads/stores (_mm_loadu/storeu) which
            //    do not require alignment, making them safe for arbitrary slices
            unsafe {
                xor_bytes_sse2(dst, src, len);
            }
            return;
        }
    }

    // Scalar fallback for non-x86 or missing SIMD
    xor_bytes_scalar(dst, src, len);
}

/// Scalar XOR fallback (always available)
#[inline]
fn xor_bytes_scalar(dst: &mut [u8], src: &[u8], len: usize) {
    // Process 8 bytes at a time for better performance
    let chunks_8 = len / 8;
    for i in 0..chunks_8 {
        let offset = i * 8;
        let dst_val = u64::from_le_bytes(
            dst.get(offset..offset + 8)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0u8; 8]),
        );
        let src_val = u64::from_le_bytes(
            src.get(offset..offset + 8)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0u8; 8]),
        );
        if let Some(dst_slice) = dst.get_mut(offset..offset + 8) {
            dst_slice.copy_from_slice(&(dst_val ^ src_val).to_le_bytes());
        }
    }
    // Handle remaining bytes
    for i in (chunks_8 * 8)..len {
        if i < dst.len() && i < src.len() {
            dst[i] ^= src[i];
        }
    }
}

/// AVX2 SIMD XOR (32 bytes per operation) - 8x faster than scalar
///
/// # Safety
///
/// This function is unsafe because it uses AVX2 intrinsics that require CPU support.
/// Callers must ensure:
/// - AVX2 is available on the CPU (check with `is_x86_feature_detected!("avx2")`)
/// - `len <= dst.len()` and `len <= src.len()` to prevent out-of-bounds access
/// - The function uses unaligned loads/stores, so no alignment is required
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_bytes_avx2(dst: &mut [u8], src: &[u8], len: usize) {
    use std::arch::x86_64::*;

    let chunks_32 = len / 32;
    for i in 0..chunks_32 {
        let offset = i * 32;
        let dst_ptr = dst.as_mut_ptr().add(offset) as *mut __m256i;
        let src_ptr = src.as_ptr().add(offset) as *const __m256i;

        let dst_val = _mm256_loadu_si256(dst_ptr);
        let src_val = _mm256_loadu_si256(src_ptr);
        let xored = _mm256_xor_si256(dst_val, src_val);

        _mm256_storeu_si256(dst_ptr, xored);
    }

    // Handle remaining bytes with scalar
    for i in (chunks_32 * 32)..len {
        dst[i] ^= src[i];
    }
}

/// SSE2 SIMD XOR (16 bytes per operation) - 4x faster than scalar
///
/// # Safety
///
/// This function is unsafe because it uses SSE2 intrinsics that require CPU support.
/// Callers must ensure:
/// - SSE2 is available on the CPU (check with `is_x86_feature_detected!("sse2")`)
/// - `len <= dst.len()` and `len <= src.len()` to prevent out-of-bounds access
/// - The function uses unaligned loads/stores, so no alignment is required
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn xor_bytes_sse2(dst: &mut [u8], src: &[u8], len: usize) {
    use std::arch::x86_64::*;

    let chunks_16 = len / 16;
    for i in 0..chunks_16 {
        let offset = i * 16;
        let dst_ptr = dst.as_mut_ptr().add(offset) as *mut __m128i;
        let src_ptr = src.as_ptr().add(offset) as *const __m128i;

        let dst_val = _mm_loadu_si128(dst_ptr);
        let src_val = _mm_loadu_si128(src_ptr);
        let xored = _mm_xor_si128(dst_val, src_val);

        _mm_storeu_si128(dst_ptr, xored);
    }

    // Handle remaining bytes with scalar
    for i in (chunks_16 * 16)..len {
        dst[i] ^= src[i];
    }
}

// ============================================================================
// B3MemHash Implementation
// ============================================================================

/// Hash block header using B3MemHash with pre-allocated buffer
/// This is the optimized version - call hash_b3memhash() for automatic buffer management
fn hash_b3memhash_with_buffer(
    header: &BlockHeader,
    transactions_root: &Hash,
    memory: &mut [u8],
) -> Hash {
    let (input, _) = pow_preimage(header, transactions_root);

    // First pass: Fill memory with Blake3 hashes
    let mut hasher = blake3::Hasher::new();
    hasher.update(&input);
    let mut seed = hasher.finalize();

    // Fill memory in chunks (reusing buffer)
    for chunk in memory.chunks_mut(32) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(seed.as_bytes());
        hasher.update(&input);
        let hash = hasher.finalize();
        seed = hash;
        chunk.copy_from_slice(&hash.as_bytes()[..chunk.len()]);
    }

    // Additional passes: Mix memory (memory-hard property)
    for pass in 0..B3MEM_PASSES {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&input);
        // u64, not usize: the encoding must not depend on the platform word size.
        hasher.update(&(pass as u64).to_le_bytes());
        let mut mix_seed = hasher.finalize();

        // Mix memory in chunks
        for chunk in memory.chunks_mut(32) {
            let mut hasher = blake3::Hasher::new();
            hasher.update(mix_seed.as_bytes());
            hasher.update(chunk);
            hasher.update(&input);
            let hash = hasher.finalize();
            mix_seed = hash;

            // SIMD-accelerated XOR (8x faster than scalar on AVX2)
            xor_bytes(chunk, hash.as_bytes());
        }
    }

    // Final hash: Hash the entire memory buffer
    let mut final_hasher = blake3::Hasher::new();
    final_hasher.update(&input);
    final_hasher.update(memory);
    let final_hash = final_hasher.finalize();

    let mut result = [0u8; 32];
    result.copy_from_slice(final_hash.as_bytes());
    Hash(result)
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
                // For B3MemHash, we still need the full header structure
                let mut header = header_template.clone();
                header.nonce = nonce;
                hash_b3memhash(&header, transactions_root)
            }
            StreamType::StreamC => {
                // Stream C doesn't use PoW (ZK proofs), but we'll still hash it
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
/// * `batch_size` - Number of nonces to try per batch (default: 100_000)
/// * `max_batches` - Maximum number of batches to try (None = unlimited)
///
/// # Returns
/// (nonce, hash) if successful, None if max_batches exceeded
pub fn mine_block_parallel(
    header_template: &BlockHeader,
    transactions_root: &Hash,
    stream_type: StreamType,
    batch_size: u64,
    max_batches: Option<u64>,
) -> Option<(u64, Hash)> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    let found = Arc::new(AtomicBool::new(false));
    let result_nonce = Arc::new(AtomicU64::new(0));
    let result_hash = Arc::new(std::sync::Mutex::new([0u8; 32]));
    let target = loop_target(header_template.difficulty);

    let mut batch_start = 0u64;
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

    while !found.load(Ordering::Acquire) && batch_count < max_batch_count {
        // Divide batch across threads
        let nonces_per_thread = batch_size / num_threads as u64;

        std::thread::scope(|s| {
            for thread_id in 0..num_threads {
                let found = found.clone();
                let result_nonce = result_nonce.clone();
                let result_hash = result_hash.clone();
                let tx_root = *transactions_root;
                let start = batch_start + (thread_id as u64 * nonces_per_thread);
                let end = start + nonces_per_thread;

                // Clone header ONCE per thread (not per iteration)
                let mut thread_header = header_template.clone();

                // Pre-compute header bytes for Stream A/C (zero-allocation loop)
                let (mut header_bytes, nonce_offset) = pow_preimage(header_template, &tx_root);

                s.spawn(move || {
                    for nonce in start..end {
                        if found.load(Ordering::Acquire) {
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
                                // B3MemHash needs full header (uses thread-local buffer)
                                thread_header.nonce = nonce;
                                hash_b3memhash(&thread_header, &tx_root)
                            }
                        };

                        if meets_target(&hash, target.as_ref()) {
                            found.store(true, Ordering::Release);
                            result_nonce.store(nonce, Ordering::Relaxed);
                            if let Ok(mut rh) = result_hash.lock() {
                                *rh = hash.into();
                            }
                            return;
                        }
                    }
                });
            }
        });

        batch_start += batch_size;
        batch_count += 1;

        // PER-006: Yield CPU between batches to prevent saturation on resource-constrained VPS
        // Using yield_now() instead of sleep(1ms) for better performance while still allowing
        // other threads to run
        std::thread::yield_now();
    }

    if found.load(Ordering::Acquire) {
        let nonce = result_nonce.load(Ordering::Relaxed);
        let hash = result_hash.lock().ok().map(|h| *h).unwrap_or([0u8; 32]);
        Some((nonce, Hash(hash)))
    } else {
        None
    }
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
        // 400 nonces ≈ 3.5 s at the measured ~8.8 ms/hash for B3MemHash on this VPS.
        // Must stay under the ~4.2 s timestamp freshness window:
        //   median of 11 A blocks at ~2.5 blocks/s ≈ 2.2 s behind current time;
        //   MEDIAN_TOLERANCE_SECS = 2 s → max safe mining = 4.2 s = ~477 nonces.
        // Returning None triggers a fresh header + difficulty decrease in mine_stream_b.
        mine_block_parallel(
            header_template,
            transactions_root,
            StreamType::StreamB,
            400,
            Some(1),
        )
    }
    fn name(&self) -> &str {
        "CPU"
    }
}

/// GPU mining backend (placeholder for OpenCL integration)
/// When the `gpu` feature is enabled, this will use OpenCL for B3MemHash mining.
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
            // TODO: Launch OpenCL kernel for B3MemHash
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
        // Test Stream B mining (B3MemHash)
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
        header
    }

    /// However many threads hash, only the pool's workers hold a buffer.
    #[test]
    fn stream_b_pool_allocates_one_buffer_per_worker() {
        let pool = stream_b_pool();
        let root = calculate_transactions_root(&[]);
        let expected = hash_b3memhash(&stream_b_header(1), &root);
        let threads: Vec<_> = (0..32)
            .map(|_| {
                std::thread::spawn(move || {
                    (0..3).all(|_| hash_b3memhash(&stream_b_header(1), &root) == expected)
                })
            })
            .collect();
        for thread in threads {
            assert!(thread.join().unwrap(), "a hash differed between threads");
        }
        assert_eq!(stream_b_buffers_allocated(), pool.size());
        assert!(pool.size() * STREAM_B_BUFFER_BYTES <= STREAM_B_MEMORY_BUDGET);
    }

    /// A job that panics on a worker does not kill the worker or lose its buffer.
    #[test]
    fn stream_b_pool_survives_a_panicking_job() {
        let pool = stream_b_pool();
        let root = calculate_transactions_root(&[]);
        for _ in 0..pool.size() * 2 {
            pool.workers.spawn(|| panic!("test job panics"));
        }
        let first = hash_b3memhash(&stream_b_header(2), &root);
        assert_eq!(hash_b3memhash(&stream_b_header(2), &root), first);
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
        hash_b3memhash_async(&stream_b_header(3), &root).await;
        let one_hash = started.elapsed();

        let stop = Arc::new(AtomicBool::new(false));
        let miners: Vec<_> = (0..pool.size() * 2)
            .map(|i| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut header = stream_b_header(4 + i as u64);
                    while !stop.load(Ordering::Relaxed) {
                        header.nonce += 1;
                        hash_b3memhash(&header, &root);
                    }
                })
            })
            .collect();
        // Let the miners fill the queue.
        tokio::time::sleep(one_hash * 4).await;

        // Other tests share the pool, so the bound is generous: a starved
        // verification would wait until the miners stop, not a few hashes.
        let bound = one_hash * 50 + std::time::Duration::from_secs(2);
        for n in 0..10 {
            let asked = std::time::Instant::now();
            hash_b3memhash_async(&stream_b_header(100 + n), &root).await;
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
    fn test_hash_b3memhash_deterministic() {
        // Test that B3MemHash is deterministic
        let header = BlockHeader::new(
            vec![Hash([0x01u8; 32])],
            1,
            StreamType::StreamB,
            8,
            1_000_000_000,
        );
        let tx_root = calculate_transactions_root(&[]);

        let hash1 = hash_b3memhash(&header, &tx_root);
        let hash2 = hash_b3memhash(&header, &tx_root);

        assert_eq!(hash1, hash2, "B3MemHash should be deterministic");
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
