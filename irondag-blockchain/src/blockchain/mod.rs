//! Blockchain core implementation
//!
//! Copyright (c) 2024-2025 IronDAG Contributors
//! Licensed under the BUSL-1.1 License (see LICENSE file)

pub mod block;
pub mod overlay;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_proptest;
#[cfg(test)]
mod tests_quick_wins;
pub use block::{Block, BlockHeader, EcdsaSignature, PublicKey, Transaction, TransactionSignature};
pub use overlay::BlockUndo;

/// Maximum block size (4 MiB), of the bytes `Block::limited_size` counts. This is a
/// fixed protocol constant: all nodes must enforce the same limit for consensus
/// compatibility.
pub const MAX_BLOCK_SIZE: usize = 4 * 1024 * 1024;

/// Maximum number of parent hashes in a block (DoS protection)
pub const MAX_PARENT_HASHES: usize = 10;

/// Maximum transaction data size in bytes (128KB)
pub const MAX_TX_DATA_SIZE: usize = 128 * 1024;

/// Maximum number of transactions per block (DoS protection)
/// This is per-stream maximum; BraidCore architecture has 3 parallel streams
pub const MAX_TRANSACTIONS_PER_BLOCK: usize = 10_000;

/// Maximum block timestamp drift allowed (15 seconds into the future)
/// Prevents timestamp manipulation attacks while allowing minor clock skew
pub const MAX_TIMESTAMP_DRIFT: u64 = 15;

/// Minimum acceptable block timestamp (January 1, 2020 00:00:00 UTC)
/// Prevents obviously invalid timestamps from early blockchain era
pub const MIN_TIMESTAMP: u64 = 1577836800;

/// Number of most recent ancestors whose median timestamp a new block may not
/// precede (median time past, design item D8).
pub const MEDIAN_TIME_PAST_WINDOW: usize = 11;

/// An ancestor as seen by `walk_past_newest_first`.
struct PastBlock {
    hash: crate::types::Hash,
    timestamp: u64,
    stream_type: crate::types::StreamType,
    difficulty: u64,
    is_genesis: bool,
}

/// Maximum parent block age (in blocks) for parent hash validation.
/// Prevents referencing truly ancient blocks as parents in GhostDAG.
/// Set high enough that snapshot-checkpoint blocks (installed during pruned-peer
/// sync catchup) remain valid parents until they fall out of the DAG naturally.
pub const MAX_PARENT_AGE: u64 = 100_000;

/// Merge depth (D3c): a block's parents, and the parents of every block it merges,
/// must be at most this many block numbers below its selected parent. About 10
/// minutes at the 10 s and 5 s stream targets (roughly 0.3 numbers per second).
/// A branch forked off earlier than that can no longer be merged, which bounds how
/// far an attacker can pull difficulty down on a private branch before merging it.
pub const MERGE_DEPTH: u64 = 200;

/// Most blocks one block may merge (D3c), so accepting one block never makes a
/// node apply more than this many others.
pub const MERGE_SET_LIMIT: usize = 100;

use crate::consensus::GhostDAG;
use crate::error::BlockValidationError;
use crate::storage::{make_key, Database};
use crate::types::{Address, StreamType, DEFAULT_CHAIN_ID};
use dashmap::DashMap; // Lock-free concurrent map
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock; // For fine-grained locking
use tracing::{debug, error, info, warn};

/// Chain ID (`types::DEFAULT_CHAIN_ID`)
/// Uses the DEFAULT_CHAIN_ID from types.rs as the fallback value
#[allow(dead_code)]
const DEFAULT_CHAIN_ID_LOCAL: u64 = DEFAULT_CHAIN_ID;

/// Maximum nonce gap allowed for mempool acceptance
const MAX_NONCE_GAP: u64 = 16;

/// Maximum transaction value to prevent overflow in balance arithmetic
const MAX_TX_VALUE: u128 = u128::MAX / 2;

/// Maximum gas limit per transaction (30M gas)
const MAX_GAS_LIMIT: u64 = 30_000_000;

/// Most gas all transactions of one block may declare together (SEC-01). Declared
/// gas bounds executed gas, so this bounds the work of validating a block, and it is
/// checked before any transaction runs. Equal to the per-transaction cap, so every
/// valid transaction fits in an empty block.
pub const MAX_BLOCK_GAS: u64 = 30_000_000;

/// Most accounts the in-memory account cache holds when a database backs it
/// (`Blockchain::cache_insert`), about 10 MB.
const MAX_CACHED_ACCOUNTS: usize = 100_000;

/// Longest window `get_tps` reads. Anyone can call it through `irondag_getTps`.
const MAX_TPS_WINDOW_SECS: u64 = 3600;

/// Lowest base fee per gas a block may declare (1 gwei). Every transaction pays at
/// least this times its gas limit, so declared gas always costs something.
pub const MIN_BASE_FEE_PER_GAS: u128 = 1_000_000_000;

/// The Ed25519 multisig path was never wired to a wallet registry, so it could not
/// accept anything. Every node refuses multisig transactions with this one error
/// until a post-quantum multisig design lands.
fn multisig_unsupported() -> crate::error::BlockchainError {
    crate::error::BlockchainError::InvalidTransaction(
        "multisig transactions are not supported; see the post-quantum multisig design".to_string(),
    )
}

/// Gas a native transfer is charged (or its whole gas limit, if lower), plus the
/// transaction's `signature_surcharge`.
pub const NATIVE_TRANSFER_GAS: u64 = 21_000;

/// Why a transaction with `has_unused_signature_fields` is refused.
const UNUSED_SIGNATURE_FIELDS: &str =
    "classical signature fields must be empty beside a post-quantum signature";

/// Why a transaction that declares less than `NATIVE_TRANSFER_GAS` is refused.
fn gas_below_floor(gas_limit: u64) -> String {
    format!("gas limit {gas_limit} is below the minimum of {NATIVE_TRANSFER_GAS}")
}

/// The gas a transaction must declare for its data and signature: `intrinsic_gas`
/// plus `signature_surcharge`. Blocks are held to it from Fork 6 on (TX-15), the
/// pool at any height.
pub fn data_and_signature_gas(tx: &Transaction) -> u64 {
    intrinsic_gas(tx).saturating_add(signature_surcharge(tx))
}

/// Why a transaction that declares less than `data_and_signature_gas` is refused.
fn gas_below_data_and_signature(gas_limit: u64, needed: u64) -> String {
    format!(
        "gas limit {gas_limit} is below the {needed} this transaction's data and signature need"
    )
}

/// Gas a transaction pays for its signature check on top of the 21,000 base, which
/// already includes one ML-DSA-65 verification (`pqc::SIGNATURE_GAS_IN_BASE`): the
/// scheme's `PqAccountType::verification_gas` above that. Zero for ML-DSA-65 and for
/// transactions without a PQ signature; 54,000 for SLH-DSA-SHA2-192s and 790,000
/// for SQIsign level III (consensus).
///
/// A transaction with a surcharge must declare at least `NATIVE_TRANSFER_GAS` plus
/// it, and is charged it on top of what it uses, on the native and the EVM path
/// alike. Gas is priced from verification time, so `MAX_BLOCK_GAS` bounds the
/// signature work of a block too.
pub fn signature_surcharge(tx: &Transaction) -> u64 {
    tx.pq_signature.as_ref().map_or(0, |sig| {
        sig.account_type
            .verification_gas()
            .saturating_sub(crate::pqc::SIGNATURE_GAS_IN_BASE)
    })
}

/// Gas the EVM charges a transaction before running it, by the Shanghai schedule:
/// 21,000, 4 per zero byte and 16 per non-zero byte of data, and for a contract
/// creation (`to` is the zero address) 32,000 plus 2 per 32-byte word of init code.
/// The pool refuses a transaction whose gas limit is below this plus its
/// `signature_surcharge`, and from Fork 6 on so do blocks (TX-15).
pub fn intrinsic_gas(tx: &Transaction) -> u64 {
    let zeros = tx.data.iter().filter(|&&b| b == 0).count() as u64;
    let non_zeros = tx.data.len() as u64 - zeros;
    let mut gas = NATIVE_TRANSFER_GAS
        .saturating_add(zeros.saturating_mul(4))
        .saturating_add(non_zeros.saturating_mul(16));
    if tx.to == Address::zero() && !tx.data.is_empty() {
        let words = (tx.data.len() as u64).div_ceil(32);
        gas = gas
            .saturating_add(32_000)
            .saturating_add(words.saturating_mul(2));
    }
    gas
}

/// The signature surcharge gas estimates add (`eth_estimateGas`, gRPC v2
/// `EstimateGas`): ML-DSA-87's, the desktop wallet's default scheme. Gas is charged
/// for what a transaction uses, so an ML-DSA-65 sender, who owes no surcharge,
/// declares 6,000 more than it needs and is never charged for it. SLH-DSA and
/// SQIsign senders add the rest of their scheme's surcharge themselves.
pub fn estimate_signature_surcharge() -> u64 {
    crate::pqc::PqAccountType::MlDsa87
        .verification_gas()
        .saturating_sub(crate::pqc::SIGNATURE_GAS_IN_BASE)
}

/// Whether `tx.fee` pays `base_fee` for every unit of gas it declares, and an
/// EIP-1559 `max_fee_per_gas`, when set, is at least `base_fee` (consensus rule).
pub fn covers_base_fee(tx: &Transaction, base_fee: u128) -> bool {
    base_fee
        .checked_mul(u128::from(tx.gas_limit))
        .is_some_and(|required| tx.fee >= required)
        && tx.max_fee_per_gas.is_none_or(|max_fee| max_fee >= base_fee)
}

/// Most applied blocks a switch to another branch may undo. A block whose
/// acceptance would need more is refused (D3b-3).
pub const MAX_REORG_UNDO: usize = 200;

/// Most applied blocks the Fork 5 check of a merged block's state root moves state
/// back to reach the block's selected parent. A parent further than that counts as
/// wrong, so the block mints nothing. Real merges stay far below it: the deepest on
/// the era-4 testnet chain undid 20 chain blocks.
pub const MAX_MERGED_ROOT_UNDO: usize = 80;

/// How many block numbers below the applied tip the highest parent of a peer block
/// may be. Such a block can still be applied here in two ways. Its branch can become
/// best, which needs its selected chain to meet the applied one at most
/// `MAX_REORG_UNDO` blocks back. Or a block on such a branch can merge it, which
/// needs its parents within `MERGE_DEPTH` of that block's selected parent. A path
/// from the fork to the tip runs only through blocks applied after the fork, so
/// either way its parents are at most `MAX_REORG_UNDO + MERGE_DEPTH` numbers below
/// the tip. A block further down is refused before anything else is checked, so a
/// peer cannot make a node store blocks it can never use, as on genesis at the
/// lowest difficulty. The margin covers a branch switch that lowers the tip.
pub const STALE_BRANCH_DEPTH: u64 = 1_000;
const _: () = assert!(STALE_BRANCH_DEPTH > MAX_REORG_UNDO as u64 + MERGE_DEPTH);

/// A chain with a database keeps a block in memory as a slim copy (`Block::slim`:
/// no signature, public key or transaction data bytes) once it is this many block numbers below the
/// highest number held, or earlier past `FULL_BLOCK_SLIM_BYTES`. The full
/// block stays in the block store and is read from there when asked for. Far past
/// `MAX_REORG_UNDO` and the windows the RPC reads recent blocks from, so without a
/// heavy load the paths that run all the time never go to disk.
pub const SLIM_DEPTH: u64 = 1000;

/// Most signature, public key and transaction data bytes the blocks held in full
/// may have together on a chain with a database. Past it the lowest-numbered are slimmed early,
/// before they are `SLIM_DEPTH` down: at 60 transfers a second and 0.2 heights a
/// second, 1,000 heights of full blocks would be over 2 GB. This is about 18,000
/// ML-DSA-87 signatures, so 1,000 heights of near-empty blocks stay in full.
pub const FULL_BLOCK_SLIM_BYTES: usize = 128 * 1024 * 1024;

/// Persisted receipt for a processed transaction.
/// Stored in the database under RECEIPT key prefix, indexed by tx hash.
/// Covers both EVM contract calls and plain native transfers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxReceipt {
    pub success: bool,
    pub gas_used: u64,
    /// Price per unit of gas the payer was charged: `gas_used` times this is the fee.
    pub effective_gas_price: u128,
    pub logs: Vec<crate::evm::EvmLog>,
    /// Set for contract deployments (tx.to is zero address).
    pub contract_address: Option<[u8; 20]>,
}

/// What an applied transaction paid (roadmap 1.7): `gas_used` times its effective
/// gas price. The rest of `tx.fee` stays with the payer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FeeCharge {
    pub charged: u128,
    pub gas_used: u64,
}

/// ARC-003/ARC-004: Global block processing lock to prevent TOCTOU race condition.
/// This lock serializes the entire block processing pipeline (validate → process → persist → commit)
/// to ensure that concurrent readers cannot see partially committed state.
/// Uses tokio::sync::Mutex so the guard is Send-safe across .await points in async spawned tasks.
static BLOCK_PROCESSING_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A block from a peer that passed `Blockchain::precheck_block`: limits, stream,
/// difficulty floor, recomputed hash, proof of work and miner signature. Only
/// `Blockchain::check_block` makes one, so `add_checked_block` can skip those
/// checks under the chain lock.
#[derive(Debug, Clone)]
pub struct CheckedBlock(Block);

/// What the local add-block path checks (L-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalCheck {
    /// Every check a peer block gets.
    Full,
    /// Every check a peer block gets, except those `precheck_block` already ran.
    Prechecked,
    /// Tests' hand-built blocks: see `add_block_unchecked`.
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    Unchecked,
}

impl CheckedBlock {
    pub fn block(&self) -> &Block {
        &self.0
    }

    pub fn into_block(self) -> Block {
        self.0
    }

    /// For tests that need pool entries without mining them.
    #[cfg(test)]
    pub(crate) fn assume_checked(block: Block) -> Self {
        Self(block)
    }
}

/// The newest `locator` block on the selected chain that ends at `tip`, walking
/// back from `tip` (`score` and `selected_parent` read this node's DAG). Scores
/// fall along a selected chain, so the walk stops below the lowest score of a
/// locator block this node holds instead of going on to genesis, and does not
/// start if it holds none of them.
fn newest_shared_block(
    tip: crate::types::Hash,
    locator: &[crate::types::Hash],
    score: impl Fn(&crate::types::Hash) -> Option<u64>,
    selected_parent: impl Fn(&crate::types::Hash) -> Option<crate::types::Hash>,
) -> Option<crate::types::Hash> {
    let floor = locator.iter().filter_map(&score).min()?;
    let wanted: HashSet<&crate::types::Hash> = locator.iter().collect();
    let mut cursor = tip;
    loop {
        if wanted.contains(&cursor) {
            return Some(cursor);
        }
        if score(&cursor)? <= floor {
            return None;
        }
        cursor = selected_parent(&cursor)?;
    }
}

/// The chain settings a transaction's admission check depends on
/// (`Blockchain::admission_rules`).
#[derive(Clone, Copy, Debug)]
pub struct AdmissionRules {
    chain_id: u64,
    evm_enabled: bool,
    allow_classical_signatures: bool,
}

/// Main blockchain structure with fine-grained locking for high concurrency
///
/// ARCHITECTURE NOTES:
/// - `blocks` and `metadata` use RwLock for coordinated updates
/// - `accounts` (balances/nonces) use DashMap for lock-free concurrent reads
/// - This eliminates the single-lock bottleneck that caused RPC timeouts
pub struct Blockchain {
    // Storage (optional - None means in-memory only)
    database: Option<Arc<Database>>,

    // GhostDAG consensus engine (shared with MiningManager for parent selection)
    ghostdag: Option<Arc<RwLock<GhostDAG>>>,

    // FINE-GRAINED LOCKS: Separate locks for independent data
    // Blocks and block hashes - locked together for consistency
    blocks: Arc<RwLock<BlocksData>>,

    // Accounts (balances + nonces) - lock-free concurrent map
    // DashMap allows parallel reads without any locking!
    accounts: Arc<DashMap<Address, AccountState>>,

    // Lock-free cached latest block number (updated on add_block)
    // Eliminates need for read lock just to get block height
    cached_latest_block_number: Arc<AtomicU64>,

    // Lock-free cached total transaction count (updated on add_block)
    // Eliminates O(n) iteration in get_dag_stats() over the full block vec
    cached_total_tx_count: Arc<AtomicU64>,

    /// State written by the block being executed, not yet committed (D3a).
    /// `None` outside block execution.
    block_overlay: overlay::OverlaySlot,

    /// The blocks whose state is applied, in the order applied. It mirrors the
    /// applied-block log in the database and ends at the tip it was built for (D3b-3).
    applied: crate::consensus::order::AppliedOrder,
    /// Undo records of applied blocks, on a chain without a database.
    memory_undo: HashMap<crate::types::Hash, BlockUndo>,
    /// Blocks added with `add_block_unchecked`: their state roots are not checked
    /// (H-2), since tests build them before the state they would commit exists.
    /// Always empty in a node build.
    unchecked_blocks: HashSet<crate::types::Hash>,
    /// Fork 5: the state digest after a merged block's selected parent in that
    /// parent's order, None when a block on its selected chain declares a wrong
    /// state root (`wrong_merged_roots`). It depends on the parent's past alone,
    /// so blocks merged later with the same parent need no move. Whether a parent
    /// is too far from the chain is not kept: that depends on the applied order.
    // shortcut: kept in memory without a bound (one entry per off-chain parent
    // moved to, a few hundred a day at testnet rates) and found again after a
    // restart; prune below the merge depth when DAG pruning lands.
    merged_parent_digests: HashMap<crate::types::Hash, Option<crate::types::Hash>>,
    /// Transactions a branch switch undid, for the miner to put back in its pool.
    reorged_transactions: Vec<Transaction>,
    /// Set when the applied order may not be the order of any one block: a
    /// transition stopped part way, or a crash interrupted one. The next block then
    /// repairs state against the whole canonical order (`CanonicalDag::resync`).
    needs_resync: bool,

    pub evm_enabled: bool,
    pub evm_executor: Option<crate::evm::EvmTransactionExecutor>,

    /// Consensus rule: when false (the default), only post-quantum signatures
    /// (ML-DSA, SLH-DSA or SQIsign) authorize transactions. ECDSA and Ed25519 are broken
    /// by Shor's algorithm, so they are only accepted when a test or dev chain opts in.
    allow_classical_signatures: bool,

    /// Chain ID for EIP-155 replay protection
    chain_id: u64,

    /// Which rules apply to a block, by its number.
    forks: crate::consensus::forks::ForkSchedule,

    /// Total fees burned
    /// This tracks the cumulative amount of IDAG removed from circulation via fee burning.
    total_fees_burned: Arc<tokio::sync::RwLock<u128>>,

    /// The sum of the genesis allocations, which count toward the supply cap (RWD-5).
    /// `None` when the database has no record of it: the chain has none, or a build
    /// from before the record wrote them (`check_genesis_supply`).
    genesis_supply: Option<u128>,

    /// Startup synchronization barrier: prevents sync/mining before load_from_storage completes
    /// When the database has 5000 blocks but only 100 are loaded into memory, latest_block_number() returns 100
    /// Sync compares against peer height (5000), sees a massive gap, and triggers fork recovery
    /// This flag ensures sync/mining wait until all blocks are loaded from storage
    blockchain_ready: Arc<AtomicBool>,
}

/// One entry of an address's history (`Blockchain::address_transactions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressTransaction {
    pub hash: crate::types::Hash,
    pub from: Address,
    pub to: Address,
    pub value: u128,
    pub fee: u128,
    pub nonce: u64,
    pub block_number: u64,
    pub block_hash: crate::types::Hash,
    pub timestamp: u64,
}

/// A contract event and its place in its block (`Blockchain::block_logs`).
#[derive(Debug, Clone)]
pub struct BlockLog {
    pub tx_hash: crate::types::Hash,
    pub tx_index: usize,
    /// Position among all the block's logs, as on Ethereum, not the transaction's.
    pub log_index: usize,
    pub log: crate::evm::EvmLog,
}

/// Blocks and metadata grouped together (locked as a unit)
#[derive(Clone, Default)]
struct BlocksData {
    blocks: Vec<Block>,
    block_hashes: HashSet<crate::types::Hash>,
    /// O(1) block lookup by hash (hash → Vec index)
    block_by_hash: HashMap<crate::types::Hash, usize>,
    /// O(1) transaction lookup: hash → (block_index, tx_index_in_block)
    tx_by_hash: HashMap<crate::types::Hash, (usize, usize)>,
    /// The entries of `tx_by_hash` from or to each address, in the order they applied.
    txs_by_address: HashMap<Address, Vec<(usize, usize)>>,
    /// Per stream (A, B, C), each block as (highest number first, Vec index), so
    /// the public stream RPCs read a count or the newest blocks without a scan.
    by_stream: [BTreeSet<(Reverse<u64>, usize)>; 3],
    /// For each Vec index, per stream, the `stream_tips_of` the block's parents.
    stream_tips: Vec<[Option<Box<[usize]>>; 3]>,
    /// Each block as (header timestamp, Vec index), for `get_tps` over a window.
    by_time: BTreeSet<(u64, usize)>,
    /// Each block as (block number, Vec index), for serving a peer the blocks
    /// from a number onwards without a scan.
    by_number: BTreeSet<(u64, usize)>,
    /// For each Vec index, whether `blocks` holds a slim copy (`Block::is_slim`).
    /// Such a block never leaves this struct: readers that return blocks go
    /// through `Blockchain::full_block`.
    slim: Vec<bool>,
    /// Blocks this many numbers below the highest held are slimmed (`SLIM_DEPTH`).
    /// `None` on a chain without a database, which has nowhere to read them back
    /// from and so never slims.
    slim_depth: Option<u64>,
    /// Signature, public key and transaction data bytes in the blocks held in full.
    full_slim_bytes: usize,
    /// Most `full_slim_bytes` may be (`FULL_BLOCK_SLIM_BYTES`) before
    /// blocks are slimmed early. Unused when `slim_depth` is `None`.
    full_slim_limit: usize,
    /// Where slimming continues in `by_number`: every entry before it has been
    /// slimmed.
    slim_from: (u64, usize),
}

impl BlocksData {
    /// Index a transaction that applied. Call in the order transactions apply.
    fn index_tx(&mut self, block_idx: usize, tx_idx: usize) {
        let tx = &self.blocks[block_idx].transactions[tx_idx];
        self.tx_by_hash.insert(tx.hash, (block_idx, tx_idx));
        let to = (tx.to != tx.from).then_some(tx.to);
        for address in std::iter::once(tx.from).chain(to) {
            let entries = self.txs_by_address.entry(address).or_default();
            entries.push((block_idx, tx_idx));
        }
    }

    /// Drop the index entries of the transactions that applied in a block. It must
    /// be the last block applied, so its entries end each address's list.
    fn unindex_txs(&mut self, block_idx: usize, tx_hashes: &[crate::types::Hash]) {
        for hash in tx_hashes {
            let Some(&(held_idx, tx_idx)) = self.tx_by_hash.get(hash) else {
                continue;
            };
            if held_idx != block_idx {
                continue;
            }
            self.tx_by_hash.remove(hash);
            let tx = &self.blocks[block_idx].transactions[tx_idx];
            for address in [tx.from, tx.to] {
                if let Some(entries) = self.txs_by_address.get_mut(&address) {
                    while entries.last().is_some_and(|&(idx, _)| idx == block_idx) {
                        entries.pop();
                    }
                    if entries.is_empty() {
                        self.txs_by_address.remove(&address);
                    }
                }
            }
        }
    }

    /// Append a block and index it. `blocks` only grows, so indexes stay valid.
    fn push(&mut self, block: Block) {
        let idx = self.blocks.len();
        let number = block.header.block_number;
        let parents = &block.header.parent_hashes;
        let tips = std::array::from_fn(|slot| self.stream_tips_of(parents, slot));
        self.stream_tips.push(tips);
        self.block_hashes.insert(block.hash);
        self.block_by_hash.insert(block.hash, idx);
        self.by_stream[stream_slot(block.header.stream_type)].insert((Reverse(number), idx));
        self.by_time.insert((block.header.timestamp, idx));
        self.by_number.insert((number, idx));
        self.slim.push(block.is_slim());
        self.full_slim_bytes += block.slim_bytes();
        self.blocks.push(block);
        self.slim_old_blocks(number, idx);
    }

    /// The order of blocks in a difficulty window (DAA-5): by number, then hash.
    fn window_key(&self, idx: usize) -> (u64, crate::types::Hash) {
        let block = &self.blocks[idx];
        (block.header.block_number, block.hash)
    }

    /// The blocks of a stream, as Vec indexes, where the search for its newest ones
    /// in the past of `parents` starts: those no later block of the stream in that
    /// past builds on, at most `DAA_WINDOW + 1`, genesis left out. A few that a
    /// later one does build on may be listed too, which costs a step and changes
    /// nothing. `None` if a block the answer depends on is not held.
    fn stream_tips_of(&self, parents: &[crate::types::Hash], slot: usize) -> Option<Box<[usize]>> {
        let mut tips: BTreeSet<usize> = BTreeSet::new();
        for parent in parents {
            let &idx = self.block_by_hash.get(parent)?;
            let header = &self.blocks[idx].header;
            if header.block_number > 0 && stream_slot(header.stream_type) == slot {
                tips.insert(idx);
            } else {
                tips.extend(self.stream_tips[idx][slot].as_ref()?.iter());
            }
        }
        let behind: HashSet<usize> = tips
            .iter()
            .filter_map(|&idx| self.stream_tips[idx][slot].as_ref())
            .flat_map(|of| of.iter().copied())
            .collect();
        tips.retain(|idx| !behind.contains(idx));
        let mut tips: Vec<usize> = tips.into_iter().collect();
        // Past this many, the rest and all they build on are too old for a window.
        tips.sort_unstable_by_key(|&idx| Reverse(self.window_key(idx)));
        tips.truncate(crate::pow::DAA_WINDOW + 1);
        Some(tips.into_boxed_slice())
    }

    /// The `count` newest blocks of `stream` (at most `DAA_WINDOW + 1`) in the past of
    /// `parents`, as Vec indexes, newest first by number, then hash. Genesis is left
    /// out. Exact however long the stream had no block, in at most `count` steps.
    /// `None` if a block the answer depends on is not held.
    fn newest_of_stream(
        &self,
        parents: &[crate::types::Hash],
        stream: StreamType,
        count: usize,
    ) -> Option<Vec<usize>> {
        let slot = stream_slot(stream);
        // A block's number is above its parents', so the highest key left is next.
        let mut frontier: BTreeSet<(u64, crate::types::Hash, usize)> = BTreeSet::new();
        let add = |frontier: &mut BTreeSet<_>, tips: &[usize]| {
            frontier.extend(tips.iter().map(|&idx| {
                let (number, hash) = self.window_key(idx);
                (number, hash, idx)
            }))
        };
        add(&mut frontier, &self.stream_tips_of(parents, slot)?);
        let mut newest = Vec::with_capacity(count);
        while newest.len() < count {
            let Some((_, _, idx)) = frontier.pop_last() else {
                break;
            };
            newest.push(idx);
            if newest.len() < count {
                add(&mut frontier, self.stream_tips[idx][slot].as_ref()?);
            }
        }
        Some(newest)
    }

    /// Slim the blocks that the block just pushed (`number`, `idx`) left
    /// `slim_depth` or more below the highest number held, then the lowest-numbered
    /// full ones while they hold more than `full_slim_limit`. `slim_from`
    /// passes each `by_number` entry once, so a push slims one block on average.
    fn slim_old_blocks(&mut self, number: u64, idx: usize) {
        let Some(depth) = self.slim_depth else {
            return;
        };
        let highest = self.by_number.last().map_or(0, |&(highest, _)| highest);
        // A block that arrived late, numbered below blocks already slimmed, sorts
        // before `slim_from`.
        if (number, idx) < self.slim_from {
            self.slim_at(idx);
        }
        let limit = highest.checked_sub(depth);
        loop {
            let over = self.full_slim_bytes > self.full_slim_limit;
            let next = self.by_number.range(self.slim_from..).next().copied();
            let Some((old_number, old_idx)) =
                next.filter(|&(n, _)| over || limit.is_some_and(|limit| n <= limit))
            else {
                break;
            };
            self.slim_at(old_idx);
            self.slim_from = (old_number, old_idx + 1);
        }
    }

    fn slim_at(&mut self, idx: usize) {
        if !self.slim[idx] {
            self.full_slim_bytes -= self.blocks[idx].slim_bytes();
            self.blocks[idx].slim();
            self.slim[idx] = self.blocks[idx].is_slim();
        }
    }

    /// Put back the full blocks of the slim copies that are not `slim_depth` below
    /// the highest number held, reading each with `fetch`, newest first until they
    /// hold `full_slim_limit`. Startup loads every block slim and then calls
    /// this. A block `fetch` cannot give stays slim.
    fn restore_recent(&mut self, fetch: impl Fn(&crate::types::Hash) -> Option<Block>) {
        for &(_, idx) in self.by_number.range(self.slim_from..).rev() {
            if !self.slim[idx] {
                continue;
            }
            match fetch(&self.blocks[idx].hash) {
                Some(full) => {
                    let bytes = self.full_slim_bytes + full.slim_bytes();
                    if bytes > self.full_slim_limit {
                        break;
                    }
                    self.full_slim_bytes = bytes;
                    self.blocks[idx] = full;
                    self.slim[idx] = false;
                }
                None => warn!(
                    block = %self.blocks[idx].hash,
                    "Could not read a recent block back from the block store: it stays slim"
                ),
            }
        }
    }
}

/// Index of a stream in `BlocksData::by_stream`.
fn stream_slot(stream: StreamType) -> usize {
    match stream {
        StreamType::StreamA => 0,
        StreamType::StreamB => 1,
        StreamType::StreamC => 2,
    }
}

/// How many branches with a wrong state root one call skips before leaving the
/// rest to the next block (H-2, `follow_and_skip_wrong_roots`).
const MAX_WRONG_ROOT_RETRIES: usize = 8;

/// Domain tag of the state digest (H-2).
const STATE_DIGEST_TAG: &[u8] = b"IronDAG-state-v1";

/// The state digest after a block (H-2): Keccak-256 of the tag, the digest before
/// the block and what the block changed. That is each balance, nonce, code hash and
/// storage slot whose value differs from before (in key order, as the overlay keeps
/// them), each receipt and the fees burned. A write that leaves a value as it was
/// is left out, so builds that touch more keys for the
/// same result agree. It is not a Merkle root: it shows that two nodes' states
/// differ, but cannot prove one account's value.
fn state_digest_after(
    previous: &crate::types::Hash,
    undo: &BlockUndo,
    receipts: &[(crate::types::Hash, TxReceipt)],
) -> crate::error::BlockchainResult<crate::types::Hash> {
    use sha3::{Digest, Keccak256};
    let mut hasher = Keccak256::new();
    hasher.update(STATE_DIGEST_TAG);
    hasher.update(previous.0);
    for (address, old, new) in &undo.balances {
        if old.unwrap_or(0) != *new {
            hasher.update(b"b");
            hasher.update(address.0);
            hasher.update(new.to_be_bytes());
        }
    }
    for (address, old, new) in &undo.nonces {
        if old.unwrap_or(0) != *new {
            hasher.update(b"n");
            hasher.update(address.0);
            hasher.update(new.to_be_bytes());
        }
    }
    for (address, old, new) in &undo.code {
        if old.as_deref().unwrap_or_default() != new.as_slice() {
            hasher.update(b"c");
            hasher.update(address.0);
            hasher.update(Keccak256::digest(new));
        }
    }
    for (address, key, old, new) in &undo.storage {
        if old.as_deref().unwrap_or(&[0u8; 32]) != new.as_slice() {
            hasher.update(b"s");
            hasher.update(address.0);
            hasher.update(key);
            hasher.update(new);
        }
    }
    for (tx_hash, receipt) in receipts {
        let bytes = bincode::serialize(receipt)?;
        hasher.update(b"r");
        hasher.update(tx_hash.0);
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    hasher.update(b"f");
    hasher.update(undo.burned_fees.to_be_bytes());
    Ok(crate::types::Hash(hasher.finalize().into()))
}

/// Account state (balance + nonce) stored in lock-free map
#[derive(Clone, Copy, Debug)]
pub struct AccountState {
    pub balance: u128,
    pub nonce: u64,
}

/// The executing block's state as the EVM sees it: reads go through the block
/// overlay and then committed state, writes go to the overlay only (D3a).
struct BlockView<'a>(&'a Blockchain);

impl crate::evm::BlockState for BlockView<'_> {
    fn balance(&self, address: Address) -> u128 {
        self.0.get_balance(address)
    }

    fn nonce(&self, address: Address) -> u64 {
        self.0.get_nonce(address)
    }

    fn pending_code(&self, address: Address) -> Option<Vec<u8>> {
        self.0.overlay_read(|o| o.code.get(&address).cloned())
    }

    fn pending_storage(&self, address: Address, key: &[u8; 32]) -> Option<[u8; 32]> {
        self.0
            .overlay_read(|o| o.storage.get(&(address, *key)).copied())
    }

    fn set_balance(&self, address: Address, balance: u128) {
        self.0.with_overlay(|o| o.balances.insert(address, balance));
    }

    fn set_nonce(&self, address: Address, nonce: u64) {
        self.0.with_overlay(|o| o.nonces.insert(address, nonce));
    }

    fn set_code(&self, address: Address, code: Vec<u8>) {
        self.0.with_overlay(|o| o.code.insert(address, code));
    }

    fn set_storage(&self, address: Address, key: [u8; 32], value: [u8; 32]) {
        self.0
            .with_overlay(|o| o.storage.insert((address, key), value));
    }

    /// Writes zero to each slot, so the block's undo record keeps the old values.
    /// The commit then removes those slots.
    fn clear_storage(&self, address: Address) {
        let mut keys = self
            .0
            .database
            .as_ref()
            .map(|db| db.contract_storage_keys(&address))
            .unwrap_or_default();
        keys.extend(
            self.0
                .block_overlay
                .lock()
                .as_ref()
                .map(|o| o.storage_keys(&address))
                .unwrap_or_default(),
        );
        for key in keys {
            self.set_storage(address, key, [0u8; 32]);
        }
    }
}

impl Blockchain {
    /// Create new blockchain without storage (in-memory only)
    pub fn new() -> Self {
        let bc = Self {
            database: None,
            ghostdag: Some(Arc::new(RwLock::new(GhostDAG::new()))),
            blocks: Arc::new(RwLock::new(BlocksData::default())),
            accounts: Arc::new(DashMap::new()),
            cached_latest_block_number: Arc::new(AtomicU64::new(0)),
            cached_total_tx_count: Arc::new(AtomicU64::new(0)),
            block_overlay: overlay::OverlaySlot::default(),
            applied: Default::default(),
            memory_undo: HashMap::new(),
            unchecked_blocks: HashSet::new(),
            merged_parent_digests: HashMap::new(),
            reorged_transactions: Vec::new(),
            needs_resync: false,
            evm_enabled: false,
            evm_executor: None,
            allow_classical_signatures: false,
            chain_id: DEFAULT_CHAIN_ID_LOCAL,
            forks: Default::default(),
            total_fees_burned: Arc::new(tokio::sync::RwLock::new(0)),
            genesis_supply: None,
            blockchain_ready: Arc::new(AtomicBool::new(false)),
        };
        // In-memory blockchain is immediately ready (no storage to load)
        bc.set_ready();
        bc
    }

    /// Create new blockchain with storage
    pub fn with_storage(database: Arc<Database>) -> crate::error::BlockchainResult<Self> {
        Self::with_storage_and_k(database, 4) // Default K=4
    }

    /// Create new blockchain with storage and a cap on the parents it mines
    ///
    /// # Arguments
    /// * `database` - Database for persistent storage
    /// * `ghostdag_k` - most parents a mined block names (1-64); not the consensus k
    ///
    /// # Panics
    /// Panics if ghostdag_k is not in range [1, 64]
    pub fn with_storage_and_k(
        database: Arc<Database>,
        ghostdag_k: usize,
    ) -> crate::error::BlockchainResult<Self> {
        Self::open(database, ghostdag_k, SLIM_DEPTH, FULL_BLOCK_SLIM_BYTES)
    }

    /// A chain on `database` that slims blocks `slim_depth` below its highest, or
    /// once the full ones hold more than `full_slim_limit`, for tests: the
    /// node's limits are more blocks than a test builds.
    #[cfg(test)]
    pub(crate) fn with_storage_and_slim_limits(
        database: Arc<Database>,
        slim_depth: u64,
        full_slim_limit: usize,
    ) -> crate::error::BlockchainResult<Self> {
        Self::open(database, 4, slim_depth, full_slim_limit)
    }

    /// A chain on `database`, loaded from the blocks and state stored there.
    fn open(
        database: Arc<Database>,
        ghostdag_k: usize,
        slim_depth: u64,
        full_slim_limit: usize,
    ) -> crate::error::BlockchainResult<Self> {
        // GhostDAG with database storage. Its DAG is built in `load_from_storage`
        // from the same read of the stored blocks, so startup reads each block once.
        let ghostdag = Some(Arc::new(RwLock::new(GhostDAG::with_database_unbuilt(
            database.clone(),
            ghostdag_k,
        ))));

        let mut bc = Self {
            database: Some(database),
            ghostdag,
            blocks: Arc::new(RwLock::new(BlocksData {
                slim_depth: Some(slim_depth),
                full_slim_limit,
                ..Default::default()
            })),
            accounts: Arc::new(DashMap::new()),
            cached_latest_block_number: Arc::new(AtomicU64::new(0)),
            cached_total_tx_count: Arc::new(AtomicU64::new(0)),
            block_overlay: overlay::OverlaySlot::default(),
            applied: Default::default(),
            memory_undo: HashMap::new(),
            unchecked_blocks: HashSet::new(),
            merged_parent_digests: HashMap::new(),
            reorged_transactions: Vec::new(),
            needs_resync: false,
            evm_enabled: false,
            evm_executor: None,
            allow_classical_signatures: false,
            chain_id: DEFAULT_CHAIN_ID_LOCAL,
            forks: Default::default(),
            total_fees_burned: Arc::new(tokio::sync::RwLock::new(0)),
            genesis_supply: None,
            blockchain_ready: Arc::new(AtomicBool::new(false)),
        };

        // Load existing blocks and state from storage
        bc.load_from_storage()?;

        // Signal that blockchain is ready for sync/mining
        bc.set_ready();

        Ok(bc)
    }

    pub fn with_evm(enable: bool) -> Self {
        let mut bc = Self::new();
        bc.evm_enabled = enable;
        if enable {
            // Create EVM executor with database if available
            if let Some(ref db) = bc.database {
                bc.evm_executor = Some(crate::evm::EvmTransactionExecutor::with_database(
                    db.clone(),
                ));
            } else {
                bc.evm_executor = Some(crate::evm::EvmTransactionExecutor::new());
            }
        }
        bc
    }

    fn blocks_read(&self) -> tokio::sync::RwLockReadGuard<'_, BlocksData> {
        if let Ok(guard) = self.blocks.try_read() {
            return guard;
        }
        self.blocks.blocking_read()
    }

    fn blocks_write(&self) -> tokio::sync::RwLockWriteGuard<'_, BlocksData> {
        if let Ok(guard) = self.blocks.try_write() {
            return guard;
        }
        self.blocks.blocking_write()
    }

    /// Helper for ghostdag write lock - handles both sync and async contexts
    fn with_ghostdag_write<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&mut crate::consensus::GhostDAG) -> R,
    {
        let ghostdag = self.ghostdag.as_ref()?;

        // Try non-blocking first
        if let Ok(mut guard) = ghostdag.try_write() {
            return Some(f(&mut guard));
        }

        // Handle async runtime contexts
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                return Some(tokio::task::block_in_place(|| {
                    f(&mut ghostdag.blocking_write())
                }));
            }
        }

        // Fallback for non-async context
        Some(f(&mut ghostdag.blocking_write()))
    }

    /// Helper for ghostdag read lock - handles both sync and async contexts
    fn with_ghostdag_read<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&crate::consensus::GhostDAG) -> R,
    {
        let ghostdag = self.ghostdag.as_ref()?;
        if let Ok(guard) = ghostdag.try_read() {
            return Some(f(&guard));
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                return Some(tokio::task::block_in_place(|| f(&ghostdag.blocking_read())));
            }
        }
        Some(f(&ghostdag.blocking_read()))
    }

    /// Read the block DAG (D3b), which GhostDAG holds: the node's one copy of
    /// colour, work, score and tips. Never call it while holding the GhostDAG lock.
    fn with_dag<R>(&self, f: impl FnOnce(&crate::consensus::order::CanonicalDag) -> R) -> R {
        self.with_ghostdag_read(|g| f(g.dag()))
            .expect("every chain has a GhostDAG")
    }

    /// The block DAG, for tests to inspect.
    #[cfg(test)]
    fn dag(&self) -> tokio::sync::RwLockReadGuard<'_, crate::consensus::order::CanonicalDag> {
        let ghostdag = self.ghostdag.as_ref().expect("every chain has a GhostDAG");
        let guard = ghostdag
            .try_read()
            .expect("GhostDAG is not locked in tests");
        tokio::sync::RwLockReadGuard::map(guard, |g| g.dag())
    }

    /// Change the block DAG. Never call it while holding the GhostDAG lock.
    fn with_dag_mut<R>(
        &self,
        f: impl FnOnce(&mut crate::consensus::order::CanonicalDag) -> R,
    ) -> R {
        self.with_ghostdag_write(|g| f(g.dag_mut()))
            .expect("every chain has a GhostDAG")
    }

    /// Read from the overlay of the block being executed: the open transaction's
    /// writes first, then the block's. `None` when no block is executing or the
    /// overlay has no entry.
    fn overlay_read<R>(&self, f: impl Fn(&overlay::BlockOverlay) -> Option<R>) -> Option<R> {
        self.block_overlay.lock().as_ref().and_then(|o| o.read(f))
    }

    /// Write to the overlay of the block being executed, into the open transaction's
    /// layer if there is one. State is only written while a block executes, so the
    /// overlay is always there.
    fn with_overlay<R>(&self, f: impl FnOnce(&mut overlay::BlockOverlay) -> R) -> R {
        let mut slot = self.block_overlay.lock();
        f(slot
            .as_mut()
            .expect("state write outside block execution")
            .top_mut())
    }

    /// Act on the whole overlay of the block being executed (not just the top layer).
    fn with_block_overlay<R>(&self, f: impl FnOnce(&mut overlay::BlockOverlay) -> R) -> R {
        let mut slot = self.block_overlay.lock();
        f(slot.as_mut().expect("overlay used outside block execution"))
    }

    /// The applied-block log (D3b-3), oldest first.
    fn read_applied_log(db: &Database) -> crate::error::BlockchainResult<Vec<crate::types::Hash>> {
        let prefix = make_key(crate::storage::key_prefix::APPLIED_BLOCK, &[]);
        let mut applied = Vec::new();
        for (seq, (key, value)) in db.scan_prefix_collect(&prefix).into_iter().enumerate() {
            let hash: [u8; 32] = value.as_slice().try_into().map_err(|_| {
                crate::error::BlockchainError::Storage("Malformed applied-block entry".to_string())
            })?;
            if key[prefix.len()..] != (seq as u64).to_be_bytes() {
                return Err(crate::error::BlockchainError::Storage(
                    "Applied-block log has a gap".to_string(),
                ));
            }
            applied.push(crate::types::Hash(hash));
        }
        Ok(applied)
    }

    /// A block the slim index should hold and does not: one in the applied-block
    /// log, or a parent of a loaded block whose full block is stored. A binary
    /// older than the index stores blocks without slim records. A parent that is
    /// not stored at all (below a restored snapshot) is not a gap.
    fn slim_index_gap(
        blocks: &[Block],
        applied: &[crate::types::Hash],
        block_store: &crate::storage::BlockStore,
    ) -> crate::error::BlockchainResult<Option<crate::types::Hash>> {
        let loaded: HashSet<&crate::types::Hash> = blocks.iter().map(|b| &b.hash).collect();
        if let Some(missing) = applied.iter().find(|hash| !loaded.contains(hash)) {
            return Ok(Some(*missing));
        }
        let mut checked = HashSet::new();
        for parent in blocks.iter().flat_map(|b| &b.header.parent_hashes) {
            if !loaded.contains(parent)
                && checked.insert(*parent)
                && block_store.contains(parent)?
            {
                return Ok(Some(*parent));
            }
        }
        Ok(None)
    }

    /// Load blocks and state from storage
    fn load_from_storage(&mut self) -> crate::error::BlockchainResult<()> {
        if let Some(ref db) = self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);

            // Load all blocks from disk as slim copies, sorted by number so that
            // parents come before children (a block's number is above its
            // parents'). They come from the slim index when it is built and holds
            // every block the rest of the store refers to; otherwise from the full
            // blocks, which writes the index. The full blocks are never all in
            // memory. The recent ones are read again in full below
            // (`restore_recent`).
            let applied = Self::read_applied_log(db)?;
            self.genesis_supply = db
                .get_raw(&make_key(crate::storage::key_prefix::GENESIS_SUPPLY, &[]))?
                .map(|bytes| bytes.as_slice().try_into().map(u128::from_be_bytes))
                .transpose()
                .map_err(|_| {
                    crate::error::BlockchainError::Storage(
                        "Malformed genesis supply record".to_string(),
                    )
                })?;
            let stored_blocks = match block_store.get_all_slim_blocks()? {
                Some(blocks) => match Self::slim_index_gap(&blocks, &applied, &block_store)? {
                    None => blocks,
                    Some(missing) => {
                        warn!(
                            block = %missing,
                            "The slim block index is missing a stored block: rebuilding it from the full blocks"
                        );
                        block_store.get_all_blocks_slim_indexing()?
                    }
                },
                None => {
                    let blocks = block_store.get_all_blocks_slim_indexing()?;
                    if !blocks.is_empty() {
                        info!("Built the slim block index for {} blocks", blocks.len());
                    }
                    blocks
                }
            };

            if !stored_blocks.is_empty() {
                info!("Loading {} blocks from storage...", stored_blocks.len());

                // Get mutable access to blocks data
                let mut blocks_data = self
                    .blocks
                    .try_write()
                    .expect("Failed to acquire lock during initialization");

                // Add blocks to in-memory cache and GhostDAG storage
                let mut max_block_number = 0;
                for block in stored_blocks {
                    let block_num = block.header.block_number;
                    if block_num > max_block_number {
                        max_block_number = block_num;
                    }

                    blocks_data.push(block);
                }
                blocks_data.restore_recent(|hash| block_store.get(hash).ok().flatten());

                // The canonical order's view of the DAG, and the order the stored
                // state was built in (D3b-3). Only transactions that applied are
                // indexed, from each applied block's undo record. GhostDAG starts
                // with an empty DAG (`open`), so the DAG is built here from the
                // blocks just read rather than from a second read of the store.
                let stored = blocks_data.blocks.len();
                if self.with_dag(|dag| dag.len()) != stored {
                    let dag = crate::consensus::order::CanonicalDag::new(
                        blocks_data
                            .blocks
                            .iter()
                            .map(crate::consensus::order::DagNode::of),
                    );
                    info!("Built the DAG from {} stored blocks", dag.len());
                    self.with_ghostdag_write(|g| g.set_dag(dag))
                        .expect("every chain has a GhostDAG");
                }
                let mut total_tx_count = 0u64;
                let mut burned_total = 0u128;
                for hash in &applied {
                    let undo = self.get_block_undo(hash).ok_or_else(|| {
                        crate::error::BlockchainError::Storage(format!(
                            "Applied block {} has no undo record",
                            hash
                        ))
                    })?;
                    let Some(&block_idx) = blocks_data.block_by_hash.get(hash) else {
                        return Err(crate::error::BlockchainError::Storage(format!(
                            "Applied block {} is not stored",
                            hash
                        )));
                    };
                    let applied_txs: HashSet<&crate::types::Hash> = undo.tx_hashes.iter().collect();
                    let entries: Vec<usize> = blocks_data.blocks[block_idx]
                        .transactions
                        .iter()
                        .enumerate()
                        .filter(|(_, tx)| applied_txs.contains(&tx.hash))
                        .map(|(tx_idx, _)| tx_idx)
                        .collect();
                    for tx_idx in entries {
                        blocks_data.index_tx(block_idx, tx_idx);
                    }
                    total_tx_count += undo.tx_hashes.len() as u64;
                    burned_total = burned_total.saturating_add(undo.burned_fees);
                }
                self.total_fees_burned = Arc::new(tokio::sync::RwLock::new(burned_total));
                if applied.is_empty() {
                    return Err(crate::error::BlockchainError::Storage(
                        "The database holds blocks but no applied-block log: it was written before D3b-3. Start from a fresh database."
                            .to_string(),
                    ));
                }
                self.applied = crate::consensus::order::AppliedOrder::new(applied);
                // A crash part way through a transition leaves an applied order that
                // is not the order of its last block; the next block repairs it.
                let last = self.applied.last().expect("not empty");
                self.needs_resync =
                    self.with_dag(|dag| dag.order(&last)) != self.applied.as_slice();

                // Update atomic caches with values from storage
                self.cached_latest_block_number
                    .store(max_block_number, Ordering::Release);
                self.cached_total_tx_count
                    .store(total_tx_count, Ordering::Release);

                info!("Loaded {} blocks from storage", blocks_data.blocks.len());
            } else if !applied.is_empty() {
                // The block records are gone but the log of applied blocks is not:
                // the store is damaged. Starting a new chain here would build on
                // state that still holds the old chain's balances.
                return Err(crate::error::BlockchainError::Storage(format!(
                    "The applied-block log lists {} blocks but the database holds no blocks. Restore the data directory from a backup, or start from an empty one.",
                    applied.len()
                )));
            } else {
                info!("No blocks found in storage (starting fresh)");
            }

            // Note: Accounts (balances/nonces) are loaded on-demand for faster startup
            // DashMap will cache them as they're accessed
        }

        Ok(())
    }

    /// Add a locally mined block that passed `check_block` off the chain lock, like a
    /// peer block: the hash is not recomputed and the signature not verified again,
    /// so the lock is not held during the Stream B (Argon2d) hash (H-2).
    pub async fn add_block_pre_verified(
        &mut self,
        block: CheckedBlock,
    ) -> crate::error::BlockchainResult<()> {
        self.add_block_impl(block.0, LocalCheck::Prechecked).await
    }

    /// Add a block with every check a peer block gets (L-1), so a node never accepts a
    /// block of its own that its peers refuse. Genesis (number 0) is exempt: each
    /// node builds its own, and only into an empty chain.
    pub async fn add_block(&mut self, block: Block) -> crate::error::BlockchainResult<()> {
        self.add_block_impl(block, LocalCheck::Full).await
    }

    /// For tests that build blocks by hand: no difficulty, base fee, block number,
    /// timestamp or miner signature rules, only the hash recompute and the checks
    /// that `accept_block` runs, less the state root (H-2). Never compiled into the
    /// node.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn add_block_unchecked(
        &mut self,
        block: Block,
    ) -> crate::error::BlockchainResult<()> {
        self.unchecked_blocks.insert(block.hash);
        self.add_block_impl(block, LocalCheck::Unchecked).await
    }

    /// Skip the state root check (H-2) for blocks a test added with
    /// `add_block_unchecked` before reopening the chain from its database: the
    /// exemption is not stored. Never compiled into the node.
    #[cfg(any(test, feature = "test-support"))]
    pub fn exempt_from_state_root_checks(
        &mut self,
        hashes: impl IntoIterator<Item = crate::types::Hash>,
    ) {
        self.unchecked_blocks.extend(hashes);
    }

    async fn add_block_impl(
        &mut self,
        block: Block,
        check: LocalCheck,
    ) -> crate::error::BlockchainResult<()> {
        // ARC-003/ARC-004: Acquire block processing lock to prevent TOCTOU race condition.
        // This serializes the entire block processing pipeline (validate → process → persist → commit)
        // to ensure that concurrent readers cannot see partially committed state.
        // Even though this function takes &mut self, the Blockchain is typically accessed through
        // Arc<RwLock<Blockchain>>, allowing multiple threads to acquire write locks concurrently.
        let _processing_guard = BLOCK_PROCESSING_LOCK.lock().await;

        debug!(
            "Committing block #{} (txs: {}, hash: {})",
            block.header.block_number,
            block.transactions.len(),
            hex::encode(block.hash)
        );
        if let Some(first) = block.transactions.first() {
            debug!("First tx {}", hex::encode(first.hash));
        }

        // 1. Validate block structure (acquires read lock temporarily)
        self.validate_block_structure(&block)?;

        // Stream C blocks have no proof of work and no consensus admission rule.
        // Peers reject them (`validate_proof_of_work`); this path does too, so a
        // node's state never holds blocks its peers refuse.
        if block.header.stream_type == StreamType::StreamC {
            return Err(crate::error::BlockchainError::InvalidBlock(
                "Stream C blocks are not accepted".to_string(),
            ));
        }

        // 2. The checks a peer block gets (L-1). Genesis is exempt (see `add_block`).
        let peer_checked = block.header.block_number > 0 && check != LocalCheck::Unchecked;
        if peer_checked {
            self.validate_peer_block(&block, check == LocalCheck::Prechecked)
                .map_err(|e| crate::error::BlockchainError::Validation(e.to_string()))?;
        }

        // Tests' hand-built blocks: only the hash is recomputed.
        if block.header.block_number > 0 && check == LocalCheck::Unchecked {
            // Stream A uses Blake3, Stream B uses Argon2d, Stream C uses Keccak256, each
            // over the header and the transactions commitment.
            let calculated_hash = block.calculate_hash();

            if block.hash != calculated_hash {
                return Err(crate::error::BlockchainError::InvalidBlock(format!(
                    "Invalid block hash. Expected: {}, Got: {}",
                    hex::encode(calculated_hash),
                    hex::encode(block.hash)
                )));
            }
        }

        // 3. Check for duplicate block (read lock)
        {
            let blocks_data = self.blocks_read();
            if blocks_data.block_hashes.contains(&block.hash) {
                return Err(crate::error::BlockchainError::InvalidBlock(
                    "Block already exists".to_string(),
                ));
            }
        }

        // 4. Validate parent hashes (for DAG support)
        self.validate_parent_hashes(&block)?;
        // Not before the median time past of the block's ancestors (D8). The peer
        // checks above already ran it.
        if !peer_checked {
            self.check_median_time_past(&block)
                .map_err(|e| crate::error::BlockchainError::Validation(e.to_string()))?;
        }

        // 5. Store the block and bring state to the best tip's order: the same
        // function the sync path runs.
        let block_number = block.header.block_number;
        self.accept_block(block).await?;

        // 6. Every 100 blocks, evict old blocks from GhostDAG's storage cache.
        if block_number % 100 == 0 {
            self.with_ghostdag_write(|g| g.evict_old_cached_blocks(block_number));
        }

        Ok(())
    }

    /// Accept a validated block (design items D3a, D3b). The local path and the sync
    /// path both end here, so every node runs the same steps for the same block.
    ///
    /// The merge bounds come first, then the work the header commits, which must
    /// equal the work of the block's past (Fork 1), then the checks that depend on
    /// the block alone (`check_block_transactions`). A block that fails any of them
    /// never reaches fork choice. The block then joins the canonical order's DAG
    /// and GhostDAG and is stored. State then moves to the best tip's order
    /// (`follow_transition`): usually that applies this block and any blocks it
    /// merges; a block on a losing branch is only stored, until a later block
    /// merges it; and a block that makes another branch best undoes the blocks
    /// after the fork and applies that branch. A block whose acceptance would undo
    /// more than `MAX_REORG_UNDO` blocks is refused and leaves nothing behind. Once
    /// stored, a block is accepted even if following the transition fails part way;
    /// the next block then repairs state against the whole order (`needs_resync`).
    async fn accept_block(&mut self, block: Block) -> crate::error::BlockchainResult<()> {
        // Fork 1: the header commits the block's work. The DAG holds the block's
        // whole past (every parent is known and no block is ever dropped), so the
        // work is recomputed and compared before the block joins the DAG.
        let (hash, node) = crate::consensus::order::DagNode::of(&block);
        self.with_dag(|dag| {
            dag.check_merge_bounds(&block.header.parent_hashes, MERGE_DEPTH, MERGE_SET_LIMIT)
                .map_err(|e| {
                    crate::error::BlockchainError::InvalidBlock(format!("merge bounds: {}", e))
                })?;
            let expected = dag.work_for(&node);
            if block.header.cumulative_work != expected {
                return Err(crate::error::BlockchainError::UnexpectedCumulativeWork {
                    declared: block.header.cumulative_work,
                    expected,
                });
            }
            Ok(())
        })?;
        // H-2: the header commits its selected parent's state digest. Checked here
        // when that parent is on the applied tip's selected chain; otherwise when
        // state reaches the block (`follow_transition`). Either way a block with a wrong
        // root is stored and never followed, so nodes hold the same blocks whatever
        // order they arrived in.
        let wrong_root = self
            .state_root_on_arrival(&block)
            .filter(|expected| *expected != block.header.state_root);
        self.check_block_transactions(&block)?;
        if let Some(expected) = wrong_root {
            warn!(
                block = %hash,
                declared = %block.header.state_root,
                expected = %expected,
                "Block declares a wrong state root: storing it without following it"
            );
        }

        let (needs_resync, applied) = (self.needs_resync, &self.applied);
        let transition = self.with_dag_mut(|dag| {
            dag.insert(hash, node);
            if wrong_root.is_some() {
                dag.disqualify(&hash);
            }
            if needs_resync {
                return Ok(dag.resync(applied));
            }
            dag.transition(applied, MAX_REORG_UNDO).map_err(|e| {
                dag.remove_tip(&hash);
                crate::error::BlockchainError::ReorgRefused(format!("block {}: {}", hash, e))
            })
        })?;

        // PERF (PER-003): Pass &Block reference instead of cloning.
        // GhostDAG's storage writes the block to the database when it shares our
        // database; then store_block need not write it a second time.
        let database = self.database.clone();
        let stored = match self.with_ghostdag_write(|g| {
            g.add_block(&block)
                .map(|()| database.as_ref().is_some_and(|db| g.stores_blocks_in(db)))
                .inspect_err(|_| {
                    g.dag_mut().remove_tip(&hash);
                })
        }) {
            Some(Err(e)) => return Err(e),
            Some(Ok(stored)) => stored,
            None => false,
        };
        self.store_block(block, stored)?;

        // The block is valid and stored from here on, so it is accepted even if
        // state cannot reach the best tip now. Each block undone or applied is
        // atomic, so state stopped at a consistent point; the next block repairs
        // it from the whole order.
        match self
            .follow_and_skip_wrong_roots(transition, MAX_WRONG_ROOT_RETRIES)
            .await
        {
            Ok(()) => self.needs_resync = false,
            Err(e) => {
                error!(
                    block = %hash,
                    error = %e,
                    "Could not bring state to the best tip; repairing with the next block"
                );
                self.needs_resync = true;
            }
        }
        Ok(())
    }

    /// Bring a chain loaded from storage up to date (D3b-4). Call once, after the
    /// EVM executor is attached and before blocks arrive.
    ///
    /// State moves to the best tip's order: stored blocks can be ahead of it after
    /// a crash between storing a block and applying it, and a transition can have
    /// been interrupted between two blocks.
    pub async fn resume(&mut self) -> crate::error::BlockchainResult<()> {
        let _processing_guard = BLOCK_PROCESSING_LOCK.lock().await;
        let transition = if self.needs_resync {
            self.with_dag(|dag| dag.resync(&self.applied))
        } else {
            // A running node never stores a block it could only follow by undoing
            // more than `MAX_REORG_UNDO` blocks, so a best tip that far away is a
            // block it disqualified (H-2), which is not stored, and that outweighs
            // the chain it followed instead. Skip it, as the running node did. Each
            // retry disqualifies another block, so this ends.
            loop {
                match self.with_dag(|dag| dag.transition(&self.applied, MAX_REORG_UNDO)) {
                    Ok(transition) => break transition,
                    Err(crate::consensus::order::TransitionError::TooDeep { .. }) => {
                        let Some(tip) = self.with_dag(|dag| dag.best_tip()) else {
                            break crate::consensus::order::Transition::default();
                        };
                        warn!(
                            block = %tip,
                            "The best tip is too far from the applied chain to reach at startup; skipping it"
                        );
                        self.with_dag_mut(|dag| dag.disqualify(&tip));
                    }
                    Err(e) => {
                        return Err(crate::error::BlockchainError::Consensus(format!(
                            "Cannot reach the best tip at startup: {}",
                            e
                        )))
                    }
                }
            }
        };
        if !transition.is_empty() {
            info!(
                undo = transition.undo.len(),
                apply = transition.apply.len(),
                "Bringing state to the best tip after a restart"
            );
        }
        // Which blocks are disqualified is not stored, so every bad branch above the
        // best valid tip is met again here, and stopping part way would keep the node
        // from starting. Each retry disqualifies a block, so this ends.
        self.follow_and_skip_wrong_roots(transition, usize::MAX)
            .await?;
        self.needs_resync = false;
        Ok(())
    }

    /// Delete stored blocks made under other rules than their number requires, with
    /// every block built on them, and return how many. A node that was not updated
    /// before a fork mined or followed such blocks. If any were deleted, open the
    /// chain again from its database: this one still holds them in memory.
    ///
    /// State moves off them first, so a crash part way is repaired by the next start.
    /// Their transactions are dropped with them. Call once, like `resume`, which it
    /// runs if it deletes anything.
    pub async fn discard_wrong_rules_blocks(&mut self) -> crate::error::BlockchainResult<usize> {
        let Some(db) = self.database.clone() else {
            return Ok(0);
        };
        // Each with its number, which the key of its slim record needs.
        let (wrong, numbers) = {
            let data = self.blocks_read();
            let mut wrong: HashSet<crate::types::Hash> = HashSet::new();
            let mut numbers = Vec::new();
            // In order of number, so a block comes after its parents.
            for &(number, index) in &data.by_number {
                let block = &data.blocks[index];
                if self.forks.check_rules_version(&block.header).is_err()
                    || block.header.parent_hashes.iter().any(|p| wrong.contains(p))
                {
                    wrong.insert(block.hash);
                    numbers.push((number, block.hash));
                }
            }
            (wrong, numbers)
        };
        if wrong.is_empty() {
            return Ok(0);
        }
        warn!(
            "{} stored blocks were made under other consensus rules; going back to the last block before them",
            wrong.len()
        );
        self.with_dag_mut(|dag| dag.disqualify_all(&wrong));
        self.needs_resync = true;
        self.resume().await?;

        let mut batch = db.begin_batch();
        for (number, hash) in &numbers {
            batch.remove_block(&db, hash);
            batch.remove_raw(crate::storage::slim_block_key(*number, hash));
        }
        db.commit_batch(batch)?;
        db.flush()?;
        Ok(wrong.len())
    }

    /// `follow_transition`, and when a block on the way declares a wrong state root
    /// (H-2), which disqualifies it, follow the new best tip at once instead of
    /// waiting for the next block: that may be the local miner's, which waits for
    /// state to reach the best tip. Each retry disqualifies another block; `retries`
    /// caps them, so that a run of bad branches cannot hold the lock of a running node.
    async fn follow_and_skip_wrong_roots(
        &mut self,
        transition: crate::consensus::order::Transition,
        retries: usize,
    ) -> crate::error::BlockchainResult<()> {
        let mut result = self.follow_transition(transition).await;
        for _ in 0..retries {
            if !matches!(
                result,
                Err(crate::error::BlockchainError::UnexpectedStateRoot { .. })
            ) {
                break;
            }
            let transition = self.with_dag(|dag| dag.resync(&self.applied));
            result = self.follow_transition(transition).await;
        }
        result
    }

    /// Persist a block (unless `already_stored`) and add it to the in-memory
    /// chain, without executing it.
    fn store_block(
        &mut self,
        block: Block,
        already_stored: bool,
    ) -> crate::error::BlockchainResult<()> {
        if let (Some(db), false) = (&self.database, already_stored) {
            crate::storage::BlockStore::new(db).put(&block)?;
        }
        let block_number = block.header.block_number;
        let mut blocks_data = self.blocks_write();
        blocks_data.push(block);
        drop(blocks_data);

        // DAG blocks may arrive out of order; keep the max height, not the last write.
        self.cached_latest_block_number
            .fetch_max(block_number, Ordering::Release);
        Ok(())
    }

    /// Undo and apply blocks so the applied order becomes the best tip's (D3b-3).
    /// Each block is undone or applied atomically, and the applied order always
    /// matches the state, so after an error the state is consistent and the next
    /// block repairs the rest (`needs_resync`). The transactions of each undone
    /// block are queued for the miner as it is undone (`take_reorged_transactions`).
    async fn follow_transition(
        &mut self,
        transition: crate::consensus::order::Transition,
    ) -> crate::error::BlockchainResult<()> {
        if !transition.undo.is_empty() {
            crate::metrics::PEER_BLOCK_COUNTERS.reorg(transition.undo.len());
            // D3c: which tip wins a switch, at what difficulty, and how old its
            // template is (seconds from its timestamp to now; None if not in memory).
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let tip = |hash: Option<crate::types::Hash>| {
                let data = self.blocks_read();
                let header = &data.blocks[*data.block_by_hash.get(&hash?)?].header;
                Some((
                    header.stream_type,
                    header.difficulty,
                    now - header.timestamp as i64,
                ))
            };
            let (old_tip, new_tip) = (
                tip(self.applied.last()),
                tip(self.with_dag(|dag| dag.best_tip())),
            );
            warn!(
                undo = transition.undo.len(),
                apply = transition.apply.len(),
                old_tip = ?old_tip,
                new_tip = ?new_tip,
                "The best tip moved to another branch: undoing blocks after the fork"
            );
        }
        self.run_transition(transition, true).await
    }

    /// Undo and apply the blocks of `transition`. With `requeue`, the transactions
    /// of undone blocks go back to the miner; a state move made only to check a
    /// merged block's state root (Fork 5) reapplies them, so it passes false.
    async fn run_transition(
        &mut self,
        transition: crate::consensus::order::Transition,
        requeue: bool,
    ) -> crate::error::BlockchainResult<()> {
        for hash in &transition.undo {
            let undo = self.get_block_undo(hash).ok_or_else(|| {
                crate::error::BlockchainError::Storage(format!("No undo record for block {}", hash))
            })?;
            let block = self.get_block_by_hash(hash);
            self.revert_block_state(hash, &undo).await?;
            if let (true, Some(block)) = (requeue, block) {
                let applied: HashSet<&crate::types::Hash> = undo.tx_hashes.iter().collect();
                self.reorged_transactions.extend(
                    block
                        .transactions
                        .into_iter()
                        .filter(|tx| applied.contains(&tx.hash)),
                );
            }
        }
        // A node that does not mine never takes them: keep only the newest.
        const MAX_REORGED_TRANSACTIONS: usize = 10_000;
        let excess = self
            .reorged_transactions
            .len()
            .saturating_sub(MAX_REORGED_TRANSACTIONS);
        self.reorged_transactions.drain(..excess);

        // One chain block at a time: its merge set, then the chain block. Before the
        // merge set, state holds the order of the chain block's selected parent,
        // which is where the state roots of the chain block and of its merged blocks
        // can be checked.
        let mut start = 0;
        while start < transition.apply.len() {
            let end = transition.apply[start..]
                .iter()
                .position(|hash| transition.chain.contains(hash))
                .map_or(transition.apply.len(), |i| start + i + 1);
            let blocks = transition.apply[start..end]
                .iter()
                .map(|hash| {
                    self.get_block_by_hash(hash).ok_or_else(|| {
                        crate::error::BlockchainError::Storage(format!(
                            "Block {} is not stored",
                            hash
                        ))
                    })
                })
                .collect::<crate::error::BlockchainResult<Vec<Block>>>()?;
            start = end;
            if let Some(chain_block) = blocks.last().filter(|b| transition.chain.contains(&b.hash))
            {
                self.check_chain_state_root(chain_block)?;
            }
            let merged: Vec<&Block> = blocks
                .iter()
                .filter(|b| {
                    !transition.red.contains(&b.hash) && !transition.chain.contains(&b.hash)
                })
                .collect();
            let mut red = self.wrong_merged_roots(&merged).await?;
            red.extend(
                blocks
                    .iter()
                    .map(|b| b.hash)
                    .filter(|hash| transition.red.contains(hash)),
            );
            // RWD-5: what the blocks applied before each one earned. It follows from
            // the DAG alone, so a switch or a restart has nothing to put back.
            let mut earned = self
                .with_dag(|dag| {
                    let parent = dag.selected_parent(&blocks.last()?.hash)?;
                    dag.rewards(&parent)
                })
                .unwrap_or(0);
            for block in &blocks {
                let header = &block.header;
                let reward = if transition.red.contains(&block.hash) {
                    0
                } else {
                    crate::mining::block_reward(
                        header.block_number,
                        header.stream_type,
                        header.hash_version,
                    )
                };
                let paid = (!red.contains(&block.hash))
                    .then(|| self.capped_reward(reward, earned, header.hash_version));
                self.apply_block(block, paid).await?;
                earned = earned.saturating_add(reward);
            }
        }
        Ok(())
    }

    /// The part of `reward` the supply cap leaves (RWD-5), for a block with this
    /// `hash_version` applied after blocks that earned `earned` together.
    fn capped_reward(&self, reward: u128, earned: u128, hash_version: u8) -> u128 {
        if hash_version < crate::consensus::forks::RULES_VERSION_FORK7 {
            return reward;
        }
        let issued = self.genesis_supply.unwrap_or(0).saturating_add(earned);
        reward.min(crate::mining::MAX_SUPPLY.saturating_sub(issued))
    }

    /// Coins issued up to the applied tip: the genesis allocations plus the rewards of
    /// the blue blocks, burned coins included. A reward withheld for a wrong state
    /// root (RWD-4) counts too, as it does toward the supply cap (RWD-5).
    pub fn coins_issued(&self) -> u128 {
        let earned = self
            .applied
            .last()
            .and_then(|tip| self.with_dag(|dag| dag.rewards(&tip)))
            .unwrap_or(0);
        let genesis = self.genesis_supply.unwrap_or(0);
        let issued = genesis.saturating_add(earned);
        if self.forks.is_fork7(self.latest_block_number()) {
            issued.min(crate::mining::MAX_SUPPLY.max(genesis))
        } else {
            issued
        }
    }

    /// Refuse a stored chain whose supply cap (RWD-5) this node would get wrong: it
    /// has a Fork 7 height, and its genesis allocations were written by a build that
    /// kept no record of their sum.
    pub fn check_genesis_supply(&self) -> Result<(), String> {
        use crate::types::GenesisConfig;
        if self.genesis_supply.is_some() || self.forks.fork7_height().is_none() {
            return Ok(());
        }
        let none = GenesisConfig::genesis_commitment(
            crate::types::NETWORK_ERA,
            self.chain_id,
            GenesisConfig::allocations_digest(&[])?,
        );
        let genesis = self.genesis_hash().and_then(|h| self.get_block_by_hash(&h));
        match genesis.map(|block| block.header.state_root) {
            Some(root) if root != none => Err(
                "This chain has genesis allocations, but the database does not hold their sum, which the supply cap of Fork 7 needs. Start from an empty data directory."
                    .to_string(),
            ),
            _ => Ok(()),
        }
    }

    /// Fork 5: which of the blue blocks a chain block merges (`blocks`) declare a
    /// wrong state root, one that is not the digest after their own selected parent
    /// in that parent's order. Those are applied as red: their transactions apply,
    /// and they mint nothing. State must hold the order of the merging block's
    /// selected parent, and holds it again on return.
    ///
    /// When a block's selected parent is on that chain, the parent's undo record
    /// holds the digest. Otherwise state moves to the parent's order. A parent
    /// further from that chain than `MAX_MERGED_ROOT_UNDO` applied blocks counts as
    /// wrong: that bounds each move, and every node finds the same. All the moves go
    /// in one pass, from one parent's order straight to the next and back once, and
    /// blocks with the same parent share its move.
    async fn wrong_merged_roots(
        &mut self,
        blocks: &[&Block],
    ) -> crate::error::BlockchainResult<HashSet<crate::types::Hash>> {
        use crate::consensus::order::TransitionError;
        use crate::types::Hash;
        let mut wrong = HashSet::new();
        // Blocks whose selected parent is off the chain, with the roots they declare.
        let mut by_parent: BTreeMap<Hash, Vec<(Hash, Hash)>> = BTreeMap::new();
        for block in blocks {
            if block.header.block_number == 0
                || !self.forks.is_fork5(block.header.block_number)
                || self.unchecked_blocks.contains(&block.hash)
            {
                continue;
            }
            let Some(parent) = self.with_dag(|dag| dag.selected_parent(&block.hash)) else {
                continue;
            };
            if self.on_applied_chain(&parent) {
                if block.header.state_root != self.undo_digest(&parent)? {
                    wrong.insert(block.hash);
                }
                continue;
            }
            by_parent
                .entry(parent)
                .or_default()
                .push((block.hash, block.header.state_root));
        }
        if by_parent.is_empty() {
            return Ok(wrong);
        }

        let home = self.applied.last().ok_or_else(|| {
            crate::error::BlockchainError::Consensus("No applied block to return to".into())
        })?;
        let cannot_move = |target: Hash, e| {
            crate::error::BlockchainError::Consensus(format!(
                "Cannot move state to block {}: {}",
                target, e
            ))
        };
        // Each parent's digest, None when a block on its selected chain declares a
        // wrong state root. A parent too far from the chain gets none. Whether it
        // is too far depends on the applied order, so it is found each time.
        let mut digests: HashMap<Hash, Option<Hash>> = HashMap::new();
        // Parents to move to, with the applied position their branch leaves from.
        let mut visits: Vec<(usize, Hash)> = Vec::new();
        for &parent in by_parent.keys() {
            match self
                .with_dag(|dag| dag.transition_to(parent, &self.applied, MAX_MERGED_ROOT_UNDO))
            {
                Ok(there) => match self.merged_parent_digests.get(&parent) {
                    Some(&digest) => {
                        digests.insert(parent, digest);
                    }
                    None => visits.push((self.applied.len() - 1 - there.undo.len(), parent)),
                },
                Err(TransitionError::TooDeep { .. }) => {}
                Err(e) => return Err(cannot_move(parent, e)),
            }
        }
        if let Some(floor) = visits.iter().map(|&(fork, _)| fork).min() {
            // Shallowest branch first, so each move undoes little. Every order on
            // the way holds the applied order up to `floor`, so no move undoes more
            // than what lies above it.
            visits.sort_by_key(|&(fork, parent)| (Reverse(fork), parent));
            let started = std::time::Instant::now();
            let mut moved = 0;
            for &(_, parent) in &visits {
                let max_undo = self.applied.len() - 1 - floor;
                let hop = self
                    .with_dag(|dag| dag.transition_to(parent, &self.applied, max_undo))
                    .map_err(|e| cannot_move(parent, e))?;
                moved += hop.undo.len() + hop.apply.len();
                let digest = match Box::pin(self.run_transition(hop, false)).await {
                    Ok(()) => Some(self.undo_digest(&parent)?),
                    // A block on the parent's selected chain declares a wrong state
                    // root. It is disqualified, and so is every block built on it.
                    Err(crate::error::BlockchainError::UnexpectedStateRoot { .. }) => None,
                    Err(e) => return Err(e),
                };
                self.merged_parent_digests.insert(parent, digest);
                digests.insert(parent, digest);
            }
            let max_undo = self.applied.len() - 1 - floor;
            let back = self
                .with_dag(|dag| dag.transition_to(home, &self.applied, max_undo))
                .map_err(|e| cannot_move(home, e))?;
            moved += back.undo.len() + back.apply.len();
            Box::pin(self.run_transition(back, false)).await?;
            info!(
                parents = visits.len(),
                blocks = moved,
                millis = started.elapsed().as_millis() as u64,
                "Moved state to merged blocks' selected parents to check their state roots"
            );
        }
        for (parent, merged) in by_parent {
            let digest = digests.get(&parent).copied().flatten();
            wrong.extend(
                merged
                    .into_iter()
                    .filter(|&(_, root)| digest != Some(root))
                    .map(|(hash, _)| hash),
            );
        }
        Ok(wrong)
    }

    /// The state digest after an applied block, from its undo record.
    fn undo_digest(
        &self,
        block: &crate::types::Hash,
    ) -> crate::error::BlockchainResult<crate::types::Hash> {
        self.get_block_undo(block)
            .map(|undo| undo.state_digest)
            .ok_or_else(|| {
                crate::error::BlockchainError::Storage(format!(
                    "No undo record for block {}",
                    block
                ))
            })
    }

    /// Whether `block` is on the selected chain of the last applied block.
    fn on_applied_chain(&self, block: &crate::types::Hash) -> bool {
        let Some(tip) = self.applied.last() else {
            return false;
        };
        self.with_dag(|dag| {
            // Scores fall along a selected chain, so the walk stops below `block`.
            let Some(floor) = dag.score(block) else {
                return false;
            };
            let mut next = Some(tip);
            while let Some(hash) = next {
                if hash == *block {
                    return true;
                }
                if dag.score(&hash).is_none_or(|score| score <= floor) {
                    return false;
                }
                next = dag.selected_parent(&hash);
            }
            false
        })
    }

    /// The state root a new block must declare, when it can be known before the
    /// block joins the DAG (H-2): its selected parent's state digest, if that parent
    /// is on the applied tip's selected chain. `None` defers the check to
    /// `check_chain_state_root`.
    fn state_root_on_arrival(&self, block: &Block) -> Option<crate::types::Hash> {
        if block.header.block_number == 0 || self.unchecked_blocks.contains(&block.hash) {
            return None;
        }
        let parent = self.with_dag(|dag| dag.best_parent(&block.header.parent_hashes))?;
        self.chain_state_digest(&parent)
    }

    /// Check the state root of a block on the best tip's selected chain as state
    /// reaches it (H-2). Its selected parent is then applied on that chain, so the
    /// parent's undo record holds the digest the header must declare. A block that
    /// declares another is disqualified with every block built on it, and the
    /// transition stops; the next block moves state to the new best tip.
    fn check_chain_state_root(&mut self, block: &Block) -> crate::error::BlockchainResult<()> {
        if block.header.block_number == 0 || self.unchecked_blocks.contains(&block.hash) {
            return Ok(());
        }
        let Some(parent) = self.with_dag(|dag| dag.selected_parent(&block.hash)) else {
            return Ok(());
        };
        let expected = self
            .get_block_undo(&parent)
            .ok_or_else(|| {
                crate::error::BlockchainError::Storage(format!(
                    "No undo record for block {}",
                    parent
                ))
            })?
            .state_digest;
        if block.header.state_root == expected {
            return Ok(());
        }
        warn!(
            block = %block.hash,
            declared = %block.header.state_root,
            expected = %expected,
            "Block declares a wrong state root: disqualifying it and its descendants"
        );
        self.with_dag_mut(|dag| dag.disqualify(&block.hash));
        Err(crate::error::BlockchainError::UnexpectedStateRoot {
            declared: block.header.state_root,
            expected,
        })
    }

    /// State digest after `block` in the order of `block` itself (H-2), if state
    /// holds it: `block` is on the applied tip's selected chain, at most
    /// `MAX_REORG_UNDO` blocks back, and the applied order is the tip's order.
    fn chain_state_digest(&self, block: &crate::types::Hash) -> Option<crate::types::Hash> {
        if self.needs_resync {
            return None;
        }
        let tip = self.applied.last()?;
        let on_chain = self.with_dag(|dag| {
            let mut next = Some(tip);
            for _ in 0..=MAX_REORG_UNDO {
                match next {
                    Some(hash) if hash == *block => return true,
                    Some(hash) => next = dag.selected_parent(&hash),
                    None => return false,
                }
            }
            false
        });
        if !on_chain {
            return None;
        }
        self.get_block_undo(block).map(|undo| undo.state_digest)
    }

    /// The state root a block with these parents must declare (H-2), for the miner:
    /// the state digest of the parent that will be its selected parent. `None` if
    /// that parent is not on the applied tip's selected chain; retry later.
    pub fn expected_state_root(
        &self,
        parents: &[crate::types::Hash],
    ) -> Option<crate::types::Hash> {
        let parent = self.with_dag(|dag| dag.best_parent(parents))?;
        self.chain_state_digest(&parent)
    }

    /// Execute a stored block on the current state and commit it: state, receipts,
    /// undo record and applied-block log entry in one batch. `reward` is what the block
    /// mints in the order being applied, `None` for a red block (Fork 3), which gets
    /// no fees either.
    async fn apply_block(
        &mut self,
        block: &Block,
        reward: Option<u128>,
    ) -> crate::error::BlockchainResult<()> {
        let overlay = self.execute_block(block, reward).await?;
        self.commit_block_state(block, overlay).await?;
        Ok(())
    }

    /// Execute a block against a fresh overlay (design item D3a). Nothing reaches
    /// the database or the caches here: the caller commits the returned overlay. On any error,
    /// or if this future is dropped, the overlay is discarded.
    async fn execute_block(
        &mut self,
        block: &Block,
        reward: Option<u128>,
    ) -> crate::error::BlockchainResult<overlay::BlockOverlay> {
        let guard = overlay::OverlayGuard::begin(&self.block_overlay);
        self.validate_and_process_transactions(block, reward)
            .await?;
        Ok(guard.finish())
    }

    /// Committed balance entry of an address, ignoring any executing block.
    /// `None` means no balance is recorded for it.
    fn committed_balance(&self, address: &Address) -> crate::error::BlockchainResult<Option<u128>> {
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            if let Some(balance) = StateStore::new(db).get_balance(address)? {
                return Ok(Some(balance));
            }
        }
        // Not in the database: the account may exist only in memory.
        let balance = self.base_balance(*address);
        Ok((balance != 0).then_some(balance))
    }

    /// Committed nonce entry of an address, ignoring any executing block.
    fn committed_nonce(&self, address: &Address) -> crate::error::BlockchainResult<Option<u64>> {
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            if let Some(nonce) = StateStore::new(db)
                .get_nonce(address)
                .map_err(crate::error::BlockchainError::Storage)?
            {
                return Ok(Some(nonce));
            }
        }
        let nonce = self.base_nonce(*address);
        Ok((nonce != 0).then_some(nonce))
    }

    /// Committed contract code of an address, ignoring any executing block.
    fn committed_code(&self, address: &Address) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            if let Some(code) = StateStore::new(db).get_contract_code(address)? {
                return Ok(Some(code));
            }
        }
        Ok(self
            .evm_executor
            .as_ref()
            .and_then(|executor| executor.state().get_contract_code(*address)))
    }

    /// Committed value of a contract storage slot. Storage is kept in the database only.
    fn committed_storage(
        &self,
        address: &Address,
        key: &[u8; 32],
    ) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        match &self.database {
            Some(db) => crate::storage::StateStore::new(db).get_contract_storage(address, key),
            None => Ok(None),
        }
    }

    /// Set the cached balance and/or nonce of an account to a committed value.
    /// `None` leaves that field as it is. With a database the EVM reads accounts
    /// from it, so only a chain without one keeps them in the EVM's memory too.
    fn cache_account(&mut self, address: Address, balance: Option<u128>, nonce: Option<u64>) {
        let state = AccountState {
            balance: balance.unwrap_or_else(|| self.base_balance(address)),
            nonce: nonce.unwrap_or_else(|| self.base_nonce(address)),
        };
        self.cache_insert(address, state);
        if self.database.is_some() {
            return;
        }
        if let Some(ref executor) = self.evm_executor {
            if let Some(balance) = balance {
                executor.state().set_balance(address, balance);
            }
            if let Some(nonce) = nonce {
                executor.state().set_nonce(address, nonce);
            }
        }
    }

    /// Put an account in the cache. With a database the cache is only a copy of
    /// it, so once it holds `MAX_CACHED_ACCOUNTS` accounts it is emptied before a
    /// new one goes in. Without a database it is the state itself and only grows.
    fn cache_insert(&self, address: Address, state: AccountState) {
        if self.database.is_some()
            && self.accounts.len() >= MAX_CACHED_ACCOUNTS
            && !self.accounts.contains_key(&address)
        {
            // shortcut: empties the whole cache rather than evicting the coldest
            // accounts; use an LRU if refills after a clear show in RPC latency.
            self.accounts.clear();
        }
        self.accounts.insert(address, state);
    }

    /// Commit the overlay of an executed block (design item D3a).
    ///
    /// With a database, the state changes, the receipts, the undo record and the
    /// applied-block log entry go to the database in one atomic batch (the block itself was
    /// stored when it arrived), and the in-memory caches, the applied order and the
    /// transaction index are updated only after the batch succeeds. Returns the undo
    /// record and the in-memory side effects, which the caller applies with
    /// `apply_block_effects`.
    ///
    /// Every lock is taken before anything is written and nothing awaits after
    /// that, so dropping this future cannot leave a block half applied.
    async fn commit_block_state(
        &mut self,
        block: &Block,
        overlay: overlay::BlockOverlay,
    ) -> crate::error::BlockchainResult<BlockUndo> {
        let burned_total = Arc::clone(&self.total_fees_burned);
        let mut burned_total = burned_total.write().await;

        // Record what each key held before the block. Every transaction that applied
        // wrote a receipt; skipped ones wrote nothing.
        let mut undo = BlockUndo {
            tx_hashes: overlay.receipts.iter().map(|(hash, _)| *hash).collect(),
            applied_seq: self.applied.len() as u64,
            burned_fees: overlay.burned_fees,
            ..Default::default()
        };
        for (address, new) in &overlay.balances {
            undo.balances
                .push((*address, self.committed_balance(address)?, *new));
        }
        for (address, new) in &overlay.nonces {
            undo.nonces
                .push((*address, self.committed_nonce(address)?, *new));
        }
        for (address, new) in &overlay.code {
            undo.code
                .push((*address, self.committed_code(address)?, new.clone()));
        }
        for ((address, key), new) in &overlay.storage {
            undo.storage
                .push((*address, *key, self.committed_storage(address, key)?, *new));
        }
        // H-2: chain the state digest from the last applied block's, or, for the
        // first block (genesis), from its header's commitment to the allocations.
        let previous = match self.applied.last() {
            Some(last) => {
                self.get_block_undo(&last)
                    .ok_or_else(|| {
                        crate::error::BlockchainError::Storage(format!(
                            "No undo record for block {}",
                            last
                        ))
                    })?
                    .state_digest
            }
            None => block.header.state_root,
        };
        undo.state_digest = state_digest_after(&previous, &undo, &overlay.receipts)?;

        // One atomic batch: state, receipts, undo record and the block.
        if let Some(db) = &self.database {
            use crate::storage::key_prefix;
            let mut batch = db.begin_batch();
            for (address, _, new) in &undo.balances {
                batch.put_balance(address, *new);
            }
            for (address, _, new) in &undo.nonces {
                batch.put_nonce(address, *new);
            }
            for (address, _, new) in &undo.code {
                batch.put_contract_code(address, new);
            }
            for (address, key, _, new) in &undo.storage {
                // A zero slot is removed, not stored, so cleared storage leaves
                // no keys behind.
                if *new == [0u8; 32] {
                    batch.remove_storage(address, key);
                } else {
                    batch.put_storage(address, key, new);
                }
            }
            for (tx_hash, receipt) in &overlay.receipts {
                batch.put_raw(
                    make_key(key_prefix::RECEIPT, &tx_hash.0),
                    bincode::serialize(receipt)?,
                );
            }
            batch.put_raw(
                make_key(key_prefix::BLOCK_UNDO, &block.hash.0),
                bincode::serialize(&undo)?,
            );
            batch.put_raw(
                make_key(key_prefix::APPLIED_BLOCK, &undo.applied_seq.to_be_bytes()),
                block.hash.0.to_vec(),
            );
            db.commit_batch(batch)?;
        }

        // The batch is on disk (or there is no database): update the caches.
        let touched: BTreeSet<Address> = overlay
            .balances
            .keys()
            .chain(overlay.nonces.keys())
            .copied()
            .collect();
        for address in touched {
            self.cache_account(
                address,
                overlay.balances.get(&address).copied(),
                overlay.nonces.get(&address).copied(),
            );
        }
        // With a database the code is in the batch, and the EVM reads it there.
        if let (Some(executor), None) = (&self.evm_executor, &self.database) {
            for (address, code) in &overlay.code {
                executor.state().store_contract(*address, code.clone());
            }
        }
        *burned_total = burned_total.saturating_add(overlay.burned_fees);

        // The block is applied: append it to the applied order and index the
        // transactions that applied. Only they are indexed: a skipped one, such as a
        // copy of a transaction another block applied, belongs to that block.
        self.applied.push(block.hash);
        if self.database.is_none() {
            self.memory_undo.insert(block.hash, undo.clone());
        }
        {
            let mut blocks_data = self.blocks_write();
            if let Some(&block_idx) = blocks_data.block_by_hash.get(&block.hash) {
                let applied_txs: HashSet<&crate::types::Hash> = undo.tx_hashes.iter().collect();
                for (tx_idx, tx) in block.transactions.iter().enumerate() {
                    if applied_txs.contains(&tx.hash) {
                        blocks_data.index_tx(block_idx, tx_idx);
                    }
                }
            }
        }
        self.cached_total_tx_count
            .fetch_add(undo.tx_hashes.len() as u64, Ordering::Relaxed);

        Ok(undo)
    }

    /// The block whose state was applied most recently and not undone, with its
    /// sequence number in the applied-block log. The log only grows and shrinks at
    /// its end, so the sequence number is the block's position in the applied order.
    /// `None` before genesis.
    pub fn last_applied_block(
        &self,
    ) -> crate::error::BlockchainResult<Option<(u64, crate::types::Hash)>> {
        Ok(self
            .applied
            .last()
            .map(|hash| (self.applied.len() as u64 - 1, hash)))
    }

    /// Whether the block's state is applied (it is in the best tip's order).
    pub fn is_block_applied(&self, block_hash: &crate::types::Hash) -> bool {
        self.applied.contains(block_hash)
    }

    /// The blocks whose state is applied, in the order applied.
    pub fn applied_blocks(&self) -> &[crate::types::Hash] {
        self.applied.as_slice()
    }

    /// The tip the state is applied to and its cumulative work, for a peer deciding
    /// whether to sync from this node (D3b-5). `None` before genesis.
    pub fn sync_tip(&self) -> Option<(crate::types::Hash, u128)> {
        let tip = self.applied.last()?;
        Some((tip, self.with_dag(|dag| dag.work(&tip)).unwrap_or(0)))
    }

    /// Hashes along this node's selected chain, newest first, for a peer to find
    /// the newest block both selected chains share (D3b-5): the ten newest, then
    /// every 2nd, 4th, 8th... block further back, and always the oldest.
    pub fn sync_locator(&self) -> Vec<crate::types::Hash> {
        let mut locator = Vec::new();
        let Some(mut cursor) = self.applied.last() else {
            return locator;
        };
        let mut step = 1usize;
        self.with_dag(|dag| loop {
            locator.push(cursor);
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
            let mut next = cursor;
            let mut at_root = false;
            for _ in 0..step {
                match dag.selected_parent(&next) {
                    Some(parent) => next = parent,
                    None => {
                        at_root = true;
                        break;
                    }
                }
            }
            if at_root {
                if next != cursor {
                    locator.push(next);
                }
                return locator;
            }
            cursor = next;
        })
    }

    /// Blocks of this node's applied order after the newest `locator` hash on its
    /// selected chain, skipping `offset` of them and returning at most `max` that take
    /// at most `max_bytes` together, oldest first (D3b-5). That hash is the newest block both nodes' selected chains
    /// share, so the asking node holds its whole past: these are the blocks of this
    /// node's order it may lack, in an order it can add them. Empty if no locator
    /// hash is on this chain.
    pub fn blocks_after(
        &self,
        locator: &[crate::types::Hash],
        offset: usize,
        max: usize,
        max_bytes: usize,
    ) -> Vec<Block> {
        let mut size = 0;
        self.blocks_after_while(locator, offset, max, |block| {
            size += block.encoded_size();
            size <= max_bytes
        })
    }

    /// `blocks_after`, up to the first block `fits` refuses. `fits` may change the
    /// block that goes out.
    pub fn blocks_after_while(
        &self,
        locator: &[crate::types::Hash],
        offset: usize,
        max: usize,
        mut fits: impl FnMut(&mut Block) -> bool,
    ) -> Vec<Block> {
        let Some(tip) = self.applied.last() else {
            return Vec::new();
        };
        let shared = self.with_dag(|dag| {
            newest_shared_block(
                tip,
                locator,
                |hash| dag.score(hash),
                |hash| dag.selected_parent(hash),
            )
        });
        let Some(cursor) = shared else {
            return Vec::new();
        };
        let Some(fork) = self.applied.position(&cursor) else {
            return Vec::new();
        };
        let blocks_data = self.blocks_read();
        // Stops at a block that cannot be read in full: the blocks after it build
        // on it, so the peer could not add them.
        self.applied.as_slice()[fork + 1..]
            .iter()
            .skip(offset)
            .take(max)
            .map_while(|hash| {
                let &idx = blocks_data.block_by_hash.get(hash)?;
                let mut block = self.full_block(&blocks_data, idx)?;
                fits(&mut block).then_some(block)
            })
            .collect()
    }

    /// Transactions a branch switch undid and no applied block holds now (D3b-3).
    /// The miner puts them back in its pool; one that no longer fits is skipped
    /// when mined.
    pub fn take_reorged_transactions(&mut self) -> Vec<Transaction> {
        let mut reorged = std::mem::take(&mut self.reorged_transactions);
        let blocks_data = self.blocks_read();
        reorged.retain(|tx| !blocks_data.tx_by_hash.contains_key(&tx.hash));
        reorged
    }

    /// The undo record of a committed block, if one is stored.
    pub fn get_block_undo(&self, block_hash: &crate::types::Hash) -> Option<BlockUndo> {
        let Some(db) = self.database.as_ref() else {
            return self.memory_undo.get(block_hash).cloned();
        };
        let key = make_key(crate::storage::key_prefix::BLOCK_UNDO, &block_hash.0);
        match db.get_raw(&key) {
            Ok(Some(bytes)) => bincode::deserialize::<BlockUndo>(&bytes).ok(),
            _ => None,
        }
    }

    /// Revert the state changes of a committed block from its undo record (design
    /// item D3a; D3b uses this for reorgs).
    ///
    /// Balances, nonces, contract code and storage go back to their values before
    /// the block. The block's receipts, its undo record and its applied-block log
    /// entry are removed, and its fees come off the burned total. The block itself
    /// stays stored.
    ///
    /// Blocks must be undone newest first. The call fails, and changes nothing,
    /// unless the block is the last entry of the applied-block log and every key
    /// still holds the value this block wrote.
    pub async fn undo_block(
        &mut self,
        block_hash: &crate::types::Hash,
    ) -> crate::error::BlockchainResult<()> {
        let _processing_guard = BLOCK_PROCESSING_LOCK.lock().await;
        let undo = self.get_block_undo(block_hash).ok_or_else(|| {
            crate::error::BlockchainError::Storage(format!(
                "No undo record for block {}",
                block_hash
            ))
        })?;
        self.revert_block_state(block_hash, &undo).await
    }

    /// Apply an undo record. The caller holds the block processing lock.
    ///
    /// Every lock is taken before anything is written and nothing awaits after that.
    async fn revert_block_state(
        &mut self,
        block_hash: &crate::types::Hash,
        undo: &BlockUndo,
    ) -> crate::error::BlockchainResult<()> {
        let burned_total = Arc::clone(&self.total_fees_burned);
        let mut burned_total = burned_total.write().await;

        // Refuse unless this is the most recently applied block (D3b-1) ...
        if self.last_applied_block()? != Some((undo.applied_seq, *block_hash)) {
            return Err(crate::error::BlockchainError::Storage(format!(
                "Cannot undo block {}: it is not the most recently applied block",
                block_hash
            )));
        }

        // ... and every key still holds what this block wrote.
        let mut current = true;
        for (address, _, new) in &undo.balances {
            current &= self.committed_balance(address)?.unwrap_or(0) == *new;
        }
        for (address, _, new) in &undo.nonces {
            current &= self.committed_nonce(address)?.unwrap_or(0) == *new;
        }
        for (address, _, new) in &undo.code {
            current &= self.committed_code(address)?.as_ref() == Some(new);
        }
        if self.database.is_some() {
            for (address, key, _, new) in &undo.storage {
                let committed = self.committed_storage(address, key)?;
                current &= match committed.as_deref() {
                    Some(value) => value == &new[..],
                    None => *new == [0u8; 32],
                };
            }
        }
        if !current {
            return Err(crate::error::BlockchainError::Storage(format!(
                "Cannot undo block {}: a later write replaced its state",
                block_hash
            )));
        }

        // One atomic batch: old values back, receipts and undo record gone.
        if let Some(db) = &self.database {
            use crate::storage::key_prefix;
            let mut batch = db.begin_batch();
            for (address, old, _) in &undo.balances {
                match old {
                    Some(balance) => batch.put_balance(address, *balance),
                    None => batch.remove_balance(address),
                }
            }
            for (address, old, _) in &undo.nonces {
                match old {
                    Some(nonce) => batch.put_nonce(address, *nonce),
                    None => batch.remove_nonce(address),
                }
            }
            for (address, old, _) in &undo.code {
                match old {
                    Some(code) => batch.put_contract_code(address, code),
                    None => batch.remove_contract_code(address),
                }
            }
            for (address, key, old, _) in &undo.storage {
                match old {
                    Some(value) => batch.put_storage(address, key, value),
                    None => batch.remove_storage(address, key),
                }
            }
            for tx_hash in &undo.tx_hashes {
                batch.remove_raw(make_key(key_prefix::RECEIPT, &tx_hash.0));
            }
            batch.remove_raw(make_key(key_prefix::BLOCK_UNDO, &block_hash.0));
            batch.remove_raw(make_key(
                key_prefix::APPLIED_BLOCK,
                &undo.applied_seq.to_be_bytes(),
            ));
            db.commit_batch(batch)?;
        }

        // Caches. `None` for an old value means the block created the entry.
        let mut accounts: BTreeMap<Address, (Option<Option<u128>>, Option<Option<u64>>)> =
            BTreeMap::new();
        for (address, old, _) in &undo.balances {
            accounts.entry(*address).or_default().0 = Some(*old);
        }
        for (address, old, _) in &undo.nonces {
            accounts.entry(*address).or_default().1 = Some(*old);
        }
        for (address, (balance, nonce)) in accounts {
            self.cache_account(
                address,
                balance.map(|old| old.unwrap_or(0)),
                nonce.map(|old| old.unwrap_or(0)),
            );
            // An account the block created is no longer cached at all.
            if balance.flatten().is_none() && nonce.flatten().is_none() {
                self.accounts
                    .remove_if(&address, |_, state| state.balance == 0 && state.nonce == 0);
            }
        }
        if let (Some(executor), None) = (&self.evm_executor, &self.database) {
            for (address, old, _) in &undo.code {
                match old {
                    Some(code) => executor.state().store_contract(*address, code.clone()),
                    None => executor.state().remove_contract(*address),
                }
            }
        }
        *burned_total = burned_total.saturating_sub(undo.burned_fees);
        self.applied.pop();
        self.memory_undo.remove(block_hash);
        {
            let mut blocks_data = self.blocks_write();
            if let Some(&block_idx) = blocks_data.block_by_hash.get(block_hash) {
                blocks_data.unindex_txs(block_idx, &undo.tx_hashes);
            }
        }
        self.cached_total_tx_count
            .fetch_sub(undo.tx_hashes.len() as u64, Ordering::Relaxed);

        Ok(())
    }

    /// Add a block during sync - relaxes timestamp validation for historical blocks.
    /// Returns Ok(true) if the block was newly added, Ok(false) if it was already present (duplicate).
    ///
    /// SECURITY: This function runs enhanced validation for P2P-received blocks:
    /// - Transaction root verification
    /// - Parent hash chain validation
    /// - Duplicate transaction detection
    /// - Block timestamp, number, and size validation
    ///
    /// Tests only: it recomputes the hash under the chain lock. Peer blocks go
    /// through `check_block` and `add_checked_block` (H-2, N-1).
    #[cfg(test)]
    pub(crate) async fn add_block_for_sync(
        &mut self,
        block: Block,
    ) -> crate::error::BlockchainResult<bool> {
        self.add_peer_block(block, false).await
    }

    /// `add_block_for_sync` for a block that passed `precheck_block` off the lock:
    /// the hash is not recomputed and the signature not verified again, so the chain
    /// lock is held only for the checks that need the parents (H-2).
    pub async fn add_checked_block(
        &mut self,
        block: CheckedBlock,
    ) -> crate::error::BlockchainResult<bool> {
        self.add_peer_block(block.0, true).await
    }

    async fn add_peer_block(
        &mut self,
        block: Block,
        prechecked: bool,
    ) -> crate::error::BlockchainResult<bool> {
        // ARC-003/ARC-004: Acquire block processing lock to prevent TOCTOU race condition.
        // This serializes the entire block processing pipeline (validate → process → persist → commit)
        // to ensure that concurrent readers cannot see partially committed state.
        // Even though this function takes &mut self, the Blockchain is typically accessed through
        // Arc<RwLock<Blockchain>>, allowing multiple threads to acquire write locks concurrently.
        let _processing_guard = BLOCK_PROCESSING_LOCK.lock().await;

        // Before the full validation, so a block this node can never apply costs
        // little. A block already held falls through to the duplicate check below.
        if !self.blocks_read().block_hashes.contains(&block.hash) {
            if let Err(e) = self.check_not_stale_branch(&block) {
                crate::metrics::PEER_BLOCK_COUNTERS
                    .refused(crate::metrics::BlockRefusal::from_chain_error(&e));
                return Err(e);
            }
        }

        // ENHANCED VALIDATION for P2P-received blocks
        // Run all security checks before accepting the block
        if let Err(validation_err) = self.validate_peer_block(&block, prechecked) {
            warn!(
                "Block #{} failed enhanced validation: {}",
                block.header.block_number, validation_err
            );
            crate::metrics::PEER_BLOCK_COUNTERS.refused(
                crate::metrics::BlockRefusal::from_validation(
                    &validation_err,
                    block.header.stream_type,
                ),
            );
            return Err(crate::error::BlockchainError::Validation(
                validation_err.to_string(),
            ));
        }

        // Check for duplicate block
        {
            let blocks_data = self.blocks_read();
            if blocks_data.block_hashes.contains(&block.hash) {
                return Ok(false);
            }
        }

        // Store the block and bring state to the best tip's order: the same function
        // the local path runs.
        if let Err(e) = self.accept_block(block).await {
            crate::metrics::PEER_BLOCK_COUNTERS
                .refused(crate::metrics::BlockRefusal::from_chain_error(&e));
            return Err(e);
        }
        crate::metrics::PEER_TRAFFIC
            .blocks_received
            .fetch_add(1, Ordering::Relaxed);

        Ok(true)
    }

    /// Refuse a peer block whose parents are all more than `STALE_BRANCH_DEPTH`
    /// numbers below the applied tip: this node can never apply it. It is refused as
    /// a deep reorg is, without penalty, since a peer that fell far behind sends such
    /// blocks honestly. A block with a parent this node lacks is left to the checks
    /// that follow.
    fn check_not_stale_branch(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        let Some(tip) = self.applied.last() else {
            return Ok(());
        };
        let scores = self.with_dag(|dag| {
            let parents: Option<Vec<u64>> = block
                .header
                .parent_hashes
                .iter()
                .map(|p| dag.score(p))
                .collect();
            Some((dag.score(&tip)?, parents?.into_iter().max()?))
        });
        match scores {
            Some((tip_score, highest))
                if highest.saturating_add(STALE_BRANCH_DEPTH) < tip_score =>
            {
                Err(crate::error::BlockchainError::ReorgRefused(format!(
                    "block {}: its parents are more than {} numbers below the applied tip",
                    block.hash, STALE_BRANCH_DEPTH
                )))
            }
            _ => Ok(()),
        }
    }

    /// Validate block structure (number, timestamp, etc.)
    fn validate_block_structure(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        // Check block size without allocating the full buffer (DoS protection)
        let block_size = block.limited_size();
        if block_size > MAX_BLOCK_SIZE {
            return Err(crate::error::BlockchainError::InvalidBlock(format!(
                "Block size {} exceeds maximum {}",
                block_size, MAX_BLOCK_SIZE
            )));
        }

        // Check parent hash count (DoS protection)
        if block.header.parent_hashes.len() > MAX_PARENT_HASHES {
            return Err(crate::error::BlockchainError::InvalidBlock(format!(
                "Too many parent hashes: {} (max: {})",
                block.header.parent_hashes.len(),
                MAX_PARENT_HASHES
            )));
        }

        // For genesis block (block_number 0), allow empty parent hashes
        if block.header.block_number == 0 {
            let blocks_data = self.blocks_read();
            if !blocks_data.blocks.is_empty() {
                return Err(crate::error::BlockchainError::InvalidBlock(
                    "Genesis block must be first".to_string(),
                ));
            }
            return Ok(());
        }

        // For non-genesis blocks, must have at least one parent
        if block.header.parent_hashes.is_empty() {
            return Err(crate::error::BlockchainError::InvalidBlock(
                "Non-genesis block must have at least one parent".to_string(),
            ));
        }

        // Validate timestamp using median of recent blocks (prevents timestamp manipulation)
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Allow some clock skew (10 minutes) - prevents future timestamp attacks
        if block.header.timestamp > current_time + 600 {
            return Err(crate::error::BlockchainError::Validation(
                "Block timestamp too far in future".to_string(),
            ));
        }

        // Check timestamp is reasonable (not before 2020)
        if block.header.timestamp < 1577836800 {
            return Err(crate::error::BlockchainError::Validation(
                "Block timestamp too old".to_string(),
            ));
        }

        // Median time past (D8) is checked in add_block_impl, after the parents.
        Ok(())
    }

    /// Validate parent hashes exist in the blockchain (DAG support)
    fn validate_parent_hashes(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        if block.header.block_number == 0 {
            // Genesis block - no parents needed
            return Ok(());
        }

        // Every parent must exist: rules that read the block's past (D1 difficulty,
        // D8 median time past) cannot be checked without it.
        let blocks_data = self.blocks_read();
        if let Some(missing) = block
            .header
            .parent_hashes
            .iter()
            .find(|p| !blocks_data.block_hashes.contains(*p))
        {
            return Err(crate::error::BlockchainError::InvalidBlock(format!(
                "Unknown parent hash {}",
                hex::encode(missing)
            )));
        }

        Ok(())
    }

    /// Enhanced parent hash validation for BlockDAG (GhostDAG).
    /// Requires EVERY parent to be known, and at least one within MAX_PARENT_AGE.
    /// A block with an unknown parent is an orphan until that parent arrives.
    fn validate_parent_hashes_enhanced(&self, block: &Block) -> Result<(), BlockValidationError> {
        if block.header.block_number == 0 {
            return Ok(());
        }

        if block.header.parent_hashes.is_empty() {
            warn!(
                "Block #{} rejected: non-genesis block has no parents",
                block.header.block_number
            );
            return Err(BlockValidationError::NoParents);
        }

        if block.header.parent_hashes.len() > MAX_PARENT_HASHES {
            warn!(
                "Block #{} rejected: too many parent hashes ({} > max {})",
                block.header.block_number,
                block.header.parent_hashes.len(),
                MAX_PARENT_HASHES
            );
            return Err(BlockValidationError::TooManyParentHashes {
                count: block.header.parent_hashes.len(),
                max: MAX_PARENT_HASHES,
            });
        }

        let blocks_data = self.blocks_read();
        let current_block_number = block.header.block_number;

        // Every parent must be known. Consensus rules that read the block's past
        // (D1 difficulty, D8 median time past) cannot be checked without it, so a
        // block with any unknown parent is an orphan until its parents arrive.
        // At least one parent must also be recent (or genesis).
        let mut any_recent_parent = false;
        for parent_hash in &block.header.parent_hashes {
            if !blocks_data.block_hashes.contains(parent_hash) {
                warn!(
                    "Block #{} rejected for now: parent {} is not known locally",
                    block.header.block_number,
                    hex::encode(&parent_hash.as_ref()[..8])
                );
                return Err(BlockValidationError::UnknownParent(hex::encode(
                    parent_hash,
                )));
            }
            match blocks_data.block_by_hash.get(parent_hash) {
                Some(&idx) => {
                    let parent_number = blocks_data.blocks[idx].header.block_number;
                    if parent_number == 0
                        || current_block_number.saturating_sub(parent_number) <= MAX_PARENT_AGE
                    {
                        any_recent_parent = true;
                    }
                }
                // Known but not held in memory: treat as recent, as before
                None => any_recent_parent = true,
            }
        }

        if !any_recent_parent {
            warn!(
                "Block #{} rejected: all parents are older than {} blocks",
                block.header.block_number, MAX_PARENT_AGE
            );
            return Err(BlockValidationError::UnknownParent(
                "all parents are too old".to_string(),
            ));
        }

        Ok(())
    }

    /// Verify transaction root (Merkle root) of the block
    /// Ensures transactions haven't been tampered with
    fn verify_tx_root(block: &Block) -> Result<(), BlockValidationError> {
        // The root and the signatures cover each transaction's declared hash, not its
        // body. A copy with the bodies changed and the hashes kept carries the real
        // block's hash, so recompute each one first (N-6). Every block that can be
        // accepted passes this (`verify_tx_stateless` checks the same), and it costs
        // one Keccak pass over the bytes received, far less than the PoW recompute.
        for (index, tx) in block.transactions.iter().enumerate() {
            let computed = tx.calculate_hash();
            if tx.hash != computed {
                return Err(BlockValidationError::InvalidTransactionHash {
                    index,
                    declared: hex::encode(tx.hash),
                    computed: hex::encode(computed),
                });
            }
        }

        // Recompute the block hash to verify it matches. It covers the transactions
        // commitment (their hashes and their witnesses, Fork 3) via the PoW functions,
        // so a relayer that rewrites a signature, even into another valid one, breaks it.
        let expected_hash = block.calculate_hash();

        if block.hash != expected_hash {
            warn!(
                "Block #{} rejected: hash mismatch (possible tx_root tampering)",
                block.header.block_number
            );
            return Err(BlockValidationError::InvalidBlockHash {
                expected: hex::encode(&block.hash),
                computed: hex::encode(expected_hash),
            });
        }

        Ok(())
    }

    /// Check for duplicate transactions within a block
    fn check_duplicate_transactions(&self, block: &Block) -> Result<(), BlockValidationError> {
        let mut seen_tx_hashes = HashSet::new();

        for tx in &block.transactions {
            let tx_hash = tx.hash;
            if !seen_tx_hashes.insert(tx_hash) {
                warn!(
                    "Block #{} rejected: duplicate transaction {}",
                    block.header.block_number,
                    hex::encode(&tx_hash)
                );
                return Err(BlockValidationError::DuplicateTransaction(hex::encode(
                    &tx_hash,
                )));
            }
        }

        Ok(())
    }

    /// Validate block timestamp is within acceptable range
    fn validate_block_timestamp(&self, block: &Block) -> Result<(), BlockValidationError> {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Check timestamp is not too far in the future
        if block.header.timestamp > current_time + MAX_TIMESTAMP_DRIFT {
            warn!(
                "Block #{} rejected: timestamp {} is too far in future (current: {}, max drift: {})",
                block.header.block_number,
                block.header.timestamp,
                current_time,
                MAX_TIMESTAMP_DRIFT
            );
            return Err(BlockValidationError::TimestampTooFarInFuture {
                timestamp: block.header.timestamp,
                current: current_time,
                max_future: MAX_TIMESTAMP_DRIFT,
            });
        }

        // Check timestamp is not too old
        if block.header.timestamp < MIN_TIMESTAMP {
            warn!(
                "Block #{} rejected: timestamp {} is too old (minimum: {})",
                block.header.block_number, block.header.timestamp, MIN_TIMESTAMP
            );
            return Err(BlockValidationError::TimestampTooOld {
                timestamp: block.header.timestamp,
                minimum: MIN_TIMESTAMP,
            });
        }

        Ok(())
    }

    /// Reject a block timestamped before the median time past of its own ancestors
    /// (D8). A block whose ancestry is not available locally is rejected too: the rule
    /// must never be skipped. Call after the parent check.
    fn check_median_time_past(&self, block: &Block) -> Result<(), BlockValidationError> {
        if block.header.block_number == 0 || block.header.parent_hashes.is_empty() {
            return Ok(());
        }
        match self.median_time_past(&block.header.parent_hashes) {
            Some(median) if block.header.timestamp < median => {
                warn!(
                    "Block #{} rejected: timestamp {} is before median time past {}",
                    block.header.block_number, block.header.timestamp, median
                );
                Err(BlockValidationError::TimestampBeforeMedianTimePast {
                    timestamp: block.header.timestamp,
                    median,
                })
            }
            Some(_) => Ok(()),
            None => Err(BlockValidationError::UnknownParent(
                "ancestry not available locally; median time past cannot be checked".to_string(),
            )),
        }
    }

    /// A block's number is its highest parent's number plus one (genesis is 0). The
    /// number is derived from the parents, so every node computes the same one; it is
    /// a consensus rule like `expected_difficulty`. The reward schedule reads it.
    fn validate_block_number(&self, block: &Block) -> Result<(), BlockValidationError> {
        if block.header.block_number == 0 {
            // Genesis block is always valid
            return Ok(());
        }

        let n = block.header.block_number;
        match self.expected_block_number(&block.header.parent_hashes) {
            Some(expected) if n == expected => Ok(()),
            Some(expected) => Err(BlockValidationError::InvalidBlockNumber {
                block_number: n,
                expected,
            }),
            None => Err(BlockValidationError::UnknownParent(
                "parent not available locally; block number cannot be checked".to_string(),
            )),
        }
    }

    /// Validate block size and transaction count limits
    fn validate_block_limits(block: &Block) -> Result<(), BlockValidationError> {
        // Check transaction count
        if block.transactions.len() > MAX_TRANSACTIONS_PER_BLOCK {
            warn!(
                "Block #{} rejected: too many transactions ({} > max {})",
                block.header.block_number,
                block.transactions.len(),
                MAX_TRANSACTIONS_PER_BLOCK
            );
            return Err(BlockValidationError::MaxTransactionsExceeded {
                count: block.transactions.len(),
                max: MAX_TRANSACTIONS_PER_BLOCK,
            });
        }

        // Check serialized block size (measured without building the bytes)
        let size = block.limited_size();
        if size > MAX_BLOCK_SIZE {
            warn!(
                "Block #{} rejected: size {} bytes exceeds max {} bytes",
                block.header.block_number, size, MAX_BLOCK_SIZE
            );
            return Err(BlockValidationError::BlockSizeExceeded {
                size,
                max: MAX_BLOCK_SIZE,
            });
        }

        Ok(())
    }

    /// The checks a block from a peer must pass before it touches the chain or the
    /// orphan pool (H-1, H-2). None of them needs the block's parents: the header
    /// checks (`precheck_header`), limits, the miner's signature, each transaction's
    /// hash recomputed from its body, and the block hash recomputed. Cheapest first. Recomputing a Stream B (Argon2d) hash takes about 30 ms on one core of a testnet node, so
    /// callers run this on a blocking thread, not while holding the chain.
    pub fn precheck_block(
        block: &Block,
        forks: &crate::consensus::forks::ForkSchedule,
    ) -> Result<(), BlockValidationError> {
        Self::check_header_fields(&block.header, forks)?;
        Self::validate_block_limits(block)?;
        Self::check_header_work(&block.header, &block.hash)?;
        Self::validate_pq_signature(block)?;
        Self::verify_tx_root(block)
    }

    /// The checks of `precheck_block` that need only the header and the hash it
    /// declares: parents, number, a known stream, the rules version, a difficulty at
    /// or above the stream's floor, and the declared hash meeting the declared
    /// difficulty. A compact block runs these before its transactions are looked up
    /// in the pool.
    pub fn precheck_header(
        header: &BlockHeader,
        hash: &crate::types::Hash,
        forks: &crate::consensus::forks::ForkSchedule,
    ) -> Result<(), BlockValidationError> {
        Self::check_header_fields(header, forks)?;
        Self::check_header_work(header, hash)
    }

    /// Parents, number, stream and rules version (`precheck_header`).
    fn check_header_fields(
        header: &BlockHeader,
        forks: &crate::consensus::forks::ForkSchedule,
    ) -> Result<(), BlockValidationError> {
        // Peers never send genesis: each node builds its own, and sync starts after it.
        if header.parent_hashes.is_empty() {
            return Err(BlockValidationError::NoParents);
        }
        // Number 0 is genesis, which the checks below let pass unsigned.
        if header.block_number == 0 {
            return Err(BlockValidationError::InvalidBlockNumber {
                block_number: 0,
                expected: 1,
            });
        }
        if header.parent_hashes.len() > MAX_PARENT_HASHES {
            return Err(BlockValidationError::TooManyParentHashes {
                count: header.parent_hashes.len(),
                max: MAX_PARENT_HASHES,
            });
        }
        if header.stream_type == StreamType::StreamC {
            return Err(BlockValidationError::UnsupportedStream);
        }
        // Made under the rules its number requires. The number is the block's own
        // claim until its parents are known (`validate_block_number`).
        forks.check_rules_version(header)
    }

    /// The difficulty floor and the declared hash against the declared difficulty
    /// (`precheck_header`).
    fn check_header_work(
        header: &BlockHeader,
        hash: &crate::types::Hash,
    ) -> Result<(), BlockValidationError> {
        // The consensus difficulty is never below the floor, whatever the ancestry.
        let floor = crate::pow::initial_difficulty(header.stream_type);
        if header.difficulty < floor {
            return Err(BlockValidationError::UnexpectedDifficulty {
                declared: header.difficulty,
                expected: floor,
            });
        }
        // The declared hash against the target. The signature and the recomputed
        // hash (memory-hard on Stream B, H-2) are checked by `precheck_block`.
        if !crate::pow::meets_difficulty(hash, header.difficulty) {
            return Err(BlockValidationError::InsufficientProofOfWork {
                difficulty: header.difficulty,
            });
        }
        Ok(())
    }

    /// `precheck_block`, keeping the block as a `CheckedBlock` if it passes.
    pub fn check_block(
        block: Block,
        forks: &crate::consensus::forks::ForkSchedule,
    ) -> Result<CheckedBlock, BlockValidationError> {
        Self::precheck_block(&block, forks)?;
        Ok(CheckedBlock(block))
    }

    /// Run all enhanced validations on a block
    /// This is called for blocks received from P2P (not self-mined)
    #[cfg(test)]
    fn validate_block_enhanced(&self, block: &Block) -> Result<(), BlockValidationError> {
        self.validate_peer_block(block, false)
    }

    /// Run every check on a peer block. With `prechecked`, the block passed
    /// `precheck_block`, so the checks that need no parent (limits, hash recompute,
    /// miner signature) are not run again under the chain lock (H-2).
    fn validate_peer_block(
        &self,
        block: &Block,
        prechecked: bool,
    ) -> Result<(), BlockValidationError> {
        // 1. Validate rules version and block limits (size, tx count)
        if !prechecked {
            self.forks.check_rules_version(&block.header)?;
            Self::validate_block_limits(block)?;
        }

        // 2. Validate timestamp
        self.validate_block_timestamp(block)?;

        // 3. Validate parent hashes
        self.validate_parent_hashes_enhanced(block)?;

        // 3b. Not before the median time past of its ancestors (D8; needs the parents)
        self.check_median_time_past(block)?;

        // 4. Validate block number consistency
        self.validate_block_number(block)?;

        // 5. Check for duplicate transactions
        self.check_duplicate_transactions(block)?;

        // 6. Verify transaction root (via block hash recomputation)
        if !prechecked {
            Self::verify_tx_root(block)?;
        }

        // 7. Proof of work on the (now verified) block hash
        self.validate_proof_of_work(block)?;

        // 7b. Base fee fixed by the ancestry, like the difficulty
        if block.header.block_number > 0 {
            match self.expected_base_fee(&block.header.parent_hashes, block.header.stream_type) {
                Some(expected) if expected != block.header.base_fee_per_gas => {
                    return Err(BlockValidationError::UnexpectedBaseFee {
                        declared: block.header.base_fee_per_gas,
                        expected,
                    });
                }
                Some(_) => {}
                None => {
                    return Err(BlockValidationError::UnknownParent(
                        "ancestry not available locally; base fee rule cannot be checked"
                            .to_string(),
                    ))
                }
            }
        }

        // 8. Miner's post-quantum signature over the header (mandatory)
        if !prechecked {
            Self::validate_pq_signature(block)?;
        }

        Ok(())
    }

    /// Required difficulty for a new block of `stream_type` with these parents.
    ///
    /// Consensus rule (design item D1 in docs/POST_QUANTUM_THREAT_MODEL.md): an LWMA over
    /// the `DAA_WINDOW + 1` most recent blocks of the same stream in the new block's past.
    /// The past is walked newest first by (timestamp, hash), so the result depends only
    /// on the ancestry of the parents: not on parent order, on which parents a miner chose
    /// to list, or on local node state. Leaving out same-stream parents does not help,
    /// because their blocks are still found through the other parents.
    ///
    /// Returns `None` when an ancestor is not available locally (a node that synced from
    /// a checkpoint without full history).
    ///
    /// This is the rule below Fork 5; from it on, see `difficulty_fork5`.
    pub fn expected_difficulty(
        &self,
        parent_hashes: &[crate::types::Hash],
        stream_type: crate::types::StreamType,
    ) -> Option<u64> {
        if self.child_is_fork5(parent_hashes) {
            return self.difficulty_fork5(parent_hashes, stream_type);
        }

        // Bounds the walk; deterministic because the visit order is.
        const MAX_VISITS: usize = 8 * (crate::pow::DAA_WINDOW + 1);

        let mut window: Vec<(u64, crate::types::Hash, u64)> =
            Vec::with_capacity(crate::pow::DAA_WINDOW + 1);
        self.walk_past_newest_first(parent_hashes, MAX_VISITS, |b| {
            if b.stream_type == stream_type && !b.is_genesis {
                window.push((b.timestamp, b.hash, b.difficulty));
                if window.len() > crate::pow::DAA_WINDOW {
                    return false;
                }
            }
            true
        })?;

        // Oldest first; ties broken by hash so every node orders the window the same way.
        window.sort_unstable_by_key(|a| (a.0, a.1));
        let window: Vec<(u64, u64)> = window.into_iter().map(|(ts, _, d)| (ts, d)).collect();
        Some(crate::pow::lwma_next_difficulty(stream_type, &window))
    }

    /// Whether a block with these parents is under Fork 5. False if a parent is not
    /// held; the rules below the fork then have no answer either.
    fn child_is_fork5(&self, parent_hashes: &[crate::types::Hash]) -> bool {
        self.expected_block_number(parent_hashes)
            .is_some_and(|number| self.forks.is_fork5(number))
    }

    /// `expected_difficulty` from Fork 5 on (DAA-5): the same average over the stream's
    /// newest `DAA_WINDOW + 1` blocks in the past, however far back they are, eased
    /// while the stream has no block (`ease_quiet_stream`).
    ///
    /// The parents fix a block's number, so that picks the blocks; the timestamps
    /// order them for the average. The time without a block runs to the median time
    /// past, so it depends on the ancestry alone and not on the miner's clock.
    fn difficulty_fork5(
        &self,
        parent_hashes: &[crate::types::Hash],
        stream_type: StreamType,
    ) -> Option<u64> {
        let mut window: Vec<(u64, crate::types::Hash, u64)> = {
            let data = self.blocks_read();
            data.newest_of_stream(parent_hashes, stream_type, crate::pow::DAA_WINDOW + 1)?
                .into_iter()
                .map(|idx| &data.blocks[idx])
                .map(|b| (b.header.timestamp, b.hash, b.header.difficulty))
                .collect()
        };
        window.sort_unstable_by_key(|b| (b.0, b.1));
        let window: Vec<(u64, u64)> = window.into_iter().map(|(ts, _, d)| (ts, d)).collect();
        let difficulty = crate::pow::lwma_next_difficulty(stream_type, &window);
        let Some(&(newest, _)) = window.last() else {
            return Some(difficulty);
        };
        let quiet = self.median_time_past(parent_hashes)?.saturating_sub(newest);
        Some(crate::pow::ease_quiet_stream(
            stream_type,
            difficulty,
            quiet,
        ))
    }

    /// Base fee per gas a new block of `stream_type` with these parents must declare.
    ///
    /// Consensus rule: EIP-1559 over the newest block of the same stream in the past,
    /// found by the walk `expected_difficulty` uses. The base fee rises by up to 12.5%
    /// when that block declared more than half of `MAX_BLOCK_GAS`, falls when it
    /// declared less, and never goes below `MIN_BASE_FEE_PER_GAS`, which also applies
    /// when the past holds no block of the stream. Declared gas, not executed gas, so
    /// the rule is known before execution. Returns `None` when an ancestor is missing.
    /// From Fork 5 on, the newest block is that of the difficulty window (DAA-5).
    pub fn expected_base_fee(
        &self,
        parent_hashes: &[crate::types::Hash],
        stream_type: crate::types::StreamType,
    ) -> Option<u128> {
        const MAX_VISITS: usize = 8 * (crate::pow::DAA_WINDOW + 1);

        let mut previous = None;
        if self.child_is_fork5(parent_hashes) {
            let data = self.blocks_read();
            let newest = data.newest_of_stream(parent_hashes, stream_type, 1)?;
            previous = newest.first().map(|&idx| data.blocks[idx].hash);
        } else {
            self.walk_past_newest_first(parent_hashes, MAX_VISITS, |b| {
                if b.stream_type == stream_type && !b.is_genesis {
                    previous = Some(b.hash);
                    return false;
                }
                true
            })?;
        }
        let Some(previous) = previous else {
            return Some(MIN_BASE_FEE_PER_GAS);
        };

        let summarize = |b: &Block| {
            let declared_gas = b
                .transactions
                .iter()
                .fold(0u64, |sum, tx| sum.saturating_add(tx.gas_limit));
            (b.header.base_fee_per_gas, declared_gas)
        };
        let (base_fee, declared_gas) = {
            let data = self.blocks_read();
            match data.block_by_hash.get(&previous) {
                Some(&idx) => summarize(&data.blocks[idx]),
                None => {
                    let db = self.database.as_ref()?;
                    summarize(&crate::storage::BlockStore::new(db).get(&previous).ok()??)
                }
            }
        };
        Some(
            crate::mining::calculate_base_fee(base_fee, declared_gas, MAX_BLOCK_GAS)
                .max(MIN_BASE_FEE_PER_GAS),
        )
    }

    /// The candidates a new block can name as parents without breaking the merge
    /// bounds (`MERGE_DEPTH`, `MERGE_SET_LIMIT`): the best by fork choice first.
    pub fn mergeable_parents(&self, candidates: &[crate::types::Hash]) -> Vec<crate::types::Hash> {
        self.with_dag(|dag| dag.mergeable_parents(candidates, MERGE_DEPTH, MERGE_SET_LIMIT))
    }

    /// Up to `max` tips of the block DAG, best first by fork choice: the parents a
    /// miner names. Costs the number of tips, not the number of blocks.
    pub fn ranked_tips(&self, max: usize) -> Vec<crate::types::Hash> {
        self.with_dag(|dag| dag.ranked_tips(max))
    }

    /// The transactions in those blocks of `parents` and their past whose state is
    /// not applied yet: what runs before a new block's own transactions when the
    /// block has these parents. `mergeable_parents` bounds how many blocks that is.
    pub fn unapplied_transactions(
        &self,
        parents: &[crate::types::Hash],
    ) -> HashSet<crate::types::Hash> {
        let data = self.blocks_read();
        let mut seen = HashSet::new();
        let mut waiting = parents.to_vec();
        let mut txs = HashSet::new();
        while let Some(hash) = waiting.pop() {
            if self.applied.contains(&hash) || !seen.insert(hash) {
                continue;
            }
            let Some(&index) = data.block_by_hash.get(&hash) else {
                continue;
            };
            let block = &data.blocks[index];
            txs.extend(block.transactions.iter().map(|tx| tx.hash));
            waiting.extend(&block.header.parent_hashes);
        }
        txs
    }

    /// Cumulative work a new block of `stream_type` and `difficulty` with these
    /// parents must commit in its header.
    ///
    /// Consensus rule (Fork 1, `consensus::order::cumulative_work`): the selected
    /// parent's work, plus the own work of every block the new block merges, plus
    /// its own. It depends only on the ancestry of the parents, so blocks that
    /// arrive after a miner built its template do not change it. Returns `None`
    /// when a parent is not known to this node.
    pub fn expected_cumulative_work(
        &self,
        parent_hashes: &[crate::types::Hash],
        stream_type: crate::types::StreamType,
        difficulty: u64,
    ) -> Option<u128> {
        self.with_dag(|dag| {
            if !parent_hashes.iter().all(|p| dag.contains(p)) {
                return None;
            }
            Some(dag.work_for(&crate::consensus::order::DagNode {
                parents: parent_hashes.to_vec(),
                stream: stream_type,
                difficulty,
                // The work rule does not read the new block's own timestamp.
                timestamp: 0,
                // Nor its rules version, which only its reward depends on.
                hash_version: 0,
            }))
        })
    }

    /// Number for a new block with these parents: the highest parent number plus one.
    /// Returns `None` when there are no parents or a parent is not available locally.
    pub fn expected_block_number(&self, parent_hashes: &[crate::types::Hash]) -> Option<u64> {
        if parent_hashes.is_empty() {
            return None;
        }
        let data = self.blocks_read();
        let mut highest = 0u64;
        for parent in parent_hashes {
            let number = match data.block_by_hash.get(parent) {
                Some(&idx) => data.blocks[idx].header.block_number,
                None => {
                    let db = self.database.as_ref()?;
                    crate::storage::BlockStore::new(db)
                        .get(parent)
                        .ok()??
                        .header
                        .block_number
                }
            };
            highest = highest.max(number);
        }
        highest.checked_add(1)
    }

    /// Median timestamp of the `MEDIAN_TIME_PAST_WINDOW` most recent blocks in the past
    /// of `parent_hashes` (design item D8). A new block's timestamp must not be earlier.
    /// Like `expected_difficulty`, it depends only on the ancestry, not on which blocks
    /// this node happened to receive last. Returns `None` when an ancestor is missing.
    pub fn median_time_past(&self, parent_hashes: &[crate::types::Hash]) -> Option<u64> {
        let mut times = Vec::with_capacity(MEDIAN_TIME_PAST_WINDOW);
        self.walk_past_newest_first(parent_hashes, MEDIAN_TIME_PAST_WINDOW, |b| {
            times.push(b.timestamp);
            times.len() < MEDIAN_TIME_PAST_WINDOW
        })?;
        if times.is_empty() {
            return None;
        }
        times.sort_unstable();
        Some(times[times.len() / 2])
    }

    /// Walk the past of `parent_hashes` newest first by (timestamp, hash), calling
    /// `visit` for each ancestor until it returns false or `max_visits` ancestors
    /// have been visited. The order depends only on the ancestry, so every node
    /// walks the same blocks. Returns `None` if an ancestor is not available locally.
    fn walk_past_newest_first(
        &self,
        parent_hashes: &[crate::types::Hash],
        max_visits: usize,
        mut visit: impl FnMut(&PastBlock) -> bool,
    ) -> Option<()> {
        use crate::types::Hash;
        use std::collections::{BinaryHeap, HashMap, HashSet};

        let data = self.blocks_read();
        let lookup = |hash: &Hash| -> Option<(PastBlock, Vec<Hash>)> {
            let from = |b: &Block| {
                (
                    PastBlock {
                        hash: *hash,
                        timestamp: b.header.timestamp,
                        stream_type: b.header.stream_type,
                        difficulty: b.header.difficulty,
                        is_genesis: b.header.block_number == 0,
                    },
                    b.header.parent_hashes.clone(),
                )
            };
            if let Some(&idx) = data.block_by_hash.get(hash) {
                return Some(from(&data.blocks[idx]));
            }
            let db = self.database.as_ref()?;
            let block = crate::storage::BlockStore::new(db).get(hash).ok()??;
            Some(from(&block))
        };

        let mut frontier: BinaryHeap<(u64, Hash)> = BinaryHeap::new();
        let mut pending: HashMap<Hash, (PastBlock, Vec<Hash>)> = HashMap::new();
        let mut seen: HashSet<Hash> = HashSet::new();
        for parent in parent_hashes {
            if seen.insert(*parent) {
                let entry = lookup(parent)?;
                frontier.push((entry.0.timestamp, *parent));
                pending.insert(*parent, entry);
            }
        }

        let mut visits = 0usize;
        while let Some((_, hash)) = frontier.pop() {
            let (block, parents) = pending.remove(&hash)?;
            if !visit(&block) {
                break;
            }
            visits += 1;
            if visits >= max_visits {
                break;
            }
            for parent in &parents {
                if seen.insert(*parent) {
                    let entry = lookup(parent)?;
                    frontier.push((entry.0.timestamp, *parent));
                    pending.insert(*parent, entry);
                }
            }
        }
        Some(())
    }
    /// Proof-of-work and stream admission for blocks received from peers.
    ///
    /// The declared difficulty must equal the consensus difficulty for the block's
    /// ancestry (`expected_difficulty`), and the hash must meet it.
    fn validate_proof_of_work(&self, block: &Block) -> Result<(), BlockValidationError> {
        if block.header.block_number == 0 {
            // Each node builds genesis locally. A peer may only send that same block.
            let ours = self.blocks_read().blocks.first().map(|b| b.hash);
            return match ours {
                Some(h) if h == block.hash => Ok(()),
                _ => Err(BlockValidationError::GenesisNotFirst),
            };
        }
        if block.header.stream_type == crate::types::StreamType::StreamC {
            // Stream C has no proof of work and no consensus-enforced admission rule.
            return Err(BlockValidationError::UnsupportedStream);
        }
        let difficulty = block.header.difficulty;
        match self.expected_difficulty(&block.header.parent_hashes, block.header.stream_type) {
            Some(expected) if expected != difficulty => {
                return Err(BlockValidationError::UnexpectedDifficulty {
                    declared: difficulty,
                    expected,
                });
            }
            Some(_) => {}
            // Never accept a block whose difficulty rule cannot be evaluated.
            None => {
                return Err(BlockValidationError::UnknownParent(
                    "ancestry not available locally; difficulty rule cannot be checked".to_string(),
                ))
            }
        }
        if !crate::pow::meets_difficulty(&block.hash, difficulty) {
            return Err(BlockValidationError::InsufficientProofOfWork { difficulty });
        }
        Ok(())
    }

    /// Validate the miner's ML-DSA-87 signature on the header, over
    /// `Block::miner_signed_message`.
    ///
    /// Mandatory for every non-genesis block. The signature must be ML-DSA-87, it must
    /// verify, and its key must hash to the `miner_key_hash` the header commits to.
    /// Other schemes are refused by name, so a scheme added for transactions is never
    /// accepted in headers by accident.
    fn validate_pq_signature(block: &Block) -> Result<(), BlockValidationError> {
        if block.header.block_number == 0 {
            return Ok(());
        }
        let pq_sig = block.header.pq_signature.as_ref().ok_or_else(|| {
            BlockValidationError::InvalidMinerSignature("block is not signed".to_string())
        })?;
        if pq_sig.account_type != crate::pqc::PqAccountType::MlDsa87 {
            return Err(BlockValidationError::InvalidMinerSignature(
                "header signatures must be ML-DSA-87".to_string(),
            ));
        }
        if BlockHeader::miner_key_hash_for(&pq_sig.public_key) != block.header.miner_key_hash {
            return Err(BlockValidationError::InvalidMinerSignature(
                "signature key does not match miner_key_hash".to_string(),
            ));
        }
        let (purpose, message) = block.miner_signed_message();
        if !crate::pqc::PqAccount::verify_signature(purpose, &message, pq_sig) {
            return Err(BlockValidationError::InvalidMinerSignature(
                "signature does not verify".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate and process all transactions in the block, then pay the coinbase.
    /// All writes go to the block overlay (D3a).
    ///
    /// A transaction that fails against the state (wrong nonce, not enough balance,
    /// an EVM error) is skipped: it changes nothing and the block stays valid
    /// (D3b-1). Which transactions apply then depends only on the state the block
    /// executes on, not on whether a sibling block reached this node first.
    /// A transaction that is invalid on its own (signature, chain ID, bounds, a time
    /// lock the block has not reached) makes the block invalid. That is checked when
    /// the block arrives (`check_block_transactions`), before it is stored.
    async fn validate_and_process_transactions(
        &mut self,
        block: &Block,
        reward: Option<u128>,
    ) -> crate::error::BlockchainResult<()> {
        let mut applied = Vec::with_capacity(block.transactions.len());
        for (index, tx) in block.transactions.iter().enumerate() {
            if let Some(charge) = self
                .execute_transaction_in_block(tx, block)
                .await
                .map_err(|e| Self::transaction_failed(index, tx, e))?
            {
                applied.push(charge);
            }
        }

        self.credit_coinbase(block, &applied, reward);

        Ok(())
    }

    /// Checks on a block's transactions that depend on the block alone, run when it
    /// arrives (D3b-3). The block may execute later, or more than once if the best
    /// tip changes branch, so whatever makes it invalid is found here, before it is
    /// stored: a transaction's signature, chain ID and bounds, a time lock the block
    /// has not reached, and multisig transactions, which this network does not
    /// accept in blocks. A failure is reported as `TransactionFailed`.
    fn check_block_transactions(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        use rayon::prelude::*;
        let chain_id = self.chain_id;
        let evm_enabled = self.evm_enabled;
        let allow_classical = self.allow_classical_signatures;
        let number = block.header.block_number;
        let timestamp = block.header.timestamp;
        let base_fee = block.header.base_fee_per_gas;
        let fork5 = self.forks.is_fork5(number);
        let fork6 = self.forks.is_fork6(number);
        // SEC-01: bound the block's work before verifying or running anything.
        let declared_gas = block
            .transactions
            .iter()
            .fold(0u64, |sum, tx| sum.saturating_add(tx.gas_limit));
        if declared_gas > MAX_BLOCK_GAS {
            return Err(crate::error::BlockchainError::InvalidBlock(format!(
                "transactions declare {} gas, more than the block limit of {}",
                declared_gas, MAX_BLOCK_GAS
            )));
        }
        // Signature checks run on the rayon pool.
        block
            .transactions
            .par_iter()
            .enumerate()
            .try_for_each(|(index, tx)| {
                let checked = if tx.multisig_signatures.is_some() {
                    Err(crate::error::BlockchainError::InvalidTransaction(
                        "Multisig transactions are not accepted in blocks".to_string(),
                    ))
                } else if fork5 && tx.has_unused_signature_fields() {
                    Err(crate::error::BlockchainError::InvalidTransaction(
                        UNUSED_SIGNATURE_FIELDS.to_string(),
                    ))
                } else if fork5 && tx.gas_limit < NATIVE_TRANSFER_GAS {
                    Err(crate::error::BlockchainError::InvalidTransaction(
                        gas_below_floor(tx.gas_limit),
                    ))
                } else if fork6 && tx.gas_limit < data_and_signature_gas(tx) {
                    // TX-15: the gas a block declares, which sets the next base fee,
                    // follows the bytes it carries.
                    Err(crate::error::BlockchainError::InvalidTransaction(
                        gas_below_data_and_signature(tx.gas_limit, data_and_signature_gas(tx)),
                    ))
                } else if !tx.is_ready_to_execute(number, timestamp) {
                    Err(crate::error::BlockchainError::InvalidTransaction(format!(
                        "Time-locked transaction not ready: execute_at_block={:?}, execute_at_timestamp={:?}, block={}, timestamp={}",
                        tx.execute_at_block, tx.execute_at_timestamp, number, timestamp
                    )))
                } else if number > 0 && !covers_base_fee(tx, base_fee) {
                    // SEC-01: declared gas is paid for at the block's base fee.
                    Err(crate::error::BlockchainError::InvalidTransaction(format!(
                        "fee {} does not cover base fee {} times gas limit {}, or max fee per gas {:?} is below the base fee",
                        tx.fee, base_fee, tx.gas_limit, tx.max_fee_per_gas
                    )))
                } else {
                    Self::verify_tx_stateless(tx, chain_id, evm_enabled, number, allow_classical)
                };
                checked.map_err(|e| Self::transaction_failed(index, tx, e))
            })
    }

    /// Name the transaction that made a block invalid, so a miner can drop it.
    fn transaction_failed(
        index: usize,
        tx: &Transaction,
        reason: crate::error::BlockchainError,
    ) -> crate::error::BlockchainError {
        crate::error::BlockchainError::TransactionFailed {
            index,
            tx_hash: tx.hash,
            reason: Box::new(reason),
        }
    }

    /// Validate one transaction of `block` against the state left by the ones before
    /// it, then execute it into the block overlay. Returns what it paid, or `None`
    /// if it was skipped.
    async fn execute_transaction_in_block(
        &mut self,
        tx: &Transaction,
        block: &Block,
    ) -> crate::error::BlockchainResult<Option<FeeCharge>> {
        let current_block = block.header.block_number;
        let current_timestamp = block.header.timestamp;

        if !tx.is_ready_to_execute(current_block, current_timestamp) {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                format!(
                    "Time-locked transaction not ready: execute_at_block={:?}, execute_at_timestamp={:?}, current_block={}, current_timestamp={}",
                    tx.execute_at_block, tx.execute_at_timestamp, current_block, current_timestamp
                )
            ));
        }

        // Multisig txs: full validation (stateless + stateful), any failure fatal. Blocks carrying them are refused on arrival, so only direct callers
        // reach this.
        // Regular txs: stateful-only, the stateless checks ran when the block arrived.
        // They run in a layer of their own and are skipped if they fail.
        let is_special = tx.multisig_signatures.is_some();

        let charge = if is_special {
            self.validate_transaction(tx, current_block, current_timestamp)
                .await?;
            self.process_transaction(tx, block).await?
        } else {
            self.with_block_overlay(|o| o.begin_tx());
            match self.apply_regular_transaction(tx, block).await {
                Ok(charge) => {
                    self.with_block_overlay(|o| o.apply_tx());
                    charge
                }
                Err(reason) => {
                    self.with_block_overlay(|o| o.discard_tx());
                    debug!(
                        tx = %tx.hash,
                        block = %block.hash,
                        %reason,
                        "Transaction skipped: it does not apply to the state"
                    );
                    return Ok(None);
                }
            }
        };

        Ok(Some(charge))
    }

    /// Check a regular transaction against the current state and execute it. Its
    /// writes go to the open transaction layer.
    async fn apply_regular_transaction(
        &mut self,
        tx: &Transaction,
        block: &Block,
    ) -> crate::error::BlockchainResult<FeeCharge> {
        self.validate_tx_stateful_only(tx).await?;
        self.process_transaction(tx, block).await
    }

    /// Pay the block reward and the coinbase share of fees to `header.coinbase`, and
    /// count the rest of the fees as burned (D2). Every node does this while executing
    /// the block, so balances agree across nodes. Genesis pays nothing.
    /// Only `applied` transactions count, each by what it was charged: a skipped one
    /// paid no fee.
    ///
    /// A red block (Fork 3, `reward` is `None`) mints nothing: no reward, and its coinbase
    /// share of fees is burned with the rest. Its transactions still apply. Paying
    /// the merging block instead, as Kaspa does, would pay miners to collect red
    /// blocks, which is the emission path the k-cluster rule closes.
    fn credit_coinbase(&self, block: &Block, applied: &[FeeCharge], reward: Option<u128>) {
        let header = &block.header;
        if header.block_number == 0 {
            return;
        }
        let (mut coinbase_fees, mut burned) = (0u128, 0u128);
        for charge in applied {
            let (share, burn) = crate::mining::split_transaction_fee(
                charge.charged,
                header.base_fee_per_gas,
                charge.gas_used,
            );
            coinbase_fees = coinbase_fees.saturating_add(share);
            burned = burned.saturating_add(burn);
        }
        if reward.is_none() {
            burned = burned.saturating_add(coinbase_fees);
            coinbase_fees = 0;
        }
        let payout = reward.unwrap_or(0).saturating_add(coinbase_fees);
        if payout > 0 {
            let balance = self.get_balance(header.coinbase);
            self.with_overlay(|o| {
                o.balances
                    .insert(header.coinbase, balance.saturating_add(payout))
            });
        }
        if burned > 0 {
            self.with_overlay(|o| o.burned_fees = o.burned_fees.saturating_add(burned));
        }
    }

    /// Stateless checks for a regular (non-multisig) transaction.
    /// All checks here are pure functions of the tx fields — no blockchain state needed.
    /// Called in parallel by validate_and_process_transactions before the write lock.
    fn verify_tx_stateless(
        tx: &Transaction,
        chain_id: u64,
        evm_enabled: bool,
        current_block: u64,
        allow_classical: bool,
    ) -> crate::error::BlockchainResult<()> {
        // Checked before any signature math: the ECDSA path divides by gas_limit.
        if tx.gas_limit == 0 {
            return Err(crate::error::BlockchainError::Validation(
                "Gas limit cannot be zero".to_string(),
            ));
        }

        // Also before the signature math: a transaction that cannot pay for its own
        // signature check is refused without running it.
        let surcharge = signature_surcharge(tx);
        if surcharge > 0 && tx.gas_limit < NATIVE_TRANSFER_GAS + surcharge {
            return Err(crate::error::BlockchainError::Validation(format!(
                "Gas limit {} too low: this signature scheme needs at least {} gas",
                tx.gas_limit,
                NATIVE_TRANSFER_GAS + surcharge
            )));
        }

        if tx.fee == 0 && !tx.from.iter().all(|&b| b == 0) {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "transaction fee must be greater than zero".to_string(),
            ));
        }

        if tx.data.len() > MAX_TX_DATA_SIZE {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "transaction data size {} exceeds maximum {}",
                tx.data.len(),
                MAX_TX_DATA_SIZE
            )));
        }

        if tx.value > MAX_TX_VALUE {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "transaction value exceeds maximum allowed".to_string(),
            ));
        }

        if tx.value.checked_add(tx.fee).is_none() {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "transaction value + fee overflows".to_string(),
            ));
        }

        if tx.gas_limit > MAX_GAS_LIMIT {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "gas_limit {} exceeds maximum {}",
                tx.gas_limit, MAX_GAS_LIMIT
            )));
        }

        // Every signed transaction must commit to this chain's ID, otherwise a signature
        // made for one IronDAG network replays on another.
        match tx.chain_id {
            Some(tx_chain_id) if tx_chain_id != chain_id => {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Invalid chain ID: expected {}, got {}",
                    chain_id, tx_chain_id
                )));
            }
            None if !tx.from.is_zero() => {
                return Err(crate::error::BlockchainError::InvalidTransaction(
                    "Transaction must include a chain ID".to_string(),
                ));
            }
            _ => {}
        }

        let calculated_hash = tx.calculate_hash();
        if tx.hash != calculated_hash {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Invalid transaction hash".to_string(),
            ));
        }

        if evm_enabled && !tx.data.is_empty() && tx.gas_limit < 21_000 {
            return Err(crate::error::BlockchainError::Validation(
                "Gas limit too low for contract interaction".to_string(),
            ));
        }

        // Last, because it costs the most.
        if !tx
            .verify_signature_for_consensus(current_block, allow_classical)
            .unwrap_or(false)
        {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                if tx.pq_signature.is_none() && !allow_classical {
                    "Only post-quantum (ML-DSA, SLH-DSA or SQIsign) signatures are accepted"
                        .to_string()
                } else {
                    "Invalid transaction signature".to_string()
                },
            ));
        }

        Ok(())
    }

    /// Stateful-only validation for regular transactions.
    /// Assumes stateless checks (sig, hash, fee, bounds) were already done by verify_tx_stateless.
    async fn validate_tx_stateful_only(
        &self,
        tx: &Transaction,
    ) -> crate::error::BlockchainResult<()> {
        let current_nonce = self.get_nonce(tx.from);

        if tx.nonce != current_nonce {
            if tx.nonce > current_nonce.saturating_add(MAX_NONCE_GAP) {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Nonce gap too large: tx nonce {} but account nonce is {}. Max gap is {}.",
                    tx.nonce, current_nonce, MAX_NONCE_GAP
                )));
            }
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "Invalid nonce: expected {}, got {}",
                current_nonce, tx.nonce
            )));
        }

        let sender_balance = self.get_balance(tx.from);
        if sender_balance < tx.value {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "Insufficient balance: have {}, need {} (value)",
                sender_balance, tx.value
            )));
        }

        let total_required = tx.value.saturating_add(tx.fee);
        if sender_balance < total_required {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "Insufficient balance: have {}, need {} (value: {} + fee: {})",
                sender_balance, total_required, tx.value, tx.fee
            )));
        }

        Ok(())
    }

    /// Validate a single transaction
    async fn validate_transaction(
        &self,
        tx: &Transaction,
        _current_block: u64,
        _current_timestamp: u64,
    ) -> crate::error::BlockchainResult<()> {
        if tx.multisig_signatures.is_some() {
            return Err(multisig_unsupported());
        }
        if tx.gas_limit == 0
            || !tx
                .verify_signature_for_consensus(_current_block, self.allow_classical_signatures)
                .unwrap_or(false)
        {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Invalid transaction signature".to_string(),
            ));
        }

        // Reject zero-fee transactions (prevent block space abuse)
        // Allow zero-fee only from zero address (system/genesis transactions)
        if tx.fee == 0 && !tx.from.iter().all(|&b| b == 0) {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "transaction fee must be greater than zero".to_string(),
            ));
        }

        // Check transaction data size (DoS protection)
        if tx.data.len() > MAX_TX_DATA_SIZE {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "transaction data size {} exceeds maximum {}",
                tx.data.len(),
                MAX_TX_DATA_SIZE
            )));
        }

        // Maximum value sanity check to prevent overflow in balance arithmetic
        if tx.value > MAX_TX_VALUE {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "transaction value exceeds maximum allowed".to_string(),
            ));
        }

        // Fee + value overflow check
        if tx.value.checked_add(tx.fee).is_none() {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "transaction value + fee overflows".to_string(),
            ));
        }

        // Gas limit reasonableness check
        if tx.gas_limit > MAX_GAS_LIMIT {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "gas_limit {} exceeds maximum {}",
                tx.gas_limit, MAX_GAS_LIMIT
            )));
        }

        // Verify chain_id for EIP-155 replay protection
        // If chain_id is set, it must match our expected chain ID
        if let Some(tx_chain_id) = tx.chain_id {
            if tx_chain_id != self.chain_id {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Invalid chain ID: expected {}, got {}",
                    self.chain_id, tx_chain_id
                )));
            }
        }

        // Check transaction hash
        let calculated_hash = tx.calculate_hash();
        if tx.hash != calculated_hash {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Invalid transaction hash".to_string(),
            ));
        }

        // Check nonce (must be exactly equal to current nonce for strict sequential ordering)
        let current_nonce = self.get_nonce(tx.from);

        if tx.nonce != current_nonce {
            // Reject nonces too far in the future (nonce gap protection for mempool)
            if tx.nonce > current_nonce.saturating_add(MAX_NONCE_GAP) {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Nonce gap too large: tx nonce {} but account nonce is {}. Max gap is {}.",
                    tx.nonce, current_nonce, MAX_NONCE_GAP
                )));
            }
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "Invalid nonce: expected {}, got {}",
                current_nonce, tx.nonce
            )));
        }

        // The sender pays the value and the fee.
        let sender_balance = self.get_balance(tx.from);
        let sender_required = tx.value; // Sender always pays the value

        if sender_balance < sender_required {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "Insufficient balance: have {}, need {} (value)",
                sender_balance, sender_required
            )));
        }

        let total_required = tx.value.saturating_add(tx.fee);
        if sender_balance < total_required {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "Insufficient balance: have {}, need {} (value: {} + fee: {})",
                sender_balance, total_required, tx.value, tx.fee
            )));
        }

        // Validate gas limit (must be reasonable)
        if tx.gas_limit == 0 {
            return Err(crate::error::BlockchainError::Validation(
                "Gas limit cannot be zero".to_string(),
            ));
        }

        // For EVM transactions, validate data
        if self.evm_enabled && !tx.data.is_empty() {
            if tx.gas_limit < 21_000 {
                return Err(crate::error::BlockchainError::Validation(
                    "Gas limit too low for contract interaction".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Process a transaction of `block` and write its effects to the block overlay.
    /// The payer is charged gas used times the effective gas price, not `tx.fee`
    /// (roadmap 1.7); the charge is returned for the coinbase credit.
    async fn process_transaction(
        &mut self,
        tx: &Transaction,
        block: &Block,
    ) -> crate::error::BlockchainResult<FeeCharge> {
        // Replay protection is the nonce: a transaction applies only at its sender's
        // current nonce, which then advances, and its hash commits to the chain ID.

        // Handle EVM transactions (deployments + calls), and from Fork 6 on value
        // sent to a contract without data (EVM-6).
        if self.evm_enabled
            && (!tx.data.is_empty() || self.transfer_runs_code(tx.to, block.header.block_number))
        {
            if let Some(ref executor) = self.evm_executor {
                debug!("EVM data detected - executing transaction");
                // The EVM reads and writes state through the block overlay, so it sees
                // what earlier transactions in this block did (D3a).
                let env = self.evm_block_env(&block.header);
                // The EVM runs on what the gas limit leaves after the signature check;
                // validation made sure that is at least 21,000.
                let surcharge = signature_surcharge(tx);
                let price = crate::mining::effective_gas_price(tx, block.header.base_fee_per_gas);
                let fork5 = self.forks.is_fork5(block.header.block_number);
                let evm_tx = if surcharge > 0 {
                    let gas_limit = tx.gas_limit.saturating_sub(surcharge);
                    // GASPRICE is worked out from the fee and the gas limit. With the
                    // whole fee over the reduced limit it came out above the price the
                    // sender pays; from Fork 5 on it is that price (EVM-8).
                    let fee = if fork5 {
                        price.saturating_mul(u128::from(gas_limit))
                    } else {
                        tx.fee
                    };
                    std::borrow::Cow::Owned(Transaction {
                        gas_limit,
                        fee,
                        ..tx.clone()
                    })
                } else {
                    std::borrow::Cow::Borrowed(tx)
                };
                let result = executor
                    .execute_in_block(&evm_tx, &env, &BlockView(&*self), fork5)
                    .map_err(|e| {
                        debug!("EVM execution error: {}", e);
                        crate::error::BlockchainError::Evm(format!("EVM execution error: {}", e))
                    })?;
                debug!(
                    "EVM execution completed: success={}, gas used={}",
                    result.success, result.gas_used
                );

                // The sender pays for the gas used, after refunds, plus the signature
                // surcharge, whether the call succeeded or failed. The rest of `tx.fee`
                // is never taken.
                let gas_used = result.gas_used.saturating_add(surcharge);
                let charge = FeeCharge {
                    charged: price.saturating_mul(u128::from(gas_used)),
                    gas_used,
                };
                let sender_balance = self.get_balance(tx.from);
                if sender_balance < charge.charged {
                    return Err(crate::error::BlockchainError::InvalidTransaction(
                        "Insufficient balance for transaction fee after EVM execution".to_string(),
                    ));
                }
                if charge.charged > 0 {
                    self.with_overlay(|o| {
                        o.balances.insert(tx.from, sender_balance - charge.charged)
                    });
                }

                // A successful call had its value transfer, nonce increment and storage
                // writes applied by the EVM. A failed one (revert, out of gas) applied
                // nothing: only the sender's nonce advances.
                if !result.success {
                    let new_nonce = self.get_nonce(tx.from).saturating_add(1);
                    self.with_overlay(|o| o.nonces.insert(tx.from, new_nonce));
                }

                // For contract deployments (tx.to is zero), output is the deployed address.
                let contract_address =
                    if result.success && tx.to.is_zero() && result.output.len() >= 20 {
                        let mut addr = [0u8; 20];
                        addr.copy_from_slice(&result.output[result.output.len() - 20..]);
                        Some(addr)
                    } else {
                        None
                    };
                let receipt = TxReceipt {
                    success: result.success,
                    gas_used,
                    effective_gas_price: price,
                    logs: result.logs,
                    contract_address,
                };
                self.with_overlay(|o| o.receipts.push((tx.hash, receipt)));

                // Note: tx hash recording and spent output tracking happen at block level
                return Ok(charge);
            }
            debug!("EVM executor is None!");
        }

        // Native transfer. The sender pays the value and 21,000 gas plus the signature surcharge (or the whole gas limit,
        // if lower; validation keeps a surcharged one from being lower) at the
        // effective gas price.
        let new_nonce = self.get_nonce(tx.from).saturating_add(1);
        let price = crate::mining::effective_gas_price(tx, block.header.base_fee_per_gas);
        let gas_used = NATIVE_TRANSFER_GAS
            .saturating_add(signature_surcharge(tx))
            .min(tx.gas_limit);
        let charge = FeeCharge {
            charged: price.saturating_mul(u128::from(gas_used)),
            gas_used,
        };

        let from_balance = self.get_balance(tx.from);
        if from_balance < tx.value {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Insufficient balance for transaction value".to_string(),
            ));
        }
        let mut new_from_balance = from_balance - tx.value;
        if new_from_balance < charge.charged {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Insufficient balance for transaction fee".to_string(),
            ));
        }
        new_from_balance -= charge.charged;
        self.with_overlay(|o| o.balances.insert(tx.from, new_from_balance));

        if tx.to != Address([0u8; 20]) {
            let new_to_balance = self.get_balance(tx.to) + tx.value;
            self.with_overlay(|o| o.balances.insert(tx.to, new_to_balance));
        }

        // Update nonce (transaction was already validated to have correct nonce)
        self.with_overlay(|o| o.nonces.insert(tx.from, new_nonce));

        // Receipt for native transfer (no logs)
        let receipt = TxReceipt {
            success: true,
            gas_used,
            effective_gas_price: price,
            logs: vec![],
            contract_address: None,
        };
        self.with_overlay(|o| o.receipts.push((tx.hash, receipt)));

        Ok(charge)
    }

    /// The block context the EVM sees while executing `header`'s transactions
    /// (roadmap 1.7). BLOCKHASH answers from the selected-parent chain, which is
    /// found from the header's parents, so a miner building the block gets the same
    /// answers as every node that executes it later. Each step back lowers the
    /// number by at least one, so `BLOCKHASH_WINDOW` steps cover the window.
    /// PREVRANDAO is derived from the selected parent's hash.
    fn evm_block_env(&self, header: &BlockHeader) -> crate::evm::BlockEnv {
        let window = crate::evm::BLOCKHASH_WINDOW as usize;
        let chain: Vec<crate::types::Hash> = self.with_dag(|dag| {
            let mut chain = Vec::with_capacity(window);
            let mut cursor = dag.best_parent(&header.parent_hashes);
            while let Some(hash) = cursor {
                if chain.len() == window {
                    break;
                }
                chain.push(hash);
                cursor = dag.selected_parent(&hash);
            }
            chain
        });
        let block_hashes: Vec<(u64, [u8; 32])> = chain
            .iter()
            .filter_map(|hash| Some((self.block_number_of(hash)?, hash.0)))
            .collect();
        // BlockEnv::block_hash binary-searches on newest first.
        debug_assert!(block_hashes.windows(2).all(|w| w[0].0 > w[1].0));
        crate::evm::BlockEnv {
            number: header.block_number,
            timestamp: header.timestamp,
            coinbase: header.coinbase,
            base_fee_per_gas: header.base_fee_per_gas,
            prevrandao: chain.first().map_or([0u8; 32], crate::evm::prevrandao_for),
            block_hashes: std::sync::Arc::new(block_hashes),
        }
    }

    /// The block context the newest block executed with, for calls that simulate
    /// against the current state (eth_call, eth_estimateGas). `None` before genesis.
    pub fn latest_evm_block_env(&self) -> Option<crate::evm::BlockEnv> {
        self.get_latest_block()
            .map(|block| self.evm_block_env(&block.header))
    }

    /// Number of a stored block, from memory or the block store.
    fn block_number_of(&self, hash: &crate::types::Hash) -> Option<u64> {
        {
            let data = self.blocks_read();
            if let Some(&idx) = data.block_by_hash.get(hash) {
                return Some(data.blocks[idx].header.block_number);
            }
        }
        let db = self.database.as_ref()?;
        Some(
            crate::storage::BlockStore::new(db)
                .get(hash)
                .ok()??
                .header
                .block_number,
        )
    }

    /// Get the latest block number (lock-free via atomic cache)
    pub fn latest_block_number(&self) -> u64 {
        self.cached_latest_block_number.load(Ordering::Acquire)
    }

    /// Get the chain ID for EIP-155 replay protection
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Whether ECDSA/Ed25519 transaction signatures are accepted. Always false in a
    /// node build: only test builds can turn it on.
    pub fn allow_classical_signatures(&self) -> bool {
        self.allow_classical_signatures
    }

    /// Accept ECDSA/Ed25519 signatures, for tests that sign with them. Those schemes
    /// are not quantum resistant, so node builds do not have this switch: it exists
    /// only under `cfg(test)` and the `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_allow_classical_signatures(&mut self, allow: bool) {
        self.allow_classical_signatures = allow;
    }

    /// Stateless admission check for a transaction entering the mempool from RPC or gossip.
    /// Rejects anything a block containing it would be rejected for, before it is relayed
    /// or offered to miners.
    pub fn precheck_transaction(&self, tx: &Transaction) -> crate::error::BlockchainResult<()> {
        Self::precheck_with(self.admission_rules(), tx)
    }

    /// What `precheck_with` needs from the chain, copied out so the check can run
    /// after the chain lock is released.
    pub fn admission_rules(&self) -> AdmissionRules {
        AdmissionRules {
            chain_id: self.chain_id,
            evm_enabled: self.evm_enabled,
            allow_classical_signatures: self.allow_classical_signatures,
        }
    }

    /// `precheck_transaction` without the chain: the signature check runs here.
    pub fn precheck_with(
        rules: AdmissionRules,
        tx: &Transaction,
    ) -> crate::error::BlockchainResult<()> {
        if tx.multisig_signatures.is_some() {
            return Err(multisig_unsupported());
        }
        // Whoever passes a transaction on could pad these with megabytes at no cost.
        // A block rule only from Fork 5 on (TX-13). `PoolRejected`, because a peer on
        // an older version passes such a copy on in good faith.
        if tx.has_unused_signature_fields() {
            return Err(crate::error::BlockchainError::PoolRejected(
                UNUSED_SIGNATURE_FIELDS.to_string(),
            ));
        }
        // Likewise a block rule only from Fork 5 on (TX-14). Zero gas is refused
        // below, as it always was.
        if tx.gas_limit > 0 && tx.gas_limit < NATIVE_TRANSFER_GAS {
            return Err(crate::error::BlockchainError::PoolRejected(
                gas_below_floor(tx.gas_limit),
            ));
        }
        // Height 1: a mempool transaction is never a genesis system transaction.
        Self::verify_tx_stateless(
            tx,
            rules.chain_id,
            rules.evm_enabled,
            1,
            rules.allow_classical_signatures,
        )
    }

    /// Clone of the lock-free accounts map for direct RPC balance/nonce queries.
    /// Callers MUST NOT use this to make decisions that affect consensus — for
    /// authoritative state during block validation use `get_balance` / `get_nonce`
    /// with the write lock already held.
    pub fn accounts_arc(&self) -> Arc<DashMap<Address, AccountState>> {
        Arc::clone(&self.accounts)
    }

    /// Set the chain ID for EIP-155 replay protection
    pub fn set_chain_id(&mut self, chain_id: u64) {
        self.chain_id = chain_id;
    }

    /// Which rules apply to a block, by its number.
    /// Whether the next block, and so a call simulated on top of the latest one
    /// (eth_call, gas estimates), is under Fork 5 rules.
    pub fn next_block_is_fork5(&self) -> bool {
        self.forks
            .is_fork5(self.latest_block_number().saturating_add(1))
    }

    /// Whether a transaction without data to `to` runs the EVM in a block with this
    /// number: from Fork 6 on, when `to` has code (EVM-6). Before it, and for an
    /// address without code, it is a native transfer. Reads code written earlier in
    /// the block being applied, if any.
    pub fn transfer_runs_code(&self, to: Address, block_number: u64) -> bool {
        if !self.forks.is_fork6(block_number) || to.is_zero() {
            return false;
        }
        let Some(executor) = self.evm_executor.as_ref() else {
            return false;
        };
        self.overlay_read(|o| o.code.get(&to).cloned())
            .or_else(|| executor.get_contract_code(to))
            .is_some_and(|code| !code.is_empty())
    }

    pub fn forks(&self) -> crate::consensus::forks::ForkSchedule {
        self.forks
    }

    /// Set the fork schedule. Call before any block arrives.
    pub fn set_forks(&mut self, forks: crate::consensus::forks::ForkSchedule) {
        self.forks = forks;
    }

    /// Flush the database to disk (for graceful shutdown)
    /// Returns Ok(()) if flush succeeded or if no database is configured
    pub fn flush_database(&self) -> crate::error::BlockchainResult<()> {
        if let Some(db) = &self.database {
            info!("Flushing blockchain database to disk...");
            db.flush()?;
            info!("Database flush complete");
        }
        Ok(())
    }

    /// Get direct access to the atomic cached block number (for lock-free RPC access)
    pub fn get_cached_block_number_arc(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.cached_latest_block_number)
    }

    /// The block at `idx` in full. A slim copy (an old block held without its
    /// signature bytes, `SLIM_DEPTH`) is never handed out: the full block is read
    /// from the block store instead. `None`, with a warning, if the store cannot
    /// give it.
    fn full_block(&self, data: &BlocksData, idx: usize) -> Option<Block> {
        let block = &data.blocks[idx];
        if !data.slim[idx] {
            return Some(block.clone());
        }
        let stored = match &self.database {
            Some(db) => crate::storage::BlockStore::new(db).get(&block.hash),
            None => Ok(None),
        };
        match stored {
            Ok(Some(full)) => Some(full),
            Ok(None) => {
                warn!(
                    block = %block.hash,
                    "A block held slim in memory is missing from the block store"
                );
                None
            }
            Err(e) => {
                warn!(
                    block = %block.hash,
                    error = %e,
                    "Could not read a block held slim in memory from the block store"
                );
                None
            }
        }
    }

    /// Get block by hash — O(1) via index.
    ///
    /// An old block is read from the block store (`full_block`). To test that a
    /// block is known, `has_block_hash` is cheaper.
    pub fn get_block_by_hash(&self, hash: &crate::types::Hash) -> Option<Block> {
        let blocks_data = self.blocks_read();
        if let Some(&idx) = blocks_data.block_by_hash.get(hash) {
            return self.full_block(&blocks_data, idx);
        }
        drop(blocks_data);

        if let Some(db) = &self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);
            if let Ok(Some(block)) = block_store.get(hash) {
                return Some(block);
            }
        }

        None
    }

    /// The latest block: the tip the state is applied to (D3b-4), not the last
    /// block stored, which may sit on a losing branch.
    pub fn get_latest_block(&self) -> Option<Block> {
        match self.applied.last() {
            Some(tip) => self.get_block_by_hash(&tip),
            None => {
                let data = self.blocks_read();
                let last = data.blocks.len().checked_sub(1)?;
                self.full_block(&data, last)
            }
        }
    }

    /// Hash of the genesis block: the number-0 block with no parents. Other
    /// blocks can share a number in the DAG, so `get_block_by_number(0)` may not
    /// return it.
    pub fn genesis_hash(&self) -> Option<crate::types::Hash> {
        let data = self.blocks_read();
        data.by_number
            .range((0, 0)..(1, 0))
            .map(|&(_, idx)| &data.blocks[idx])
            .find(|block| block.header.parent_hashes.is_empty())
            .map(|block| block.hash)
    }

    /// The block with this number. Several blocks can share a number in the DAG:
    /// this is the first of them in the applied order, else the one with the
    /// lowest hash, so nodes holding the same blocks give the same answer whatever
    /// order the blocks arrived in.
    pub fn get_block_by_number(&self, number: u64) -> Option<Block> {
        let blocks_data = self.blocks_read();
        let idx = blocks_data
            .by_number
            .range((number, 0)..=(number, usize::MAX))
            .map(|&(_, idx)| idx)
            .min_by_key(|&idx| {
                let hash = blocks_data.blocks[idx].hash;
                (self.applied.position(&hash).unwrap_or(usize::MAX), hash)
            })?;
        self.full_block(&blocks_data, idx)
    }

    /// Every block with this number whose state is applied, in the applied order.
    pub fn applied_blocks_at(&self, number: u64) -> Vec<crate::types::Hash> {
        let data = self.blocks_read();
        let mut blocks: Vec<_> = data
            .by_number
            .range((number, 0)..=(number, usize::MAX))
            .filter_map(|&(_, idx)| {
                let hash = data.blocks[idx].hash;
                Some((self.applied.position(&hash)?, hash))
            })
            .collect();
        blocks.sort_unstable();
        blocks.into_iter().map(|(_, hash)| hash).collect()
    }

    /// The logs of the transactions that applied in this block, in order. A
    /// transaction the block skipped has its receipt from another block, so its
    /// logs are listed there.
    pub fn block_logs(&self, block_hash: &crate::types::Hash) -> Vec<BlockLog> {
        let data = self.blocks_read();
        let mut logs = Vec::new();
        let Some(&block_idx) = data.block_by_hash.get(block_hash) else {
            return logs;
        };
        for (tx_index, tx) in data.blocks[block_idx].transactions.iter().enumerate() {
            if data.tx_by_hash.get(&tx.hash) != Some(&(block_idx, tx_index)) {
                continue;
            }
            let Some(receipt) = self.get_tx_receipt(&tx.hash) else {
                continue;
            };
            for log in receipt.logs {
                logs.push(BlockLog {
                    tx_hash: tx.hash,
                    tx_index,
                    log_index: logs.len(),
                    log,
                });
            }
        }
        logs
    }

    /// Get all blocks (safe to call from both async and sync contexts).
    ///
    /// Every block is returned in full, so on a long chain this reads all the old
    /// blocks from the block store and holds them at once. Only tests call it.
    pub fn get_blocks(&self) -> Vec<Block> {
        let blocks_data = self.blocks_read();
        (0..blocks_data.blocks.len())
            .filter_map(|idx| self.full_block(&blocks_data, idx))
            .collect()
    }

    /// Get block count without cloning (efficient for hot paths)
    pub fn get_block_count(&self) -> usize {
        let blocks_data = self.blocks_read();
        blocks_data.blocks.len()
    }

    /// Check if a block hash exists in the hot-block set (O(1), no clone)
    pub fn has_block_hash(&self, hash: &crate::types::Hash) -> bool {
        self.blocks_read().block_hashes.contains(hash)
    }

    /// Signal that blockchain has finished loading from storage and is ready for sync/mining
    /// Must be called after load_from_storage() completes
    pub fn set_ready(&self) {
        self.blockchain_ready.store(true, Ordering::Release);
    }

    /// Check if blockchain is ready for sync/mining operations
    /// Returns false during initial load_from_storage()
    pub fn is_ready(&self) -> bool {
        self.blockchain_ready.load(Ordering::Acquire)
    }

    /// Get max block number using the atomic cache (true maximum, O(1), no lock).
    /// blocks.last() was NOT used here because GhostDAG commits can arrive out of order,
    /// making the last-pushed block an unreliable height indicator.
    pub fn get_max_block_number(&self) -> u64 {
        self.cached_latest_block_number.load(Ordering::Acquire)
    }

    /// Execute a closure with a reference to the blocks slice (efficient for filtering/iterating)
    /// The read lock is held only for the duration of the closure
    ///
    /// The slice lends the chain's in-memory copies, and the old ones are slim
    /// (`Block::is_slim`): their `pq_signature` signature and public key bytes are
    /// empty. Read hashes, header fields and the other transaction fields only.
    /// Never hash, verify, size, store or send a block from this slice, or copy
    /// one out; get it with `get_block_by_hash` for that.
    pub fn with_blocks<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&[Block]) -> R,
    {
        let blocks_data = self.blocks_read();
        f(&blocks_data.blocks)
    }

    /// Get the last `n` blocks (clones only the tail — never the full chain).
    pub fn get_blocks_tail(&self, n: usize) -> Vec<Block> {
        let blocks_data = self.blocks_read();
        let len = blocks_data.blocks.len();
        let start = len.saturating_sub(n);
        (start..len)
            .filter_map(|idx| self.full_block(&blocks_data, idx))
            .collect()
    }

    /// The newest `limit` transactions from or to `address`, newest first, over the
    /// whole chain. Each is listed once, under the block it applied in. Transactions
    /// that did not apply are left out.
    pub fn address_transactions(&self, address: &Address, limit: usize) -> Vec<AddressTransaction> {
        let data = self.blocks_read();
        let entries = data.txs_by_address.get(address).into_iter().flatten();
        entries
            .rev()
            .take(limit)
            .map(|&(block_idx, tx_idx)| {
                let block = &data.blocks[block_idx];
                let tx = &block.transactions[tx_idx];
                AddressTransaction {
                    hash: tx.hash,
                    from: tx.from,
                    to: tx.to,
                    value: tx.value,
                    fee: tx.fee,
                    nonce: tx.nonce,
                    block_number: block.header.block_number,
                    block_hash: block.hash,
                    timestamp: block.header.timestamp,
                }
            })
            .collect()
    }

    /// Whether the transaction applied in this block. A transaction a block skipped
    /// is not indexed under it (D3b-1).
    pub fn transaction_applied_in(
        &self,
        tx_hash: &crate::types::Hash,
        block_hash: &crate::types::Hash,
    ) -> bool {
        let blocks_data = self.blocks_read();
        blocks_data
            .tx_by_hash
            .get(tx_hash)
            .is_some_and(|&(block_idx, _)| blocks_data.blocks[block_idx].hash == *block_hash)
    }

    /// Get transaction by hash — O(1) via index.
    /// Returns (block, transaction, tx_index_in_block).
    pub fn get_transaction_by_hash(
        &self,
        hash: &crate::types::Hash,
    ) -> Option<(Block, Transaction, usize)> {
        let blocks_data = self.blocks_read();
        let &(block_idx, tx_idx) = blocks_data.tx_by_hash.get(hash)?;
        let block = self.full_block(&blocks_data, block_idx)?;
        let tx = block.transactions.get(tx_idx)?.clone();
        Some((block, tx, tx_idx))
    }

    /// Check if persistent storage has any blocks
    ///
    /// This is used during genesis creation to prevent recreating genesis
    /// when in-memory blocks are empty but the database still has data.
    /// Returns true if storage exists and contains at least one block. A read
    /// error is returned, not taken as an empty store.
    pub fn has_blocks_in_storage(&self) -> crate::error::BlockchainResult<bool> {
        match &self.database {
            Some(db) => crate::storage::BlockStore::new(db).has_any_block(),
            None => Ok(false),
        }
    }

    /// Number of transactions applied on the current chain (the same count
    /// `get_dag_stats` reports). Transactions in blocks that were not applied,
    /// and copies of a transaction in parallel blocks, are not counted.
    pub fn transaction_count(&self) -> usize {
        self.cached_total_tx_count.load(Ordering::Relaxed) as usize
    }

    /// Set balance for an address (uses DashMap for lock-free writes)
    pub fn set_balance<A: Into<Address>>(
        &mut self,
        address: A,
        balance: u128,
    ) -> crate::error::BlockchainResult<()> {
        let address = address.into();
        // The nonce is kept: from the cache, or else the database.
        self.cache_account(address, Some(balance), None);

        // Persist balance (for recovery)
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            state_store.put_balance(&address, balance)?;
        }

        Ok(())
    }

    /// Start a chain: write the genesis allocations, then add the genesis block.
    ///
    /// The allocations are checked in full and written in one batch before the block,
    /// so every crash point repairs itself on the next start: with no block stored the
    /// node creates genesis again (writing the same balances is harmless), and a block
    /// stored but not yet applied is applied by `resume`, its allocations already in
    /// place. Genesis pays nothing and holds no transactions, so the stored state is
    /// the same as adding the block first.
    pub async fn add_genesis(
        &mut self,
        genesis: Block,
        allocations: &[crate::types::GenesisAllocation],
    ) -> Result<(), String> {
        if !allocations.is_empty() {
            info!("Applying {} genesis allocation(s)...", allocations.len());
            self.apply_genesis_allocations(allocations)
                .map_err(|e| format!("Failed to apply genesis allocations: {}", e))?;
        }
        self.add_block(genesis).await.map_err(|e| e.to_string())
    }

    /// Apply genesis allocations from config (only on fresh chain with block height 0)
    /// Each allocation is a hex address and balance in base units
    /// Allocations must be sorted by address for deterministic state hash
    /// All are checked before any is written, and they are written in one batch.
    pub fn apply_genesis_allocations(
        &mut self,
        allocations: &[crate::types::GenesisAllocation],
    ) -> Result<(), String> {
        // Track total allocation for supply validation
        let mut total_allocation: u128 = 0;
        let mut balances = Vec::with_capacity(allocations.len());

        for alloc in allocations {
            // Use the validation method from GenesisAllocation
            if let Err(e) = alloc.validate() {
                return Err(format!("Validation failed for '{}': {}", alloc.address, e));
            }

            // Decode hex address
            let address = alloc
                .address_bytes()
                .map_err(|e| format!("Failed to parse address '{}': {}", alloc.address, e))?;

            // Accumulate total allocation
            total_allocation = total_allocation
                .checked_add(alloc.balance)
                .ok_or_else(|| "Total allocation overflow".to_string())?;

            balances.push((address, alloc.balance));
        }

        if let Some(db) = &self.database {
            let mut batch = db.begin_batch();
            for (address, balance) in &balances {
                batch.put_balance(address, *balance);
            }
            batch.put_raw(
                make_key(crate::storage::key_prefix::GENESIS_SUPPLY, &[]),
                total_allocation.to_be_bytes().to_vec(),
            );
            db.commit_batch(batch)
                .map_err(|e| format!("Failed to set genesis balances: {}", e))?;
        }
        self.genesis_supply = Some(total_allocation);
        for ((address, balance), alloc) in balances.into_iter().zip(allocations) {
            // The nonce is kept, as `set_balance` does.
            self.cache_account(address, Some(balance), None);

            // Log with IDAG formatting (18 decimals)
            let idag_balance = balance / 1_000_000_000_000_000_000u128;
            info!(
                "Genesis allocation: 0x{} -> {} IDAG",
                alloc.normalized_address(),
                idag_balance
            );
        }

        // Log total allocation
        let total_idag = total_allocation / 1_000_000_000_000_000_000u128;
        info!(
            "Total genesis allocation: {} IDAG to {} address(es)",
            total_idag,
            allocations.len()
        );

        // Compute and log genesis state hash for verification
        let state_hash = self.compute_genesis_state_hash(allocations);
        info!("Genesis state hash: 0x{}", hex::encode(state_hash));

        Ok(())
    }

    /// Compute a deterministic hash of the genesis state for verification
    /// This ensures all nodes with the same allocations produce the same state hash
    fn compute_genesis_state_hash(
        &self,
        allocations: &[crate::types::GenesisAllocation],
    ) -> [u8; 32] {
        use crate::types::keccak256;

        let mut hasher_data = Vec::new();

        // Include number of allocations
        hasher_data.extend_from_slice(&allocations.len().to_le_bytes());

        // Include each allocation (address and balance)
        // Allocations should already be sorted for determinism
        for alloc in allocations {
            let addr_bytes = alloc.address_bytes().unwrap_or([0u8; 20].into());
            hasher_data.extend_from_slice(&addr_bytes);
            hasher_data.extend_from_slice(&alloc.balance.to_le_bytes());
        }

        keccak256(&hasher_data).0
    }

    /// Set nonce for an address (uses DashMap for lock-free writes)
    pub fn set_nonce(
        &mut self,
        address: Address,
        nonce: u64,
    ) -> crate::error::BlockchainResult<()> {
        // The balance is kept: from the cache, or else the database.
        self.cache_account(address, None, Some(nonce));

        // Persist nonce (for recovery)
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            state_store.put_nonce(&address, nonce)?;
        }

        Ok(())
    }

    /// Get balance for an address (CACHE POLICY UPDATE)
    /// NEW: Prefer database as authoritative source, cache in memory
    /// This method can be called by unlimited concurrent readers without any locking!
    /// While a block executes, its own uncommitted writes are seen first (D3a).
    pub fn get_balance<A: Into<Address>>(&self, address: A) -> u128 {
        let address = address.into();
        if let Some(balance) = self.overlay_read(|o| o.balances.get(&address).copied()) {
            return balance;
        }
        self.base_balance(address)
    }

    /// Committed balance and nonce of an account, ignoring any executing block: the
    /// cached entry, or else the database's values (which fills the cache). After a
    /// restart the cache holds only accounts touched since, so a reader of
    /// `accounts_arc` must fall back to this on a miss.
    pub fn committed_account(&self, address: Address) -> AccountState {
        if let Some(state) = self.accounts.get(&address) {
            return *state;
        }
        AccountState {
            balance: self.base_balance(address),
            nonce: self.base_nonce(address),
        }
    }

    /// Committed balance for an address, ignoring any executing block.
    fn base_balance(&self, address: Address) -> u128 {
        // NEW CACHE POLICY: Prefer database as authoritative source
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            if let Ok(Some(balance)) = state_store.get_balance(&address) {
                // Update cache for performance (but database is source of truth)
                if let Some(mut account) = self.accounts.get_mut(&address) {
                    account.balance = balance;
                } else {
                    // Insert new cache entry
                    let nonce = self.base_nonce(address);
                    self.cache_insert(address, AccountState { balance, nonce });
                }
                return balance;
            }
        }

        // FALLBACK: Check in-memory cache if database unavailable
        if let Some(account) = self.accounts.get(&address) {
            return account.balance;
        }

        0
    }

    /// Get nonce for an address (CACHE POLICY UPDATE)
    /// NEW: Prefer database as authoritative source, cache in memory
    /// While a block executes, its own uncommitted writes are seen first (D3a).
    pub fn get_nonce<A: Into<Address>>(&self, address: A) -> u64 {
        let address = address.into();
        if let Some(nonce) = self.overlay_read(|o| o.nonces.get(&address).copied()) {
            return nonce;
        }
        self.base_nonce(address)
    }

    /// Committed nonce for an address, ignoring any executing block.
    fn base_nonce(&self, address: Address) -> u64 {
        // NEW CACHE POLICY: Prefer database as authoritative source
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            if let Ok(Some(nonce)) = state_store.get_nonce(&address) {
                // Update cache for performance (but database is source of truth)
                if let Some(mut account) = self.accounts.get_mut(&address) {
                    account.nonce = nonce;
                } else {
                    // Insert new cache entry
                    let balance = state_store
                        .get_balance(&address)
                        .ok()
                        .flatten()
                        .unwrap_or(0);
                    self.cache_insert(address, AccountState { balance, nonce });
                }
                return nonce;
            }
        }

        // FALLBACK: Check in-memory cache if database unavailable
        if let Some(account) = self.accounts.get(&address) {
            return account.nonce;
        }

        0
    }

    /// Get total fees burned (cumulative)
    /// Returns the total amount of IDAG that has been removed from circulation via the 50% fee burn mechanism.
    pub fn get_total_fees_burned(&self) -> u128 {
        // The /metrics handler calls this from async code, where blocking_read
        // panics. Same pattern as with_ghostdag_read.
        if let Ok(total) = self.total_fees_burned.try_read() {
            return *total;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                return tokio::task::block_in_place(|| *self.total_fees_burned.blocking_read());
            }
        }
        *self.total_fees_burned.blocking_read()
    }

    /// Add burned fees to the cumulative total
    /// This is called by the mining module when a block is finalized with fees.
    pub async fn add_burned_fees(&self, amount: u128) {
        let mut total = self.total_fees_burned.write().await;
        *total = total.saturating_add(amount);
    }

    /// Get all account states for snapshot
    /// Returns a map of address to (balance, nonce)
    pub fn get_all_accounts(&self) -> std::collections::HashMap<Address, (u128, u64)> {
        let mut result = std::collections::HashMap::new();

        // Iterate through DashMap (in-memory accounts)
        for entry in self.accounts.iter() {
            result.insert(*entry.key(), (entry.value().balance, entry.value().nonce));
        }

        // Also check database for accounts not in cache
        if let Some(db) = &self.database {
            use crate::storage::{key_prefix, StateStore};
            let state_store = StateStore::new(db);

            // An account may have only a balance or only a nonce.
            for tag in [key_prefix::BALANCE, key_prefix::NONCE] {
                let prefix = make_key(tag, &[]);
                for (key, _) in db.scan_prefix_bytes(&prefix) {
                    let Ok(address) = key[prefix.len()..].try_into() else {
                        continue;
                    };
                    let address = Address(address);
                    result.entry(address).or_insert_with(|| {
                        (
                            state_store
                                .get_balance(&address)
                                .ok()
                                .flatten()
                                .unwrap_or(0),
                            state_store.get_nonce(&address).ok().flatten().unwrap_or(0),
                        )
                    });
                }
            }
        }

        result
    }

    pub fn evm_executor(&self) -> Option<&crate::evm::EvmTransactionExecutor> {
        self.evm_executor.as_ref()
    }

    /// Get GhostDAG consensus engine (as Arc clone for sharing)
    pub fn ghostdag(&self) -> Option<Arc<RwLock<GhostDAG>>> {
        self.ghostdag.clone()
    }

    /// Set GhostDAG consensus engine (for sharing with MiningManager)
    pub fn set_ghostdag(&mut self, ghostdag: Arc<RwLock<GhostDAG>>) {
        self.ghostdag = Some(ghostdag);
    }

    /// Get blocks in consensus order (from GhostDAG)
    pub fn get_ordered_blocks(&self) -> crate::error::BlockchainResult<Vec<Block>> {
        if let Some(ref ghostdag) = self.ghostdag {
            let dag = if let Ok(handle) = tokio::runtime::Handle::try_current() {
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) {
                    tokio::task::block_in_place(|| ghostdag.blocking_read())
                } else {
                    ghostdag.blocking_read()
                }
            } else {
                ghostdag.blocking_read()
            };
            dag.get_ordered_blocks()
        } else {
            Ok(Vec::new())
        }
    }

    /// Get DAG statistics for RPC / dashboards.
    ///
    /// **Totals** (`total_blocks`, transaction counts, averages) come from the canonical
    /// in-memory chain (`blocks`), not GhostDAG's hot cache (~1000 blocks). Otherwise
    /// `irondag_getDagStats` appears frozen once the hot cache is full.
    ///
    /// **Blue / red** counts cover the whole block DAG GhostDAG holds.
    pub fn get_dag_stats(&self) -> crate::consensus::DAGStats {
        // O(1): read cached atomics instead of iterating all blocks.
        // cached_total_tx_count is updated on every block push.
        let chain_total = self.blocks_read().blocks.len();
        let chain_txs = self.cached_total_tx_count.load(Ordering::Relaxed) as usize;
        let chain_size = chain_total * std::mem::size_of::<Block>()
            + chain_txs * std::mem::size_of::<crate::blockchain::Transaction>();

        let mut stats = if let Some(ref ghostdag) = self.ghostdag {
            let dag = if let Ok(handle) = tokio::runtime::Handle::try_current() {
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) {
                    tokio::task::block_in_place(|| ghostdag.blocking_read())
                } else {
                    ghostdag.blocking_read()
                }
            } else {
                ghostdag.blocking_read()
            };
            dag.get_stats()
        } else {
            crate::consensus::DAGStats {
                total_blocks: 0,
                blue_blocks: 0,
                red_blocks: 0,
                total_transactions: 0,
                total_size_bytes: 0,
                avg_block_size: 0,
                avg_txs_per_block: 0.0,
            }
        };

        stats.total_blocks = chain_total;
        stats.total_transactions = chain_txs;
        stats.total_size_bytes = chain_size;
        stats.avg_block_size = chain_size.checked_div(chain_total).unwrap_or(0);
        stats.avg_txs_per_block = if chain_total == 0 {
            0.0
        } else {
            chain_txs as f64 / chain_total as f64
        };
        stats
    }

    /// Transactions per second over blocks whose header timestamp is at most
    /// `duration_seconds` old (blocks stamped in the future count too): their
    /// transactions over the time between the oldest and newest of them. Reads
    /// only the blocks in the window, which is at most `MAX_TPS_WINDOW_SECS`.
    pub fn get_tps(&self, duration_seconds: u64) -> f64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let since = now.saturating_sub(duration_seconds.min(MAX_TPS_WINDOW_SECS));
        let blocks_data = self.blocks_read();
        let mut window = blocks_data.by_time.range((since, 0)..);
        let Some(&(oldest, first_idx)) = window.next() else {
            return 0.0;
        };
        let mut newest = oldest;
        let mut total_txs = blocks_data.blocks[first_idx].transactions.len();
        for &(timestamp, idx) in window {
            newest = timestamp;
            total_txs += blocks_data.blocks[idx].transactions.len();
        }
        if newest == oldest {
            return 0.0;
        }
        total_txs as f64 / (newest - oldest) as f64
    }

    /// Number of blocks in each stream, as `[A, B, C]`.
    pub fn stream_block_counts(&self) -> [u64; 3] {
        let blocks_data = self.blocks_read();
        std::array::from_fn(|slot| blocks_data.by_stream[slot].len() as u64)
    }

    /// Up to `count` blocks of a stream, highest block number first (ties in the
    /// order they were added).
    pub fn latest_stream_blocks(&self, stream: StreamType, count: usize) -> Vec<Block> {
        let blocks_data = self.blocks_read();
        blocks_data.by_stream[stream_slot(stream)]
            .iter()
            .take(count)
            .filter_map(|&(_, idx)| self.full_block(&blocks_data, idx))
            .collect()
    }

    /// Check if block is in blue set (consensus selected)
    pub fn is_blue_block(&self, hash: &crate::types::Hash) -> bool {
        if let Some(ref ghostdag) = self.ghostdag {
            let dag = if let Ok(handle) = tokio::runtime::Handle::try_current() {
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) {
                    tokio::task::block_in_place(|| ghostdag.blocking_read())
                } else {
                    ghostdag.blocking_read()
                }
            } else {
                ghostdag.blocking_read()
            };
            dag.is_blue(hash)
        } else {
            false
        }
    }

    /// Block number of the finalized block (`get_finalized_block_hash`), for the RPC
    /// "finalized" and "safe" tags. None while the chain is too short.
    pub fn get_finalized_block_number(&self) -> crate::error::BlockchainResult<Option<u64>> {
        Ok(self
            .get_finalized_block_hash()?
            .and_then(|hash| self.get_block_by_hash(&hash))
            .map(|block| block.header.block_number))
    }

    /// The finalized block (L-3): the block `MAX_REORG_UNDO` places below the newest
    /// in the applied order. A branch switch undoes at most `MAX_REORG_UNDO` blocks of
    /// that order and a deeper one is refused (`accept_block`), so this node never
    /// undoes it. That makes it final for this node only: if the network settled on a
    /// branch that forked off deeper, this node would be left behind on its own
    /// branch, not switched. None while the applied order is that short.
    pub fn get_finalized_block_hash(
        &self,
    ) -> crate::error::BlockchainResult<Option<crate::types::Hash>> {
        let applied = self.applied.as_slice();
        Ok(applied
            .len()
            .checked_sub(MAX_REORG_UNDO + 1)
            .map(|position| applied[position]))
    }

    /// Get a reference to the database (for block deletion during pruning)
    pub fn database(&self) -> Option<Arc<Database>> {
        self.database.clone()
    }

    /// Blocks numbered in `(after, up_to]` that red-block pruning may delete from
    /// storage, each with an estimated size in bytes. Since D3b-3 there are none.
    ///
    /// Every stored block is part of the canonical order: its header decides the
    /// order, an applied one has an applied-log entry the node checks at startup,
    /// and one not applied yet executes when a later block merges it (miners build
    /// on red tips too). GhostDAG's "red" only means it found no blue parent in its
    /// retained window. Deleting block bodies needs a design that keeps what the
    /// order needs; until then nothing is deleted.
    pub fn red_blocks_to_prune(
        &self,
        _after: u64,
        _up_to: u64,
    ) -> Vec<(crate::types::Hash, usize)> {
        Vec::new()
    }

    /// Delete a block from storage by hash (for red block pruning)
    /// Returns Ok(true) if block was deleted, Ok(false) if not found
    pub fn delete_block_from_storage(
        &self,
        hash: &crate::types::Hash,
    ) -> crate::error::BlockchainResult<bool> {
        if let Some(ref db) = self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);
            block_store.delete_block(hash)
        } else {
            Ok(false)
        }
    }

    /// Retrieve a persisted transaction receipt from the database.
    /// Gas a transaction used: its receipt's figure. A block applied before receipts
    /// were stored has none, so then it is what a native transfer is charged, or the
    /// gas limit for a transaction with data.
    pub fn tx_gas_used(&self, tx: &Transaction) -> u64 {
        match self.get_tx_receipt(&tx.hash) {
            Some(receipt) => receipt.gas_used,
            None if tx.data.is_empty() => NATIVE_TRANSFER_GAS
                .saturating_add(signature_surcharge(tx))
                .min(tx.gas_limit),
            None => tx.gas_limit,
        }
    }

    /// Gas a block's transactions used, by `tx_gas_used`.
    pub fn block_gas_used(&self, block: &Block) -> u64 {
        block
            .transactions
            .iter()
            .fold(0, |sum, tx| sum.saturating_add(self.tx_gas_used(tx)))
    }

    pub fn get_tx_receipt(&self, tx_hash: &crate::types::Hash) -> Option<TxReceipt> {
        let db = self.database.as_ref()?;
        let key = make_key(crate::storage::key_prefix::RECEIPT, &tx_hash.0);
        match db.get_raw(&key) {
            Ok(Some(bytes)) => bincode::deserialize::<TxReceipt>(&bytes).ok(),
            _ => None,
        }
    }
}
