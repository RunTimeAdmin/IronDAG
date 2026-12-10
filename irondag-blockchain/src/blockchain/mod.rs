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

/// Maximum serialized block size (4MB). This is a fixed protocol constant —
/// all nodes must enforce the same limit for consensus compatibility.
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

/// Persisted receipt for a processed transaction.
/// Stored in sled under RECEIPT key prefix, indexed by tx hash.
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

    // Verkle tree for stateless mode
    verkle_state: Option<crate::verkle::VerkleState>,

    /// State written by the block being executed, not yet committed (D3a).
    /// `None` outside block execution.
    block_overlay: overlay::OverlaySlot,

    /// The blocks whose state is applied, in the order applied. It mirrors the
    /// applied-block log in sled and ends at the tip it was built for (D3b-3).
    applied: crate::consensus::order::AppliedOrder,
    /// Undo records of applied blocks, on a chain without a database.
    memory_undo: HashMap<crate::types::Hash, BlockUndo>,
    /// Blocks added with `add_block_unchecked`: their state roots are not checked
    /// (H-2), since tests build them before the state they would commit exists.
    /// Always empty in a node build.
    unchecked_blocks: HashSet<crate::types::Hash>,
    /// Transactions a branch switch undid, for the miner to put back in its pool.
    reorged_transactions: Vec<Transaction>,
    /// Set when the applied order may not be the order of any one block: a
    /// transition stopped part way, or a crash interrupted one. The next block then
    /// repairs state against the whole canonical order (`CanonicalDag::resync`).
    needs_resync: bool,

    pub evm_enabled: bool,
    pub evm_executor: Option<crate::evm::EvmTransactionExecutor>,
    /// Parallel EVM executor for parallel transaction execution
    pub parallel_evm_executor:
        Option<Arc<tokio::sync::RwLock<crate::evm::parallel::ParallelEvmExecutor>>>,

    /// Consensus rule: when false (the default), only post-quantum signatures
    /// (ML-DSA-65 or SLH-DSA) authorize transactions. ECDSA and Ed25519 are broken
    /// by Shor's algorithm, so they are only accepted when a test or dev chain opts in.
    allow_classical_signatures: bool,

    // Oracle Network
    #[allow(dead_code)]
    oracle_registry: Option<Arc<tokio::sync::RwLock<crate::oracles::OracleRegistry>>>,
    #[allow(dead_code)]
    price_feed_manager: Option<Arc<tokio::sync::RwLock<crate::oracles::PriceFeedManager>>>,
    #[allow(dead_code)]
    vrf_manager: Option<Arc<tokio::sync::RwLock<crate::oracles::VrfManager>>>,
    #[allow(dead_code)]
    oracle_staking: Option<Arc<tokio::sync::RwLock<crate::oracles::OracleStaking>>>,

    // Programmable gas sponsorship
    pub(crate) sponsor_registry: Arc<crate::gas_sponsorship::SponsorRegistry>,

    // Recurring Transactions
    pub(crate) recurring_manager:
        Option<Arc<tokio::sync::RwLock<crate::recurring::RecurringTransactionManager>>>,

    // Built-in Privacy Pool
    pub(crate) privacy_pool: Arc<tokio::sync::RwLock<crate::privacy_pool::PrivacyPool>>,

    // Stop-Loss
    #[allow(dead_code)]
    stop_loss_manager: Option<Arc<tokio::sync::RwLock<crate::stop_loss::StopLossManager>>>,
    // Privacy Layer
    #[cfg(feature = "privacy")]
    privacy_manager: Option<Arc<tokio::sync::RwLock<crate::privacy::PrivacyManager>>>,

    /// Chain ID for EIP-155 replay protection
    chain_id: u64,

    /// ZK verifying key for state transition proof verification (Stream C blocks)
    #[cfg(feature = "privacy")]
    zk_verifying_key: Option<Arc<ark_groth16::VerifyingKey<ark_bn254::Bn254>>>,

    /// Whether to enforce ZK proof validation (hard rejection on invalid/missing proofs)
    /// Default: false (soft enforcement - log warnings only during rollout)
    zk_enforce: bool,

    /// Total fees burned (50% of transaction fees are burned per TOKENOMICS.md)
    /// This tracks the cumulative amount of IDAG removed from circulation via fee burning.
    total_fees_burned: Arc<tokio::sync::RwLock<u128>>,

    /// Startup synchronization barrier: prevents sync/mining before load_from_storage completes
    /// When sled has 5000 blocks but only 100 are loaded into memory, latest_block_number() returns 100
    /// Sync compares against peer height (5000), sees a massive gap, and triggers fork recovery
    /// This flag ensures sync/mining wait until all blocks are loaded from storage
    blockchain_ready: Arc<AtomicBool>,
}

/// Blocks and metadata grouped together (locked as a unit)
#[derive(Clone, Default)]
struct BlocksData {
    blocks: Vec<Block>,
    block_hashes: HashSet<crate::types::Hash>,
    /// O(1) block lookup by hash (hash → Vec index)
    block_by_hash: HashMap<crate::types::Hash, usize>,
    /// O(1) block lookup by height (block_number → Vec index)
    block_by_number: HashMap<u64, usize>,
    /// O(1) transaction lookup: hash → (block_index, tx_index_in_block)
    tx_by_hash: HashMap<crate::types::Hash, (usize, usize)>,
    /// Per stream (A, B, C), each block as (highest number first, Vec index), so
    /// the public stream RPCs read a count or the newest blocks without a scan.
    by_stream: [BTreeSet<(Reverse<u64>, usize)>; 3],
    /// Each block as (header timestamp, Vec index), for `get_tps` over a window.
    by_time: BTreeSet<(u64, usize)>,
    /// Each block as (block number, Vec index), for serving a peer the blocks
    /// from a number onwards without a scan.
    by_number: BTreeSet<(u64, usize)>,
}

impl BlocksData {
    /// Append a block and index it. `blocks` only grows, so indexes stay valid.
    fn push(&mut self, block: Block) {
        let idx = self.blocks.len();
        let number = block.header.block_number;
        self.block_hashes.insert(block.hash);
        self.block_by_hash.insert(block.hash, idx);
        self.block_by_number.insert(number, idx);
        self.by_stream[stream_slot(block.header.stream_type)].insert((Reverse(number), idx));
        self.by_time.insert((block.header.timestamp, idx));
        self.by_number.insert((number, idx));
        self.blocks.push(block);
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
/// them), each receipt, the fees burned, the privacy pool deposits and the sponsor
/// spends. A write that
/// leaves a value as it was is left out, so builds that touch more keys for the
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
    for commitment in &undo.pool_deposits {
        hasher.update(b"p");
        hasher.update(commitment.0);
    }
    for (sponsor, fee) in &undo.sponsor_spends {
        hasher.update(b"x");
        hasher.update(sponsor.0);
        hasher.update(fee.to_be_bytes());
    }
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
            verkle_state: None,
            block_overlay: overlay::OverlaySlot::default(),
            applied: Default::default(),
            memory_undo: HashMap::new(),
            unchecked_blocks: HashSet::new(),
            reorged_transactions: Vec::new(),
            needs_resync: false,
            evm_enabled: false,
            evm_executor: None,
            parallel_evm_executor: None,
            allow_classical_signatures: false,
            oracle_registry: None,
            price_feed_manager: None,
            vrf_manager: None,
            oracle_staking: None,
            sponsor_registry: Arc::new(crate::gas_sponsorship::SponsorRegistry::new()),
            recurring_manager: Some(Arc::new(tokio::sync::RwLock::new(
                crate::recurring::RecurringTransactionManager::new(),
            ))),
            privacy_pool: Arc::new(tokio::sync::RwLock::new(
                // 1 IDAG = 1_000_000_000_000_000_000 attoIDAG; require_proof=false (stub mode)
                crate::privacy_pool::PrivacyPool::new(1_000_000_000_000_000_000, false),
            )),
            stop_loss_manager: None,
            #[cfg(feature = "privacy")]
            privacy_manager: None,
            chain_id: DEFAULT_CHAIN_ID_LOCAL,
            #[cfg(feature = "privacy")]
            zk_verifying_key: None,
            zk_enforce: false,
            total_fees_burned: Arc::new(tokio::sync::RwLock::new(0)),
            blockchain_ready: Arc::new(AtomicBool::new(false)),
        };
        // In-memory blockchain is immediately ready (no storage to load)
        bc.set_ready();
        bc
    }

    /// Create new blockchain with Verkle tree (stateless mode)
    pub fn with_verkle() -> Self {
        let bc = Self {
            database: None,
            ghostdag: Some(Arc::new(RwLock::new(GhostDAG::new()))),
            blocks: Arc::new(RwLock::new(BlocksData::default())),
            accounts: Arc::new(DashMap::new()),
            cached_latest_block_number: Arc::new(AtomicU64::new(0)),
            cached_total_tx_count: Arc::new(AtomicU64::new(0)),
            verkle_state: Some(crate::verkle::VerkleState::new()),
            block_overlay: overlay::OverlaySlot::default(),
            applied: Default::default(),
            memory_undo: HashMap::new(),
            unchecked_blocks: HashSet::new(),
            reorged_transactions: Vec::new(),
            needs_resync: false,
            evm_enabled: false,
            evm_executor: None,
            parallel_evm_executor: None,
            allow_classical_signatures: false,
            oracle_registry: None,
            price_feed_manager: None,
            vrf_manager: None,
            oracle_staking: None,
            sponsor_registry: Arc::new(crate::gas_sponsorship::SponsorRegistry::new()),
            recurring_manager: Some(Arc::new(tokio::sync::RwLock::new(
                crate::recurring::RecurringTransactionManager::new(),
            ))),
            privacy_pool: Arc::new(tokio::sync::RwLock::new(
                // 1 IDAG = 1_000_000_000_000_000_000 attoIDAG; require_proof=false (stub mode)
                crate::privacy_pool::PrivacyPool::new(1_000_000_000_000_000_000, false),
            )),
            stop_loss_manager: None,
            #[cfg(feature = "privacy")]
            privacy_manager: None,
            chain_id: DEFAULT_CHAIN_ID_LOCAL,
            #[cfg(feature = "privacy")]
            zk_verifying_key: None,
            zk_enforce: false,
            total_fees_burned: Arc::new(tokio::sync::RwLock::new(0)),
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

    /// Create new blockchain with storage and specific GhostDAG K parameter
    ///
    /// # Arguments
    /// * `database` - Database for persistent storage
    /// * `ghostdag_k` - GhostDAG security parameter (1-64)
    ///
    /// # Panics
    /// Panics if ghostdag_k is not in range [1, 64]
    pub fn with_storage_and_k(
        database: Arc<Database>,
        ghostdag_k: usize,
    ) -> crate::error::BlockchainResult<Self> {
        // Create GhostDAG with database for hybrid storage
        let ghostdag = Some(Arc::new(RwLock::new(GhostDAG::with_database_and_k(
            database.clone(),
            ghostdag_k,
        ))));

        let mut bc = Self {
            database: Some(database),
            ghostdag,
            blocks: Arc::new(RwLock::new(BlocksData::default())),
            accounts: Arc::new(DashMap::new()),
            cached_latest_block_number: Arc::new(AtomicU64::new(0)),
            cached_total_tx_count: Arc::new(AtomicU64::new(0)),
            verkle_state: None,
            block_overlay: overlay::OverlaySlot::default(),
            applied: Default::default(),
            memory_undo: HashMap::new(),
            unchecked_blocks: HashSet::new(),
            reorged_transactions: Vec::new(),
            needs_resync: false,
            evm_enabled: false,
            evm_executor: None,
            parallel_evm_executor: None,
            allow_classical_signatures: false,
            oracle_registry: None,
            price_feed_manager: None,
            vrf_manager: None,
            oracle_staking: None,
            sponsor_registry: Arc::new(crate::gas_sponsorship::SponsorRegistry::new()),
            recurring_manager: Some(Arc::new(tokio::sync::RwLock::new(
                crate::recurring::RecurringTransactionManager::new(),
            ))),
            privacy_pool: Arc::new(tokio::sync::RwLock::new(
                // 1 IDAG = 1_000_000_000_000_000_000 attoIDAG; require_proof=false (stub mode)
                crate::privacy_pool::PrivacyPool::new(1_000_000_000_000_000_000, false),
            )),
            stop_loss_manager: None,
            #[cfg(feature = "privacy")]
            privacy_manager: None,
            chain_id: DEFAULT_CHAIN_ID_LOCAL,
            #[cfg(feature = "privacy")]
            zk_verifying_key: None,
            zk_enforce: false,
            total_fees_burned: Arc::new(tokio::sync::RwLock::new(0)),
            blockchain_ready: Arc::new(AtomicBool::new(false)),
        };

        // Load existing blocks and state from storage
        bc.load_from_storage()?;

        // Signal that blockchain is ready for sync/mining
        bc.set_ready();

        Ok(bc)
    }

    /// Create new blockchain with storage and Verkle tree
    pub fn with_storage_and_verkle(
        database: Arc<Database>,
    ) -> crate::error::BlockchainResult<Self> {
        Self::with_storage_verkle_and_k(database, 4) // Default K=4
    }

    /// Create new blockchain with storage, Verkle tree, and specific GhostDAG K parameter
    pub fn with_storage_verkle_and_k(
        database: Arc<Database>,
        ghostdag_k: usize,
    ) -> crate::error::BlockchainResult<Self> {
        // Create GhostDAG with database for hybrid storage
        let ghostdag = Some(Arc::new(RwLock::new(GhostDAG::with_database_and_k(
            database.clone(),
            ghostdag_k,
        ))));

        let mut bc = Self {
            database: Some(database),
            ghostdag,
            blocks: Arc::new(RwLock::new(BlocksData::default())),
            accounts: Arc::new(DashMap::new()),
            cached_latest_block_number: Arc::new(AtomicU64::new(0)),
            cached_total_tx_count: Arc::new(AtomicU64::new(0)),
            verkle_state: Some(crate::verkle::VerkleState::new()),
            block_overlay: overlay::OverlaySlot::default(),
            applied: Default::default(),
            memory_undo: HashMap::new(),
            unchecked_blocks: HashSet::new(),
            reorged_transactions: Vec::new(),
            needs_resync: false,
            evm_enabled: false,
            evm_executor: None,
            parallel_evm_executor: None,
            allow_classical_signatures: false,
            oracle_registry: None,
            price_feed_manager: None,
            vrf_manager: None,
            oracle_staking: None,
            sponsor_registry: Arc::new(crate::gas_sponsorship::SponsorRegistry::new()),
            recurring_manager: Some(Arc::new(tokio::sync::RwLock::new(
                crate::recurring::RecurringTransactionManager::new(),
            ))),
            privacy_pool: Arc::new(tokio::sync::RwLock::new(
                // 1 IDAG = 1_000_000_000_000_000_000 attoIDAG; require_proof=false (stub mode)
                crate::privacy_pool::PrivacyPool::new(1_000_000_000_000_000_000, false),
            )),
            stop_loss_manager: None,
            #[cfg(feature = "privacy")]
            privacy_manager: None,
            chain_id: DEFAULT_CHAIN_ID_LOCAL,
            #[cfg(feature = "privacy")]
            zk_verifying_key: None,
            zk_enforce: false,
            total_fees_burned: Arc::new(tokio::sync::RwLock::new(0)),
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

    /// Load blocks and state from storage
    fn load_from_storage(&mut self) -> crate::error::BlockchainResult<()> {
        if let Some(ref db) = self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);

            // Load all blocks from disk
            let stored_blocks = block_store.get_all_blocks()?;

            if !stored_blocks.is_empty() {
                info!("Loading {} blocks from storage...", stored_blocks.len());

                // Sort blocks by block_number to ensure parents are processed before children.
                // This is a topological approximation since parents always have lower block numbers.
                let mut stored_blocks: Vec<_> = stored_blocks.into_iter().collect();
                stored_blocks.sort_by_key(|b| b.header.block_number);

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

                // The canonical order's view of the DAG, and the order the stored
                // state was built in (D3b-3). Only transactions that applied are
                // indexed, from each applied block's undo record. GhostDAG built
                // the DAG from the same database; if it holds other blocks (it
                // could not read them, or uses another database), the DAG is
                // built here from the chain's blocks.
                let stored = blocks_data.blocks.len();
                if self.with_dag(|dag| dag.len()) != stored {
                    let dag = crate::consensus::order::CanonicalDag::new(
                        blocks_data
                            .blocks
                            .iter()
                            .map(crate::consensus::order::DagNode::of),
                    );
                    self.with_ghostdag_write(|g| g.set_dag(dag))
                        .expect("every chain has a GhostDAG");
                }
                let prefix = make_key(crate::storage::key_prefix::APPLIED_BLOCK, &[]);
                let mut applied = Vec::new();
                for (seq, (key, value)) in db.scan_prefix_collect(&prefix).into_iter().enumerate() {
                    let hash: [u8; 32] = value.as_slice().try_into().map_err(|_| {
                        crate::error::BlockchainError::Storage(
                            "Malformed applied-block entry".to_string(),
                        )
                    })?;
                    if key[prefix.len()..] != (seq as u64).to_be_bytes() {
                        return Err(crate::error::BlockchainError::Storage(
                            "Applied-block log has a gap".to_string(),
                        ));
                    }
                    applied.push(crate::types::Hash(hash));
                }
                let mut total_tx_count = 0u64;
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
                    let entries: Vec<(crate::types::Hash, usize)> = blocks_data.blocks[block_idx]
                        .transactions
                        .iter()
                        .enumerate()
                        .filter(|(_, tx)| applied_txs.contains(&tx.hash))
                        .map(|(tx_idx, tx)| (tx.hash, tx_idx))
                        .collect();
                    for (tx_hash, tx_idx) in entries {
                        blocks_data.tx_by_hash.insert(tx_hash, (block_idx, tx_idx));
                    }
                    total_tx_count += undo.tx_hashes.len() as u64;
                }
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

        // 3. ZK proof verification for Stream C blocks (privacy feature)
        #[cfg(feature = "privacy")]
        {
            if block.header.stream_type == StreamType::StreamC {
                if let Some(ref proof_bytes) = block.zk_proof {
                    if let Some(ref vk) = self.zk_verifying_key {
                        use crate::types::keccak256;
                        use crate::zk::verify_state_transition;
                        use ark_bn254::Fr;
                        use ark_ff::PrimeField;

                        // Reconstruct public inputs (same as prover side in mining.rs)
                        let tx_hashes: Vec<[u8; 32]> =
                            block.transactions.iter().map(|tx| tx.hash).collect();
                        let transactions_root = crate::pow::calculate_transactions_root(&tx_hashes);

                        // Create placeholder state hashes (hash of "pre" and "post" strings)
                        let pre_state_hash = keccak256(b"pre");
                        let post_state_hash = keccak256(b"post");

                        // Convert hashes to field elements
                        let pre_state_fr = Fr::from_be_bytes_mod_order(&pre_state_hash);
                        let post_state_fr = Fr::from_be_bytes_mod_order(&post_state_hash);
                        let tx_root_fr = Fr::from_be_bytes_mod_order(&transactions_root);
                        let public_inputs = vec![pre_state_fr, post_state_fr, tx_root_fr];

                        match verify_state_transition(vk, proof_bytes, &public_inputs) {
                            Ok(true) => {
                                tracing::debug!(
                                    "ZK proof verified for block {}",
                                    block.header.block_number
                                );
                            }
                            Ok(false) => {
                                tracing::warn!(
                                    "ZK proof INVALID for block {}",
                                    block.header.block_number
                                );
                                if self.zk_enforce {
                                    return Err(crate::error::BlockchainError::InvalidBlock(
                                        "ZK proof verification failed".to_string(),
                                    ));
                                }
                            }
                            Err(e) => {
                                tracing::warn!("ZK verification error: {}", e);
                                if self.zk_enforce {
                                    return Err(crate::error::BlockchainError::InvalidBlock(
                                        format!("ZK verification error: {}", e),
                                    ));
                                }
                            }
                        }
                    } else {
                        tracing::debug!(
                            "No ZK verifying key loaded, skipping proof verification for block {}",
                            block.header.block_number
                        );
                    }
                } else {
                    tracing::warn!(
                        "Stream C block {} missing ZK proof",
                        block.header.block_number
                    );
                    if self.zk_enforce {
                        return Err(crate::error::BlockchainError::InvalidBlock(
                            "Stream C block missing ZK proof".to_string(),
                        ));
                    }
                }
            }
        }

        // 4. Check for duplicate block (read lock)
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
        // state reaches the block (`follow_transition`).
        if let Some(expected) = self.state_root_on_arrival(&block) {
            if block.header.state_root != expected {
                return Err(crate::error::BlockchainError::UnexpectedStateRoot {
                    declared: block.header.state_root,
                    expected,
                });
            }
        }
        self.check_block_transactions(&block)?;

        let (needs_resync, applied) = (self.needs_resync, &self.applied);
        let transition = self.with_dag_mut(|dag| {
            dag.insert(hash, node);
            if needs_resync {
                return Ok(dag.resync(applied));
            }
            dag.transition(applied, MAX_REORG_UNDO).map_err(|e| {
                dag.remove_tip(&hash);
                crate::error::BlockchainError::ReorgRefused(format!("block {}: {}", hash, e))
            })
        })?;

        // PERF (PER-003): Pass &Block reference instead of cloning.
        // GhostDAG's storage writes the block to sled when it shares our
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
        match self.follow_and_skip_wrong_roots(transition).await {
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
            self.with_dag(|dag| dag.transition(&self.applied, MAX_REORG_UNDO))
                .map_err(|e| {
                    crate::error::BlockchainError::Consensus(format!(
                        "Cannot reach the best tip at startup: {}",
                        e
                    ))
                })?
        };
        if !transition.is_empty() {
            info!(
                undo = transition.undo.len(),
                apply = transition.apply.len(),
                "Bringing state to the best tip after a restart"
            );
        }
        self.follow_and_skip_wrong_roots(transition).await?;
        self.needs_resync = false;
        Ok(())
    }

    /// `follow_transition`, and when a block on the way declares a wrong state root
    /// (H-2), which disqualifies it, follow the new best tip at once instead of
    /// waiting for the next block: that may be the local miner's, which waits for
    /// state to reach the best tip. Each retry disqualifies another block; the
    /// count is capped so a run of bad branches cannot hold the lock.
    async fn follow_and_skip_wrong_roots(
        &mut self,
        transition: crate::consensus::order::Transition,
    ) -> crate::error::BlockchainResult<()> {
        let mut result = self.follow_transition(transition).await;
        for _ in 0..MAX_WRONG_ROOT_RETRIES {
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
        for hash in &transition.undo {
            let undo = self.get_block_undo(hash).ok_or_else(|| {
                crate::error::BlockchainError::Storage(format!("No undo record for block {}", hash))
            })?;
            let block = self.get_block_by_hash(hash);
            self.revert_block_state(hash, &undo, true).await?;
            if let Some(block) = block {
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

        for hash in &transition.apply {
            let block = self.get_block_by_hash(hash).ok_or_else(|| {
                crate::error::BlockchainError::Storage(format!("Block {} is not stored", hash))
            })?;
            if transition.chain.contains(hash) {
                self.check_chain_state_root(&block)?;
            }
            self.apply_block(&block, !transition.red.contains(hash))
                .await?;
        }
        Ok(())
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
    /// undo record and applied-block log entry in one batch, then the in-memory side
    /// effects (sponsor spend, privacy pool deposits). `blue` is the block's colour
    /// in the order being applied (Fork 3): a red block mints nothing.
    async fn apply_block(
        &mut self,
        block: &Block,
        blue: bool,
    ) -> crate::error::BlockchainResult<()> {
        let overlay = self.execute_block(block, blue).await?;
        let (_undo, effects) = self.commit_block_state(block, overlay).await?;
        self.apply_block_effects(block, effects);
        Ok(())
    }

    /// Execute a block against a fresh overlay (design item D3a). Nothing reaches
    /// sled or the caches here: the caller commits the returned overlay. On any error,
    /// or if this future is dropped, the overlay is discarded.
    async fn execute_block(
        &mut self,
        block: &Block,
        blue: bool,
    ) -> crate::error::BlockchainResult<overlay::BlockOverlay> {
        let guard = overlay::OverlayGuard::begin(&self.block_overlay);
        self.validate_and_process_transactions(block, blue).await?;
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
        // Not in sled: the account may exist only in memory.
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

    /// Committed value of a contract storage slot. Storage is kept in sled only.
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
    /// `None` leaves that field as it is.
    fn cache_account(&mut self, address: Address, balance: Option<u128>, nonce: Option<u64>) {
        if let Some(ref mut verkle) = self.verkle_state {
            if let Some(balance) = balance {
                verkle.set_balance(address, balance);
            }
            if let Some(nonce) = nonce {
                verkle.set_nonce(address, nonce);
            }
        } else {
            let state = AccountState {
                balance: balance.unwrap_or_else(|| self.base_balance(address)),
                nonce: nonce.unwrap_or_else(|| self.base_nonce(address)),
            };
            self.accounts.insert(address, state);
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

    /// Commit the overlay of an executed block (design item D3a).
    ///
    /// With a database, the state changes, the receipts, the undo record and the
    /// applied-block log entry go to sled in one atomic batch (the block itself was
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
    ) -> crate::error::BlockchainResult<(BlockUndo, overlay::BlockEffects)> {
        let burned_total = Arc::clone(&self.total_fees_burned);
        let mut burned_total = burned_total.write().await;
        let privacy_pool = if overlay.pool_deposits.is_empty() {
            None
        } else {
            Some(Arc::clone(&self.privacy_pool).write_owned().await)
        };

        // A commitment that is already in the pool, or twice in this block, is not
        // registered again. The deposit's balance stays credited, as before.
        let mut pool_deposits = Vec::new();
        if let Some(pool) = &privacy_pool {
            for commitment in &overlay.pool_deposits {
                if pool.contains_commitment(commitment) || pool_deposits.contains(commitment) {
                    warn!(
                        commitment = %commitment,
                        "Privacy pool deposit rejected: duplicate commitment (balance still credited)"
                    );
                } else {
                    pool_deposits.push(*commitment);
                }
            }
        }

        // Record what each key held before the block. Every transaction that applied
        // wrote a receipt; skipped ones wrote nothing.
        let mut undo = BlockUndo {
            tx_hashes: overlay.receipts.iter().map(|(hash, _)| *hash).collect(),
            applied_seq: self.applied.len() as u64,
            burned_fees: overlay.burned_fees,
            pool_deposits: pool_deposits.clone(),
            sponsor_spends: overlay.sponsor_spends.clone(),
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

        // One atomic sled batch: state, receipts, undo record and the block.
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
        if let Some(ref executor) = self.evm_executor {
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
                        blocks_data.tx_by_hash.insert(tx.hash, (block_idx, tx_idx));
                    }
                }
            }
        }
        self.cached_total_tx_count
            .fetch_add(undo.tx_hashes.len() as u64, Ordering::Relaxed);

        let effects = overlay::BlockEffects {
            sponsor_spends: overlay.sponsor_spends,
            pool_deposits,
            pool: privacy_pool,
        };
        Ok((undo, effects))
    }

    /// Apply the in-memory side effects of a committed block: sponsor spend windows
    /// and privacy pool deposits. Called once GhostDAG has accepted the block.
    fn apply_block_effects(&self, block: &Block, mut effects: overlay::BlockEffects) {
        for (sponsor, fee) in effects.sponsor_spends {
            self.sponsor_registry
                .record_spend(&sponsor, fee, block.header.block_number);
        }
        if let Some(pool) = effects.pool.as_mut() {
            for commitment in effects.pool_deposits {
                match pool.deposit(commitment, block.header.block_number) {
                    Ok(leaf_index) => {
                        info!(
                            commitment = %commitment,
                            leaf_index,
                            "Privacy pool deposit registered"
                        );
                    }
                    Err(e) => {
                        warn!(
                            commitment = %commitment,
                            error = %e,
                            "Privacy pool deposit rejected (balance still credited)"
                        );
                    }
                }
            }
        }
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
    /// selected chain, skipping `offset` of them and returning at most `max`, oldest
    /// first (D3b-5). That hash is the newest block both nodes' selected chains
    /// share, so the asking node holds its whole past: these are the blocks of this
    /// node's order it may lack, in an order it can add them. Empty if no locator
    /// hash is on this chain.
    pub fn blocks_after(
        &self,
        locator: &[crate::types::Hash],
        offset: usize,
        max: usize,
    ) -> Vec<Block> {
        let wanted: HashSet<&crate::types::Hash> = locator.iter().collect();
        let Some(mut cursor) = self.applied.last() else {
            return Vec::new();
        };
        let on_chain = self.with_dag(|dag| {
            while !wanted.contains(&cursor) {
                match dag.selected_parent(&cursor) {
                    Some(parent) => cursor = parent,
                    None => return false,
                }
            }
            true
        });
        if !on_chain {
            return Vec::new();
        }
        let Some(fork) = self.applied.position(&cursor) else {
            return Vec::new();
        };
        let blocks_data = self.blocks_read();
        self.applied.as_slice()[fork + 1..]
            .iter()
            .skip(offset)
            .take(max)
            .filter_map(|hash| {
                let &idx = blocks_data.block_by_hash.get(hash)?;
                Some(blocks_data.blocks[idx].clone())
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
    /// entry are removed, and its fees come off the burned total. Its privacy pool
    /// deposits are removed from the pool and its sponsor spends come off the
    /// sponsors' windows. The block itself stays stored.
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
        self.revert_block_state(block_hash, &undo, true).await
    }

    /// Apply an undo record. The caller holds the block processing lock.
    ///
    /// `effects_applied` says whether the block's in-memory side effects (privacy pool
    /// deposits, sponsor spends) were applied and so have to be taken back too. It is
    /// false only when GhostDAG rejected the block right after its state commit.
    ///
    /// Every lock is taken before anything is written and nothing awaits after that.
    async fn revert_block_state(
        &mut self,
        block_hash: &crate::types::Hash,
        undo: &BlockUndo,
        effects_applied: bool,
    ) -> crate::error::BlockchainResult<()> {
        let burned_total = Arc::clone(&self.total_fees_burned);
        let mut burned_total = burned_total.write().await;
        let privacy_pool = Arc::clone(&self.privacy_pool);
        let mut privacy_pool = if effects_applied && !undo.pool_deposits.is_empty() {
            Some(privacy_pool.write().await)
        } else {
            None
        };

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

        // One atomic sled batch: old values back, receipts and undo record gone.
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
        if let Some(ref executor) = self.evm_executor {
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
            let block_idx = blocks_data.block_by_hash.get(block_hash).copied();
            for tx_hash in &undo.tx_hashes {
                if blocks_data.tx_by_hash.get(tx_hash).map(|(b, _)| *b) == block_idx {
                    blocks_data.tx_by_hash.remove(tx_hash);
                }
            }
        }
        self.cached_total_tx_count
            .fetch_sub(undo.tx_hashes.len() as u64, Ordering::Relaxed);
        if effects_applied {
            if let Some(pool) = privacy_pool.as_mut() {
                for commitment in &undo.pool_deposits {
                    pool.remove_deposit(commitment);
                }
            }
            for (sponsor, fee) in &undo.sponsor_spends {
                self.sponsor_registry.revert_spend(sponsor, *fee);
            }
        }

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

        // ENHANCED VALIDATION for P2P-received blocks
        // Run all security checks before accepting the block
        if let Err(validation_err) = self.validate_peer_block(&block, prechecked) {
            warn!(
                "Block #{} failed enhanced validation: {}",
                block.header.block_number, validation_err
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
        self.accept_block(block).await?;

        Ok(true)
    }

    /// Validate block structure for sync - skips median timestamp check
    #[allow(dead_code)]
    fn validate_block_structure_for_sync(
        &self,
        block: &Block,
    ) -> crate::error::BlockchainResult<()> {
        // Check block size without allocating the full buffer (DoS protection)
        let block_size = bincode::serialized_size(block)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?
            as usize;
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

        // For genesis block, allow empty parent hashes
        if block.header.block_number == 0 {
            debug!("Genesis block detected, checking chain state...");
            let blocks_data = self.blocks_read();
            let block_count = blocks_data.blocks.len();
            debug!("Current chain has {} blocks", block_count);
            if !blocks_data.blocks.is_empty() {
                // During sync, we might receive genesis again - ignore it
                debug!("Genesis already exists in chain - will skip silently");
                return Ok(());
            }
            debug!("Genesis block allowed (chain is empty)");
            return Ok(());
        }

        // For non-genesis blocks, must have at least one parent
        if block.header.parent_hashes.is_empty() {
            return Err(crate::error::BlockchainError::InvalidBlock(
                "Non-genesis block must have at least one parent".to_string(),
            ));
        }

        // Validate timestamp - allow historical blocks but reject obviously invalid ones
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Allow 10 minutes into the future (clock skew)
        if block.header.timestamp > current_time + 600 {
            return Err(crate::error::BlockchainError::Validation(
                "Block timestamp too far in future".to_string(),
            ));
        }

        // Must be after 2020
        if block.header.timestamp < 1577836800 {
            return Err(crate::error::BlockchainError::Validation(
                "Block timestamp too old".to_string(),
            ));
        }

        // NOTE: During sync, we SKIP the median timestamp check
        // This allows syncing historical blocks from peers
        // The PoW verification ensures block integrity

        Ok(())
    }

    /// Validate block structure (number, timestamp, etc.)
    fn validate_block_structure(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        // Check block size without allocating the full buffer (DoS protection)
        let block_size = bincode::serialized_size(block)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?
            as usize;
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
        match bincode::serialized_size(block) {
            Ok(size) => {
                if size > MAX_BLOCK_SIZE as u64 {
                    warn!(
                        "Block #{} rejected: size {} bytes exceeds max {} bytes",
                        block.header.block_number, size, MAX_BLOCK_SIZE
                    );
                    return Err(BlockValidationError::BlockSizeExceeded {
                        size: usize::try_from(size).unwrap_or(usize::MAX),
                        max: MAX_BLOCK_SIZE,
                    });
                }
            }
            Err(e) => {
                warn!(
                    "Block #{} rejected: serialization error: {}",
                    block.header.block_number, e
                );
                return Err(BlockValidationError::BlockSizeExceeded {
                    size: usize::MAX,
                    max: MAX_BLOCK_SIZE,
                });
            }
        }

        Ok(())
    }

    /// The checks a block from a peer must pass before it touches the chain or the
    /// orphan pool (H-1, H-2). None of them needs the block's parents: limits, a
    /// known stream, a difficulty at or above the stream's floor, the declared hash
    /// meeting the declared difficulty, the miner's signature, each transaction's
    /// hash recomputed from its body, and the block hash recomputed. Cheapest first. Recomputing a Stream B (Argon2d) hash takes about 30 ms on one core of a testnet node, so
    /// callers run this on a blocking thread, not while holding the chain.
    pub fn precheck_block(block: &Block) -> Result<(), BlockValidationError> {
        // Peers never send genesis: each node builds its own, and sync starts after it.
        if block.header.parent_hashes.is_empty() {
            return Err(BlockValidationError::NoParents);
        }
        if block.header.parent_hashes.len() > MAX_PARENT_HASHES {
            return Err(BlockValidationError::TooManyParentHashes {
                count: block.header.parent_hashes.len(),
                max: MAX_PARENT_HASHES,
            });
        }
        if block.header.stream_type == StreamType::StreamC {
            return Err(BlockValidationError::UnsupportedStream);
        }
        // One hash algorithm family. Changing it is a planned fork in code (I-3).
        if block.header.hash_version != crate::blockchain::block::HASH_VERSION_BLAKE3 {
            return Err(BlockValidationError::UnsupportedHashVersion(
                block.header.hash_version,
            ));
        }
        Self::validate_block_limits(block)?;
        // The consensus difficulty is never below the floor, whatever the ancestry.
        let floor = crate::pow::initial_difficulty(block.header.stream_type);
        if block.header.difficulty < floor {
            return Err(BlockValidationError::UnexpectedDifficulty {
                declared: block.header.difficulty,
                expected: floor,
            });
        }
        // Cheapest first: compare the declared hash to the target, then check the
        // signature, and only then recompute the hash (memory-hard on Stream B, H-2).
        if !crate::pow::meets_difficulty(&block.hash, block.header.difficulty) {
            return Err(BlockValidationError::InsufficientProofOfWork {
                difficulty: block.header.difficulty,
            });
        }
        Self::validate_pq_signature(block)?;
        Self::verify_tx_root(block)
    }

    /// `precheck_block`, keeping the block as a `CheckedBlock` if it passes.
    pub fn check_block(block: Block) -> Result<CheckedBlock, BlockValidationError> {
        Self::precheck_block(&block)?;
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
        // 1. Validate block limits (size, tx count)
        if !prechecked {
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
    pub fn expected_difficulty(
        &self,
        parent_hashes: &[crate::types::Hash],
        stream_type: crate::types::StreamType,
    ) -> Option<u64> {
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

    /// Base fee per gas a new block of `stream_type` with these parents must declare.
    ///
    /// Consensus rule: EIP-1559 over the newest block of the same stream in the past,
    /// found by the walk `expected_difficulty` uses. The base fee rises by up to 12.5%
    /// when that block declared more than half of `MAX_BLOCK_GAS`, falls when it
    /// declared less, and never goes below `MIN_BASE_FEE_PER_GAS`, which also applies
    /// when the past holds no block of the stream. Declared gas, not executed gas, so
    /// the rule is known before execution. Returns `None` when an ancestor is missing.
    pub fn expected_base_fee(
        &self,
        parent_hashes: &[crate::types::Hash],
        stream_type: crate::types::StreamType,
    ) -> Option<u128> {
        const MAX_VISITS: usize = 8 * (crate::pow::DAA_WINDOW + 1);

        let mut previous = None;
        self.walk_past_newest_first(parent_hashes, MAX_VISITS, |b| {
            if b.stream_type == stream_type && !b.is_genesis {
                previous = Some(b.hash);
                return false;
            }
            true
        })?;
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

    /// Validate the miner's ML-DSA-65 signature on the header.
    ///
    /// Mandatory for every non-genesis block. The signature must be ML-DSA-65, it must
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
        if pq_sig.account_type != crate::pqc::PqAccountType::Dilithium3 {
            return Err(BlockValidationError::InvalidMinerSignature(
                "header signatures must be ML-DSA-65".to_string(),
            ));
        }
        if BlockHeader::miner_key_hash_for(&pq_sig.public_key) != block.header.miner_key_hash {
            return Err(BlockValidationError::InvalidMinerSignature(
                "signature key does not match miner_key_hash".to_string(),
            ));
        }
        let signing_hash = block.header.calculate_signing_hash();
        if !crate::pqc::PqAccount::verify_signature(
            crate::pqc::SignaturePurpose::BlockHeader,
            &signing_hash,
            pq_sig,
        ) {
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
    ///
    /// Recurring payments are not executed here or anywhere else: their schedules
    /// are registered over RPC on one node, so running them in a block would give
    /// each node different balances and nonces. They need to become signed on-chain
    /// transactions first.
    async fn validate_and_process_transactions(
        &mut self,
        block: &Block,
        blue: bool,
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

        self.credit_coinbase(block, &applied, blue);

        Ok(())
    }

    /// Checks on a block's transactions that depend on the block alone, run when it
    /// arrives (D3b-3). The block may execute later, or more than once if the best
    /// tip changes branch, so whatever makes it invalid is found here, before it is
    /// stored: a transaction's signature, chain ID and bounds, a time lock the block
    /// has not reached, and multisig and privacy transactions, which this network
    /// does not accept in blocks. A failure is reported as `TransactionFailed`.
    fn check_block_transactions(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        use rayon::prelude::*;
        let chain_id = self.chain_id;
        let evm_enabled = self.evm_enabled;
        let allow_classical = self.allow_classical_signatures;
        let number = block.header.block_number;
        let timestamp = block.header.timestamp;
        let base_fee = block.header.base_fee_per_gas;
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
                let special = tx.multisig_signatures.is_some() || {
                    #[cfg(feature = "privacy")]
                    {
                        tx.privacy_data.is_some()
                    }
                    #[cfg(not(feature = "privacy"))]
                    {
                        false
                    }
                };
                let checked = if special {
                    Err(crate::error::BlockchainError::InvalidTransaction(
                        "Multisig and privacy transactions are not accepted in blocks"
                            .to_string(),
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

        // Privacy/multisig txs: full validation (stateless + stateful), any failure
        // fatal. Blocks carrying them are refused on arrival, so only direct callers
        // reach this.
        // Regular txs: stateful-only, the stateless checks ran when the block arrived.
        // They run in a layer of their own and are skipped if they fail.
        let is_special = tx.multisig_signatures.is_some() || {
            #[cfg(feature = "privacy")]
            {
                tx.privacy_data.is_some()
            }
            #[cfg(not(feature = "privacy"))]
            {
                false
            }
        };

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

        // The sponsor's rolling spend window is updated when the block commits.
        if let Some(sponsor) = tx.sponsor {
            self.with_overlay(|o| o.sponsor_spends.push((sponsor, charge.charged)));
        }

        Ok(Some(charge))
    }

    /// Check a regular transaction against the current state and execute it. Its
    /// writes go to the open transaction layer.
    async fn apply_regular_transaction(
        &mut self,
        tx: &Transaction,
        block: &Block,
    ) -> crate::error::BlockchainResult<FeeCharge> {
        self.validate_tx_stateful_only(tx, block.header.block_number)
            .await?;
        self.process_transaction(tx, block).await
    }

    /// Pay the block reward and the coinbase share of fees to `header.coinbase`, and
    /// count the rest of the fees as burned (D2). Every node does this while executing
    /// the block, so balances agree across nodes. Genesis pays nothing.
    /// Only `applied` transactions count, each by what it was charged: a skipped one
    /// paid no fee.
    ///
    /// A red block (Fork 3, `blue` false) mints nothing: no reward, and its coinbase
    /// share of fees is burned with the rest. Its transactions still apply. Paying
    /// the merging block instead, as Kaspa does, would pay miners to collect red
    /// blocks, which is the emission path the k-cluster rule closes.
    fn credit_coinbase(&self, block: &Block, applied: &[FeeCharge], blue: bool) {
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
        if !blue {
            burned = burned.saturating_add(coinbase_fees);
            coinbase_fees = 0;
        }
        let reward = if blue {
            crate::mining::get_block_reward(header.block_number, header.stream_type)
        } else {
            0
        };
        let payout = reward.saturating_add(coinbase_fees);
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

    /// Stateless checks for a regular (non-privacy, non-multisig) transaction.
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

        if !tx
            .verify_signature_for_consensus(current_block, allow_classical)
            .unwrap_or(false)
        {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                if tx.pq_signature.is_none() && !allow_classical {
                    "Only post-quantum (ML-DSA-65, SLH-DSA or SQIsign) signatures are accepted"
                        .to_string()
                } else {
                    "Invalid transaction signature".to_string()
                },
            ));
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

        // Sponsored fees are disabled: the sponsor never signed, and the policy registry
        // is node-local state, so nodes would disagree on validity.
        if tx.sponsor.is_some() {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Sponsored transactions are not supported".to_string(),
            ));
        }

        // The privacy pool is closed: nothing can be withdrawn from it yet, so a
        // transaction to it would lock the value for good.
        if tx.to == crate::privacy_pool::PRIVACY_POOL_ADDRESS {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "The privacy pool is closed".to_string(),
            ));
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

        Ok(())
    }

    /// Stateful-only validation for regular transactions.
    /// Assumes stateless checks (sig, hash, fee, bounds) were already done by verify_tx_stateless.
    async fn validate_tx_stateful_only(
        &self,
        tx: &Transaction,
        current_block: u64,
    ) -> crate::error::BlockchainResult<()> {
        // Enforce the sponsor's registered policy before checking balances.
        if let Some(ref sponsor) = tx.sponsor {
            // What earlier transactions of this block charged the sponsor is still in
            // the overlay, not in the registry's spend window. Count it against the cap.
            let pending_spend = self
                .block_overlay
                .lock()
                .as_ref()
                .map_or(0, |o| o.sponsor_spend(sponsor));
            self.sponsor_registry
                .check(sponsor, &tx.from, tx.fee, pending_spend, current_block)
                .map_err(|e| {
                    crate::error::BlockchainError::InvalidTransaction(format!(
                        "Sponsor policy violation: {}",
                        e
                    ))
                })?;
        }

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

        if let Some(sponsor) = tx.sponsor {
            let sponsor_balance = self.get_balance(sponsor);
            if sponsor_balance < tx.fee {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Insufficient sponsor balance: sponsor has {}, needs {} (fee)",
                    sponsor_balance, tx.fee
                )));
            }
        } else {
            let total_required = tx.value.saturating_add(tx.fee);
            if sender_balance < total_required {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Insufficient balance: have {}, need {} (value: {} + fee: {})",
                    sender_balance, total_required, tx.value, tx.fee
                )));
            }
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
        // For privacy transactions, validate zk-SNARK proof instead of signature
        #[cfg(feature = "privacy")]
        {
            if let Some(ref privacy_tx) = tx.privacy_data {
                return self.validate_privacy_transaction(tx, privacy_tx).await;
            }
        }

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

        // Check balance: For gasless transactions, sponsor pays fee; sender pays value
        // For regular transactions, sender pays both value and fee
        let sender_balance = self.get_balance(tx.from);
        let sender_required = tx.value; // Sender always pays the value

        if sender_balance < sender_required {
            return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                "Insufficient balance: have {}, need {} (value)",
                sender_balance, sender_required
            )));
        }

        // Check sponsor balance for gasless transactions
        if let Some(sponsor) = tx.sponsor {
            let sponsor_balance = self.get_balance(sponsor);
            if sponsor_balance < tx.fee {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Insufficient sponsor balance: sponsor has {}, needs {} (fee)",
                    sponsor_balance, tx.fee
                )));
            }
        } else {
            // Regular transaction: sender pays both value and fee
            let total_required = tx.value.saturating_add(tx.fee);
            if sender_balance < total_required {
                return Err(crate::error::BlockchainError::InvalidTransaction(format!(
                    "Insufficient balance: have {}, need {} (value: {} + fee: {})",
                    sender_balance, total_required, tx.value, tx.fee
                )));
            }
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

    /// Validate privacy transaction (zk-SNARK proof)
    #[cfg(feature = "privacy")]
    async fn validate_privacy_transaction(
        &self,
        _tx: &Transaction,
        privacy_tx: &crate::privacy::PrivacyTransaction,
    ) -> crate::error::BlockchainResult<()> {
        // Check if privacy manager is available
        let privacy_manager = self.privacy_manager.as_ref().ok_or_else(|| {
            crate::error::BlockchainError::InvalidTransaction(
                "Privacy manager not available".to_string(),
            )
        })?;

        // Verify zk-SNARK proof
        if privacy_tx.proof.is_empty() {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Privacy transaction missing proof".to_string(),
            ));
        }

        // Deserialize proof from transaction
        let proof =
            crate::privacy::PrivacyVerifier::deserialize_proof(&privacy_tx.proof).map_err(|e| {
                crate::error::BlockchainError::InvalidTransaction(format!(
                    "Failed to deserialize privacy proof: {}",
                    e
                ))
            })?;

        // Parse public inputs from transaction (convert bytes to field elements)
        use ark_bn254::Fr;
        use ark_ff::PrimeField;
        let public_inputs: Vec<Fr> = privacy_tx
            .public_inputs
            .iter()
            .map(|input_bytes| {
                let mut bytes = [0u8; 32];
                if input_bytes.len() >= 32 {
                    bytes.copy_from_slice(&input_bytes[..32]);
                } else {
                    bytes[..input_bytes.len()].copy_from_slice(input_bytes);
                }
                Fr::from_le_bytes_mod_order(&bytes)
            })
            .collect();

        // Verify the proof using the privacy manager
        let proof_valid = {
            let manager = privacy_manager.read().await;
            manager.verify_proof(&proof, &public_inputs).await
        };

        if !proof_valid {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Privacy proof verification failed".to_string(),
            ));
        }

        // Extract nullifier from public inputs
        let nullifier =
            crate::privacy::PrivacyManager::extract_nullifier(privacy_tx).ok_or_else(|| {
                crate::error::BlockchainError::InvalidTransaction(
                    "Could not extract nullifier from privacy transaction".to_string(),
                )
            })?;

        // Check if nullifier is already spent (prevent double-spending)
        let nullifier_spent = {
            let manager = privacy_manager.read().await;
            manager.is_nullifier_spent(&nullifier).await
        };

        if nullifier_spent {
            return Err(crate::error::BlockchainError::InvalidTransaction(
                "Nullifier already spent (double-spend attempt)".to_string(),
            ));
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

        // Handle privacy transactions differently
        #[cfg(feature = "privacy")]
        {
            if let Some(ref privacy_tx) = tx.privacy_data {
                // Privacy transactions pay no fee.
                return self
                    .process_privacy_transaction(tx, privacy_tx)
                    .await
                    .map(|()| FeeCharge::default());
            }
        }

        // Handle EVM transactions (deployments + calls)
        if !tx.data.is_empty() && self.evm_enabled {
            if let Some(ref executor) = self.evm_executor {
                debug!("EVM data detected - executing transaction");
                // The EVM reads and writes state through the block overlay, so it sees
                // what earlier transactions in this block did (D3a).
                let env = self.evm_block_env(&block.header);
                // The EVM runs on what the gas limit leaves after the signature check;
                // validation made sure that is at least 21,000.
                let surcharge = signature_surcharge(tx);
                let evm_tx = if surcharge > 0 {
                    std::borrow::Cow::Owned(Transaction {
                        gas_limit: tx.gas_limit.saturating_sub(surcharge),
                        ..tx.clone()
                    })
                } else {
                    std::borrow::Cow::Borrowed(tx)
                };
                let result = executor
                    .execute_in_block(&evm_tx, &env, &BlockView(&*self))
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
                let price = crate::mining::effective_gas_price(tx, block.header.base_fee_per_gas);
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

        // Native transfer. The sender pays the value; the sponsor (gasless) or the
        // sender pays 21,000 gas plus the signature surcharge (or the whole gas limit,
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

        if let Some(sponsor) = tx.sponsor {
            // Gasless transaction: sponsor pays fee
            let sponsor_balance = self.get_balance(sponsor);
            if sponsor_balance < charge.charged {
                return Err(crate::error::BlockchainError::InvalidTransaction(
                    "Insufficient sponsor balance for transaction fee".to_string(),
                ));
            }
            self.with_overlay(|o| o.balances.insert(sponsor, sponsor_balance - charge.charged));
        } else {
            // Regular transaction: sender also pays fee
            if new_from_balance < charge.charged {
                return Err(crate::error::BlockchainError::InvalidTransaction(
                    "Insufficient balance for transaction fee".to_string(),
                ));
            }
            new_from_balance -= charge.charged;
        }
        self.with_overlay(|o| o.balances.insert(tx.from, new_from_balance));

        if tx.to != Address([0u8; 20]) {
            let new_to_balance = self.get_balance(tx.to) + tx.value;
            self.with_overlay(|o| o.balances.insert(tx.to, new_to_balance));
        }

        // Privacy pool: if the recipient is the pool address, register the commitment.
        // The balance transfer above already credited the pool address; the commitment
        // is registered, at this block's height, once the block is committed and
        // accepted, so the depositor can withdraw later.
        if tx.to == crate::privacy_pool::PRIVACY_POOL_ADDRESS && tx.data.len() == 32 {
            let mut commitment_bytes = [0u8; 32];
            commitment_bytes.copy_from_slice(&tx.data[0..32]);
            let commitment = crate::types::Hash(commitment_bytes);
            self.with_overlay(|o| o.pool_deposits.push(commitment));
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

    /// Process privacy transaction
    #[cfg(feature = "privacy")]
    async fn process_privacy_transaction(
        &mut self,
        _tx: &Transaction,
        privacy_tx: &crate::privacy::PrivacyTransaction,
    ) -> crate::error::BlockchainResult<()> {
        // Privacy transactions hide sender, receiver, and amount
        // We only process the nullifier (mark as spent) and commitment (add to tree)

        if let Some(ref privacy_manager) = self.privacy_manager {
            // Extract nullifier from public inputs
            if let Some(nullifier) = crate::privacy::PrivacyManager::extract_nullifier(privacy_tx) {
                // Use tokio runtime to handle async call from sync context
                {
                    // Add nullifier to nullifier set (mark as spent to prevent double-spend)
                    let _ = {
                        let manager = privacy_manager.read().await;
                        manager.add_nullifier(nullifier).await
                    };
                    // Note: If adding nullifier fails, validation already passed
                    // This could indicate a race condition which should be rare
                }
            }

            // Privacy transactions don't update balances directly
            // Balances are managed through commitments and nullifiers
        }

        Ok(())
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
        if tx.multisig_signatures.is_some() {
            return Err(multisig_unsupported());
        }
        #[cfg(feature = "privacy")]
        if tx.privacy_data.is_some() {
            return Ok(());
        }
        // Height 1: a mempool transaction is never a genesis system transaction.
        Self::verify_tx_stateless(
            tx,
            self.chain_id,
            self.evm_enabled,
            1,
            self.allow_classical_signatures,
        )
    }

    /// Clone of the lock-free accounts map for direct RPC balance/nonce queries.
    /// Callers MUST NOT use this to make decisions that affect consensus — for
    /// authoritative state during block validation use `get_balance` / `get_nonce`
    /// with the write lock already held.
    pub fn accounts_arc(&self) -> Arc<DashMap<Address, AccountState>> {
        Arc::clone(&self.accounts)
    }

    /// Shared handle to the gas sponsorship registry.
    /// RPC server uses this to register/query policies without taking a write lock.
    pub fn sponsor_registry(&self) -> Arc<crate::gas_sponsorship::SponsorRegistry> {
        Arc::clone(&self.sponsor_registry)
    }

    /// Shared handle to the privacy pool.
    pub fn privacy_pool(&self) -> Arc<tokio::sync::RwLock<crate::privacy_pool::PrivacyPool>> {
        Arc::clone(&self.privacy_pool)
    }

    /// Set the chain ID for EIP-155 replay protection
    pub fn set_chain_id(&mut self, chain_id: u64) {
        self.chain_id = chain_id;
    }

    /// Set the ZK verifying key for state transition proof verification
    #[cfg(feature = "privacy")]
    pub fn set_zk_verifying_key(&mut self, vk: Arc<ark_groth16::VerifyingKey<ark_bn254::Bn254>>) {
        self.zk_verifying_key = Some(vk);
    }

    /// Set whether to enforce ZK proof validation (hard rejection on invalid/missing proofs)
    pub fn set_zk_enforce(&mut self, enforce: bool) {
        self.zk_enforce = enforce;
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

    /// Get block by hash — O(1) via index.
    pub fn get_block_by_hash(&self, hash: &crate::types::Hash) -> Option<Block> {
        let blocks_data = self.blocks_read();
        if let Some(&idx) = blocks_data.block_by_hash.get(hash) {
            return Some(blocks_data.blocks[idx].clone());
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
            None => self.blocks_read().blocks.last().cloned(),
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

    /// Get block by number — O(1) via index.
    pub fn get_block_by_number(&self, number: u64) -> Option<Block> {
        let blocks_data = self.blocks_read();
        blocks_data
            .block_by_number
            .get(&number)
            .map(|&idx| blocks_data.blocks[idx].clone())
    }

    /// Get all blocks (safe to call from both async and sync contexts)
    pub fn get_blocks(&self) -> Vec<Block> {
        let blocks_data = self.blocks_read();
        blocks_data.blocks.clone()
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
        blocks_data.blocks[start..].to_vec()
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
        let block = blocks_data.blocks[block_idx].clone();
        let tx = block.transactions[tx_idx].clone();
        Some((block, tx, tx_idx))
    }

    /// Get blocks from storage with block_number >= from_block, sorted by block_number, limited to count
    ///
    /// This is used by the sync server to serve historical blocks that may not be in the in-memory cache.
    /// It queries the persistent storage (sled) directly to get blocks by number range.
    pub fn get_blocks_from_storage(&self, from_block: u64, count: usize) -> Vec<Block> {
        if let Some(db) = &self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);
            match block_store.get_blocks_from_number(from_block, count) {
                Ok(blocks) => return blocks,
                Err(e) => {
                    error!("Failed to get blocks from storage: {}", e);
                    return Vec::new();
                }
            }
        }
        // If no storage, fall back to in-memory (shouldn't happen in production)
        let blocks_data = self.blocks_read();
        blocks_data
            .blocks
            .iter()
            .filter(|b| b.header.block_number >= from_block)
            .take(count)
            .cloned()
            .collect()
    }

    /// Check if persistent storage (sled) has any blocks
    ///
    /// This is used during genesis creation to prevent recreating genesis
    /// when in-memory blocks are empty but sled still has data.
    /// Returns true if sled storage exists and contains at least one block.
    pub fn has_blocks_in_storage(&self) -> bool {
        if let Some(db) = &self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);
            match block_store.has_any_block() {
                Ok(found) => return found,
                Err(e) => {
                    error!("Failed to check blocks in storage: {}", e);
                    return false;
                }
            }
        }
        false
    }

    /// Get the number of blocks in persistent storage (sled)
    ///
    /// This is used during fork detection to verify that sled storage
    /// has finished loading before clearing the chain for resync.
    /// Returns 0 if sled storage doesn't exist or on error.
    pub fn get_storage_block_count(&self) -> usize {
        if let Some(db) = &self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);
            match block_store.get_all_blocks() {
                Ok(blocks) => return blocks.len(),
                Err(e) => {
                    error!("Failed to count blocks in storage: {}", e);
                    return 0;
                }
            }
        }
        0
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
        // If Verkle is enabled, it is the canonical source - update it first
        if let Some(ref mut verkle) = self.verkle_state {
            verkle.set_balance(address, balance);
        } else {
            // Verkle not enabled - use DashMap
            // Get existing nonce or default to 0
            let nonce = self.accounts.get(&address).map(|a| a.nonce).unwrap_or(0);
            self.accounts
                .insert(address, AccountState { balance, nonce });
        }

        // Persist balance (for recovery and non-Verkle mode)
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);
            state_store.put_balance(&address, balance)?;
        }

        Ok(())
    }

    /// Apply genesis allocations from config (only on fresh chain with block height 0)
    /// Each allocation is a hex address and balance in base units
    /// Allocations must be sorted by address for deterministic state hash
    pub fn apply_genesis_allocations(
        &mut self,
        allocations: &[crate::types::GenesisAllocation],
    ) -> Result<(), String> {
        // Track total allocation for supply validation
        let mut total_allocation: u128 = 0;

        for alloc in allocations {
            // Use the validation method from GenesisAllocation
            if let Err(e) = alloc.validate() {
                return Err(format!("Validation failed for '{}': {}", alloc.address, e));
            }

            // Decode hex address
            let address = alloc
                .address_bytes()
                .map_err(|e| format!("Failed to parse address '{}': {}", alloc.address, e))?;

            // Balance is already u128, no parsing needed
            let balance: u128 = alloc.balance;

            // Accumulate total allocation
            total_allocation = total_allocation
                .checked_add(balance)
                .ok_or_else(|| "Total allocation overflow".to_string())?;

            // Set the balance using existing method
            self.set_balance(address, balance)
                .map_err(|e| format!("Failed to set genesis balance: {}", e))?;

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

    /// Set nonce for an address
    /// Set privacy manager
    #[cfg(feature = "privacy")]
    pub fn set_privacy_manager(
        &mut self,
        manager: Arc<tokio::sync::RwLock<crate::privacy::PrivacyManager>>,
    ) {
        self.privacy_manager = Some(manager);
    }

    /// Set nonce for an address (uses DashMap for lock-free writes)
    pub fn set_nonce(
        &mut self,
        address: Address,
        nonce: u64,
    ) -> crate::error::BlockchainResult<()> {
        // If Verkle is enabled, it is the canonical source - update it first
        if let Some(ref mut verkle) = self.verkle_state {
            verkle.set_nonce(address, nonce);
        } else {
            // Verkle not enabled - use DashMap
            // Get existing balance or default to 0
            let balance = self.accounts.get(&address).map(|a| a.balance).unwrap_or(0);
            self.accounts
                .insert(address, AccountState { balance, nonce });
        }

        // Persist nonce (for recovery and non-Verkle mode)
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

    /// Committed balance for an address, ignoring any executing block.
    fn base_balance(&self, address: Address) -> u128 {
        // If Verkle is enabled, it is the canonical source of truth
        if let Some(ref verkle) = self.verkle_state {
            return verkle.get_balance(address);
        }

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
                    self.accounts.insert(
                        address,
                        AccountState {
                            balance,
                            nonce: self.base_nonce(address),
                        },
                    );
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
        // If Verkle is enabled, it is the canonical source of truth
        if let Some(ref verkle) = self.verkle_state {
            return verkle.get_nonce(address);
        }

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
                    self.accounts
                        .insert(address, AccountState { balance, nonce });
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
        // Use blocking_read since this is a sync method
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

        // If Verkle is enabled, get from Verkle state
        if let Some(ref verkle) = self.verkle_state {
            for (addr, (balance, nonce)) in verkle.get_all_accounts() {
                result.insert(addr, (balance, nonce));
            }
            return result;
        }

        // Otherwise, iterate through DashMap (in-memory accounts)
        for entry in self.accounts.iter() {
            result.insert(*entry.key(), (entry.value().balance, entry.value().nonce));
        }

        // Also check database for accounts not in cache
        if let Some(db) = &self.database {
            use crate::storage::StateStore;
            let state_store = StateStore::new(db);

            // Scan database for balance: prefixed keys
            for (key, _) in db.scan_prefix("balance:") {
                let key_str = String::from_utf8_lossy(&key);
                if let Some(addr_hex) = key_str.strip_prefix("balance:") {
                    if let Ok(addr_bytes) = hex::decode(addr_hex) {
                        if addr_bytes.len() == 20 {
                            let mut addr_arr = [0u8; 20];
                            addr_arr.copy_from_slice(&addr_bytes);
                            let addr = Address(addr_arr);
                            if !result.contains_key(&addr) {
                                let balance =
                                    state_store.get_balance(&addr).ok().flatten().unwrap_or(0);
                                let nonce =
                                    state_store.get_nonce(&addr).ok().flatten().unwrap_or(0);
                                result.insert(addr, (balance, nonce));
                            }
                        }
                    }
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
    /// only the blocks in the window.
    pub fn get_tps(&self, duration_seconds: u64) -> f64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let since = now.saturating_sub(duration_seconds);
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

    /// Up to `count` blocks numbered `from_block` or higher, lowest number first
    /// (ties in the order they were added). Reads only the blocks it returns.
    pub fn blocks_from_number(&self, from_block: u64, count: usize) -> Vec<Block> {
        let blocks_data = self.blocks_read();
        blocks_data
            .by_number
            .range((from_block, 0)..)
            .take(count)
            .map(|&(_, idx)| blocks_data.blocks[idx].clone())
            .collect()
    }

    /// Up to `count` blocks of a stream, highest block number first (ties in the
    /// order they were added).
    pub fn latest_stream_blocks(&self, stream: StreamType, count: usize) -> Vec<Block> {
        let blocks_data = self.blocks_read();
        blocks_data.by_stream[stream_slot(stream)]
            .iter()
            .take(count)
            .map(|&(_, idx)| blocks_data.blocks[idx].clone())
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

    /// Get a reference to the database (for sled-level block deletion during pruning)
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

    /// Delete a block from sled storage by hash (for red block pruning)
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

    /// Get state root (Verkle tree root hash)
    pub fn state_root(&self) -> Option<crate::types::Hash> {
        self.verkle_state.as_ref().map(|v| v.state_root())
    }

    /// Get balance with proof (for light clients)
    pub fn get_balance_with_proof(
        &self,
        address: Address,
    ) -> Option<(u128, crate::verkle::StateProof)> {
        self.verkle_state.as_ref().and_then(|verkle| {
            let (balance, proof, root) = verkle.get_balance_with_proof(address);
            let mut value = Vec::with_capacity(24);
            value.extend_from_slice(&balance.to_le_bytes());
            value.extend_from_slice(&verkle.get_nonce(address).to_le_bytes());
            Some((
                balance,
                crate::verkle::StateProof::new(address, value, proof, root),
            ))
        })
    }

    /// Get nonce with proof (for light clients)
    pub fn get_nonce_with_proof(
        &self,
        address: Address,
    ) -> Option<(u64, crate::verkle::StateProof)> {
        self.verkle_state.as_ref().and_then(|verkle| {
            let (nonce, proof, root) = verkle.get_nonce_with_proof(address);
            let mut value = Vec::with_capacity(24);
            value.extend_from_slice(&verkle.get_balance(address).to_le_bytes());
            value.extend_from_slice(&nonce.to_le_bytes());
            Some((
                nonce,
                crate::verkle::StateProof::new(address, value, proof, root),
            ))
        })
    }

    /// Check if Verkle tree is enabled
    pub fn is_verkle_enabled(&self) -> bool {
        self.verkle_state.is_some()
    }

    /// Retrieve a persisted transaction receipt from sled.
    pub fn get_tx_receipt(&self, tx_hash: &crate::types::Hash) -> Option<TxReceipt> {
        let db = self.database.as_ref()?;
        let key = make_key(crate::storage::key_prefix::RECEIPT, &tx_hash.0);
        match db.get_raw(&key) {
            Ok(Some(bytes)) => bincode::deserialize::<TxReceipt>(&bytes).ok(),
            _ => None,
        }
    }
}
