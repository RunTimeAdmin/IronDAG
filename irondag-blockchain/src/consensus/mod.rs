//! GhostDAG Consensus Implementation
//!
//! Full GhostDAG (BlockDAG) consensus algorithm based on Kaspa's protocol.
//! Orders blocks in a DAG structure using blue score calculation.

pub mod kcluster;
pub mod order;
pub mod storage;

use crate::blockchain::Block;
use crate::storage::Database;
use crate::types::Hash;
use order::{CanonicalDag, DagNode};
use std::sync::Arc;
use tracing::{debug, info, warn};

/// GhostDAG consensus engine
///
/// Holds the node's one block DAG (`CanonicalDag`), which owns colouring, work,
/// score and tips; every consensus answer here reads from it. Block bodies live
/// in hybrid storage:
/// - Hot DAG (recent blocks) in RAM for fast access
/// - Finalized blocks on disk (sled database)
/// - Prevents memory exhaustion at scale
pub struct GhostDAG {
    // Most tips a miner names as parents (the `ghostdag_k` setting). Not the
    // k-cluster parameter of Fork 3, which is a consensus constant.
    max_parents: usize,

    // Hybrid storage (hot cache + disk) - ONLY source of block data
    storage: storage::HybridDagStorage,

    // Every block's header fields, colour, work, score and the tip set.
    dag: CanonicalDag,
}

impl GhostDAG {
    /// Create new GhostDAG (in-memory only, for backward compatibility)
    /// Uses default K=4
    pub fn new() -> Self {
        Self::with_k(4)
    }

    /// Create GhostDAG with specific K parameter
    ///
    /// # Arguments
    /// * `k` - most parents a miner names (1-64), the `ghostdag_k` setting.
    ///   - K=4 is standard (Kaspa default)
    ///   - Higher K = more parallelism, slower convergence
    ///   - Lower K = faster convergence, less parallelism
    ///
    /// # Panics
    /// Panics if K is not in range [1, 64]
    pub fn with_k(k: usize) -> Self {
        assert!(
            k >= 1 && k <= 64,
            "GhostDAG K must be between 1 and 64, got {}",
            k
        );
        Self {
            max_parents: k,
            storage: storage::HybridDagStorage::new(Default::default()),
            dag: CanonicalDag::default(),
        }
    }

    /// Create GhostDAG with database (hybrid storage)
    /// Uses default K=4
    /// Builds the DAG from the blocks stored in the database
    pub fn with_database(database: Arc<Database>) -> Self {
        Self::with_database_and_k(database, 4)
    }

    /// Create GhostDAG with database and specific K parameter
    ///
    /// # Arguments
    /// * `database` - Database for persistent storage
    /// * `k` - most parents a miner names (1-64), the `ghostdag_k` setting
    ///
    /// # Panics
    /// Panics if K is not in range [1, 64]
    pub fn with_database_and_k(database: Arc<Database>, k: usize) -> Self {
        assert!(
            k >= 1 && k <= 64,
            "GhostDAG K must be between 1 and 64, got {}",
            k
        );
        let config = storage::DagStorageConfig {
            hot_cache_size: 1000,
            finalized_depth: 500,
            confirmations_for_checkpoint: 100, // Finality depth (`get_finalized_block_hash`)
        };
        let storage = storage::HybridDagStorage::with_database(database, config);

        // The DAG holds every stored block, in any order (`CanonicalDag::new`).
        let dag = match storage.get_all_blocks() {
            Ok(blocks) => {
                let dag = CanonicalDag::new(blocks.iter().map(DagNode::of));
                if !dag.is_empty() {
                    info!("[GhostDAG] Built the DAG from {} stored blocks", dag.len());
                }
                dag
            }
            Err(e) => {
                warn!(
                    "[GhostDAG] Failed to read stored blocks: {}, starting empty",
                    e
                );
                CanonicalDag::default()
            }
        };

        Self {
            max_parents: k,
            storage,
            dag,
        }
    }

    /// The block DAG: colour, work, score, tips and the canonical order.
    pub fn dag(&self) -> &CanonicalDag {
        &self.dag
    }

    /// The block DAG, for the chain's accept path.
    pub(crate) fn dag_mut(&mut self) -> &mut CanonicalDag {
        &mut self.dag
    }

    /// Replace the DAG, for a chain that built it from its own stored blocks.
    pub(crate) fn set_dag(&mut self, dag: CanonicalDag) {
        self.dag = dag;
    }

    /// The most tips a miner names as parents.
    pub fn max_parents(&self) -> usize {
        self.max_parents
    }

    /// Add a block to storage and the DAG. Adding a block already in the DAG
    /// stores it and changes nothing else (the chain's accept path inserts first).
    ///
    /// CRITICAL: Block data is ONLY stored in `storage`, not in this struct.
    /// This prevents double-booking memory.
    ///
    /// PERF: Takes &Block reference to avoid expensive clone of transaction data.
    pub fn add_block(&mut self, block: &Block) -> crate::error::BlockchainResult<()> {
        let (hash, node) = DagNode::of(block);

        // A block that a block already here names as a parent arrived after it.
        // The DAG counts a block's past when it is inserted, so it is built again.
        let late = !self.dag.contains(&hash) && !self.storage.get_children(&hash)?.is_empty();

        // Add to hybrid storage (ONLY place block data is stored)
        // PERF: Storage receives &Block to avoid redundant clone
        self.storage.add_block(block)?;

        // Build parent-child relationships (stored in storage, not here)
        for parent_hash in &block.header.parent_hashes {
            let mut existing_children = self.storage.get_children(parent_hash)?;
            if !existing_children.contains(&hash) {
                existing_children.push(hash);
                self.storage.set_children(*parent_hash, existing_children);
            }
        }
        // New block has no children yet; ensure get_children(hash) returns [] until someone uses us as parent
        self.storage.set_children(hash, vec![]);

        if late {
            let nodes = std::mem::take(&mut self.dag).into_nodes();
            self.dag = CanonicalDag::new(nodes.chain([(hash, node)]));
        } else {
            self.dag.insert(hash, node);
        }
        Ok(())
    }

    /// Build the DAG again from its blocks, parents first. For recovery; costs
    /// time linear in the DAG.
    pub fn rebuild_from_scratch(&mut self) -> crate::error::BlockchainResult<()> {
        let nodes = std::mem::take(&mut self.dag).into_nodes();
        self.dag = CanonicalDag::new(nodes);
        Ok(())
    }

    /// Every block in fork-choice order, best first: most cumulative work, then
    /// blue score, older timestamp, lower hash. Blocks storage no longer holds
    /// are left out.
    ///
    /// Note: Returns owned blocks since storage may return from disk.
    pub fn get_ordered_blocks(&self) -> crate::error::BlockchainResult<Vec<Block>> {
        let mut blocks = Vec::new();
        for hash in self.dag.ranked() {
            if let Some(block) = self.storage.get_block(&hash)? {
                blocks.push(block);
            }
        }
        Ok(blocks)
    }

    /// Get blue score for a block
    pub fn get_blue_score(&self, hash: &Hash) -> Option<u64> {
        self.dag.score(hash)
    }

    /// Cumulative work of the block: its own work and that of its whole blue past
    /// (Fork 1). This is what fork choice ranks by.
    pub fn get_blue_work(&self, hash: &Hash) -> Option<u128> {
        self.dag.work(hash)
    }

    /// Finality depth for "finalized" block (blocks with this many confirmations). Uses config or 1.
    fn finality_depth(&self) -> usize {
        let n = self.storage.confirmations_for_checkpoint();
        if n > 0 {
            n
        } else {
            1
        }
    }

    /// Hash of the finalized tip: the block with `finality_depth` blocks ranked
    /// above it by fork choice. None if not enough blocks.
    pub fn get_finalized_block_hash(&self) -> crate::error::BlockchainResult<Option<Hash>> {
        Ok(self.dag.ranked().nth(self.finality_depth()))
    }

    /// Block number of the finalized tip (for RPC "finalized" / "safe" tags). None if not enough blocks.
    pub fn get_finalized_block_number(&self) -> crate::error::BlockchainResult<Option<u64>> {
        let hash = self.get_finalized_block_hash()?;
        let Some(hash) = hash else {
            return Ok(None);
        };
        let block = self.storage.get_block(&hash)?;
        Ok(block.map(|b| b.header.block_number))
    }

    /// Prune old red blocks from the DAG to bound memory usage.
    /// Should be called periodically (e.g., every 100 blocks) from the blockchain layer.
    pub fn prune_old_blocks(&mut self, current_height: u64) {
        let finality_depth = 100; // Match FINALITY_DEPTH constant
        let pruned = self
            .storage
            .prune_red_blocks(current_height, finality_depth);
        if pruned > 0 {
            debug!(
                "GhostDAG: pruned {} old red blocks at height {}",
                pruned, current_height
            );
        }
    }

    /// Clear all GhostDAG state (used during full resync)
    pub fn clear(&mut self) {
        self.dag = CanonicalDag::default();
        self.storage.clear();
    }

    /// Get total number of blocks in DAG
    ///
    /// Note: This returns the count from hot cache only.
    /// For total count including disk, we'd need to query storage.
    pub fn get_block_count(&self) -> usize {
        self.storage.get_hot_blocks().len()
    }

    /// Get number of blue blocks
    pub fn get_blue_block_count(&self) -> usize {
        self.dag.blue_count()
    }

    /// Get number of red blocks
    pub fn get_red_block_count(&self) -> usize {
        self.dag.len() - self.dag.blue_count()
    }

    /// Get DAG statistics
    ///
    /// Note: block, transaction and size totals come from the hot cache only, for
    /// performance. Blue and red counts cover the whole DAG.
    pub fn get_stats(&self) -> DAGStats {
        let hot_blocks = self.storage.get_hot_blocks();
        let total_blocks = hot_blocks.len();

        let total_txs: usize = hot_blocks.values().map(|b| b.transactions.len()).sum();

        let total_size: usize = hot_blocks
            .values()
            .map(|b| {
                // Approximate block size
                std::mem::size_of::<Block>()
                    + b.transactions.len() * std::mem::size_of::<crate::blockchain::Transaction>()
            })
            .sum();

        DAGStats {
            total_blocks,
            blue_blocks: self.get_blue_block_count(),
            red_blocks: self.get_red_block_count(),
            total_transactions: total_txs,
            total_size_bytes: total_size,
            avg_block_size: total_size.checked_div(total_blocks).unwrap_or(0),
            avg_txs_per_block: if total_blocks == 0 {
                0.0
            } else {
                total_txs as f64 / total_blocks as f64
            },
        }
    }

    /// Whether `add_block` writes the block itself to `database`.
    pub fn stores_blocks_in(&self, database: &Arc<crate::storage::Database>) -> bool {
        self.storage.uses_database(database)
    }

    /// Get block by hash
    ///
    /// Returns block from storage (hot cache or disk).
    pub fn get_block(&self, hash: &Hash) -> crate::error::BlockchainResult<Option<Block>> {
        self.storage.get_block(hash)
    }

    /// Check if block is in blue set
    pub fn is_blue(&self, hash: &Hash) -> bool {
        self.dag.is_blue(hash)
    }

    /// Check if block is in red set
    pub fn is_red(&self, hash: &Hash) -> bool {
        self.dag.contains(hash) && !self.dag.is_blue(hash)
    }

    /// Current DAG tips (blocks with no children), heaviest first.
    ///
    /// Returns up to `max_parents` tips ranked by fork choice: most cumulative
    /// work, then blue score, timestamp and hash. Empty for an empty DAG. Reads
    /// the DAG's tip set, as `Blockchain::ranked_tips` does.
    pub fn get_tips(&self) -> Vec<Hash> {
        self.dag.ranked_tips(self.max_parents)
    }
}

/// DAG statistics
#[derive(Debug, Clone)]
pub struct DAGStats {
    pub total_blocks: usize,
    pub blue_blocks: usize,
    pub red_blocks: usize,
    pub total_transactions: usize,
    pub total_size_bytes: usize,
    pub avg_block_size: usize,
    pub avg_txs_per_block: f64,
}
