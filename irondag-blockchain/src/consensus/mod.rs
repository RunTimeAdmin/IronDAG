//! GhostDAG Consensus Implementation
//!
//! Full GhostDAG (BlockDAG) consensus algorithm based on Kaspa's protocol.
//! Orders blocks in a DAG structure using blue score calculation.

pub mod kcluster;
pub mod order;
pub mod storage;
// #[cfg(test)]
// mod tests_storage; // TODO: Fix imports

use crate::blockchain::Block;
use crate::storage::Database;
use crate::types::Hash;
use order::DagNode;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tracing::{debug, info, warn};

/// GhostDAG consensus engine
///
/// Now uses hybrid storage:
/// - Hot DAG (recent blocks) in RAM for fast access
/// - Finalized blocks on disk (sled database)
/// - Prevents memory exhaustion at scale
///
/// CRITICAL: This struct is stateless regarding block data.
/// All block data comes from `storage` to prevent double-booking memory.
pub struct GhostDAG {
    // DAG security parameter K (max parents per block, tips selection)
    // Controls tradeoff between parallelism and convergence speed
    // Higher K = more parallelism but slower block ordering finality
    k: usize,

    // Hybrid storage (hot cache + disk) - ONLY source of block data
    storage: storage::HybridDagStorage,

    // Consensus state (lightweight, doesn't store block data)
    genesis_hash: Option<Hash>,     // Cached genesis block hash
    blue_set: HashSet<Hash>,        // Blue blocks (selected for consensus)
    red_set: HashSet<Hash>,         // Red blocks (not selected)
    blue_score: HashMap<Hash, u64>, // Blue score for each block
    // Cumulative work of each blue block: its own work and that of its whole blue
    // past (Fork 1, `order::cumulative_work`). Fork choice (tips, ordering,
    // finality) ranks by this, not by block count.
    blue_work: HashMap<Hash, u128>,
    // Header fields of retained blocks, so the work rule (parents, stream,
    // difficulty) and the sort comparator (timestamp) need no disk reads
    nodes: HashMap<Hash, DagNode>,
    ordering: Vec<Hash>,            // Final block ordering
    checkpoint_stale_rebuilt: bool, // Guard: stale-checkpoint BFS rebuild fires at most once per session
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
    /// * `k` - DAG security parameter (1-64). Controls max parents and tips selection.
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
            k,
            storage: storage::HybridDagStorage::new(Default::default()),
            genesis_hash: None,
            blue_set: HashSet::new(),
            red_set: HashSet::new(),
            blue_score: HashMap::new(),
            blue_work: HashMap::new(),
            nodes: HashMap::new(),
            checkpoint_stale_rebuilt: false,
            ordering: Vec::new(),
        }
    }

    /// Create GhostDAG with database (hybrid storage)
    /// Uses default K=4
    /// Attempts to load consensus state from checkpoint; falls back to empty state
    pub fn with_database(database: Arc<Database>) -> Self {
        Self::with_database_and_k(database, 4)
    }

    /// Create GhostDAG with database and specific K parameter
    ///
    /// # Arguments
    /// * `database` - Database for persistent storage
    /// * `k` - DAG security parameter (1-64)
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
            confirmations_for_checkpoint: 100, // Prune blocks with 100+ confirmations to bound hot DAG memory
        };

        // Extract finality_depth before config is moved
        let finality_depth = config.confirmations_for_checkpoint;

        let storage = storage::HybridDagStorage::with_database(database, config);

        // Try to load from checkpoint
        let (genesis_hash, blue_set, blue_score, ordering, _loaded_from_checkpoint) = match storage
            .load_checkpoint()
        {
            Ok(Some((genesis, blue_set, blue_scores, ordering))) => {
                info!("[GhostDAG] Loaded consensus state from checkpoint: {} blue blocks, {} scores, {} ordering",
                             blue_set.len(), blue_scores.len(), ordering.len());
                (genesis, blue_set, blue_scores, ordering, true)
            }
            Ok(None) => {
                info!("[GhostDAG] No checkpoint found, starting with empty state");
                (None, HashSet::new(), HashMap::new(), Vec::new(), false)
            }
            Err(e) => {
                warn!(
                    "[GhostDAG] Failed to load checkpoint: {}, starting fresh",
                    e
                );
                (None, HashSet::new(), HashMap::new(), Vec::new(), false)
            }
        };

        let mut ghostdag = Self {
            k,
            storage,
            genesis_hash,
            blue_set,
            red_set: HashSet::new(), // Red set is recomputed on demand
            blue_score,
            blue_work: HashMap::new(), // Not persisted; rebuilt from stored blocks below
            nodes: HashMap::new(),     // Filled below and as blocks are added
            ordering,
            checkpoint_stale_rebuilt: false,
        };

        // RECOVERY: If ordering is too short for finalization, rebuild from stored blocks.
        // This handles cases where checkpoint loading fails or returns empty/short ordering.
        let mut rebuilt = false;
        if ghostdag.ordering.len() <= finality_depth {
            match ghostdag.rebuild_ordering_from_storage() {
                Ok(count) if count > 0 => {
                    info!("[GhostDAG] Rebuilt ordering from {} stored blocks", count);
                    rebuilt = true;
                }
                Ok(_) => {
                    // No blocks in storage, nothing to rebuild
                }
                Err(e) => {
                    warn!("[GhostDAG] Failed to rebuild ordering from storage: {}", e);
                }
            }
        }

        // A rebuilt blue set has no scores yet; a loaded checkpoint keeps its own.
        if let Err(e) = ghostdag.recompute_blue_work(rebuilt) {
            warn!("[GhostDAG] Failed to rebuild cumulative work: {}", e);
        }

        ghostdag
    }

    /// Cumulative work of a block over the blue blocks ranked so far (Fork 1): its
    /// selected parent's work, plus the own work of every block in its merge set,
    /// plus its own. `CanonicalDag` calls the same function, so the two agree.
    fn cumulative_work(&self, block: &Block) -> u128 {
        order::cumulative_work(self, &DagNode::of(block).1)
    }

    /// Fork-choice order: most cumulative work first, then higher blue score,
    /// then older timestamp, then lower hash, so every node breaks ties alike.
    fn fork_choice_cmp(&self, a: &Hash, b: &Hash) -> std::cmp::Ordering {
        let work = |h: &Hash| self.blue_work.get(h).copied().unwrap_or(0);
        let score = |h: &Hash| self.blue_score.get(h).copied().unwrap_or(0);
        let time = |h: &Hash| self.nodes.get(h).map_or(0, |n| n.timestamp);
        work(b)
            .cmp(&work(a))
            .then_with(|| score(b).cmp(&score(a)))
            .then_with(|| time(a).cmp(&time(b)))
            .then_with(|| a.cmp(b))
    }

    /// Re-sort the whole ordering by fork choice.
    fn sort_ordering(&mut self) {
        let mut ordering = std::mem::take(&mut self.ordering);
        ordering.sort_by(|a, b| self.fork_choice_cmp(a, b));
        self.ordering = ordering;
    }

    /// Rebuild cumulative work for the blue set from stored blocks, then re-sort
    /// the ordering. Needed after loading a checkpoint, which does not persist work.
    /// Blocks older than the retained window count as zero work; comparing two
    /// tips stays exact while the blocks only one of them has in its past are
    /// still retained.
    ///
    /// With `rescore`, blue scores are rebuilt in the same parents-first pass: a
    /// block's score is its highest retained blue parent's plus one, or 1 with
    /// none. Every path that rebuilds the blue set asks for it, so a child's score
    /// always exceeds each parent's, which the work rule's walk
    /// (`order::merge_set_within`) relies on.
    fn recompute_blue_work(&mut self, rescore: bool) -> crate::error::BlockchainResult<()> {
        let mut blocks: HashMap<Hash, Block> = HashMap::new();
        for hash in &self.blue_set {
            if let Some(block) = self.storage.get_block(hash)? {
                blocks.insert(*hash, block);
            }
        }

        // Topological order within the retained blue blocks (parents first).
        let mut in_degree: HashMap<Hash, usize> = blocks
            .iter()
            .map(|(h, b)| {
                let n = b
                    .header
                    .parent_hashes
                    .iter()
                    .filter(|p| blocks.contains_key(*p))
                    .count();
                (*h, n)
            })
            .collect();
        let mut queue: VecDeque<Hash> = in_degree
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(h, _)| *h)
            .collect();
        let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();
        for (h, b) in &blocks {
            for p in &b.header.parent_hashes {
                if blocks.contains_key(p) {
                    children.entry(*p).or_default().push(*h);
                }
            }
        }

        self.blue_work.clear();
        while let Some(h) = queue.pop_front() {
            let block = &blocks[&h];
            if rescore {
                // Its retained blue parents came first and hold their new scores.
                let score = block
                    .header
                    .parent_hashes
                    .iter()
                    .filter(|p| blocks.contains_key(*p))
                    .filter_map(|p| self.blue_score.get(p).copied())
                    .max()
                    .map_or(1, |s| s + 1);
                self.blue_score.insert(h, score);
            }
            let work = self.cumulative_work(block);
            self.blue_work.insert(h, work);
            self.nodes.insert(h, DagNode::of(block).1);
            for child in children.get(&h).into_iter().flatten() {
                if let Some(d) = in_degree.get_mut(child) {
                    *d -= 1;
                    if *d == 0 {
                        queue.push_back(*child);
                    }
                }
            }
        }

        self.sort_ordering();
        Ok(())
    }

    /// Check if consensus state was loaded from a checkpoint (useful for diagnostics)
    pub fn loaded_from_checkpoint(&self) -> bool {
        !self.blue_set.is_empty() || !self.ordering.is_empty()
    }

    /// Get the GhostDAG K parameter
    /// Returns the maximum number of tips/parents for block selection
    pub fn get_k(&self) -> usize {
        self.k
    }

    /// Add a block to the DAG and recalculate consensus
    ///
    /// CRITICAL: Block data is ONLY stored in `storage`, not in this struct.
    /// This prevents double-booking memory.
    ///
    /// PERF: Takes &Block reference to avoid expensive clone of transaction data.
    pub fn add_block(&mut self, block: &Block) -> crate::error::BlockchainResult<()> {
        let hash = block.hash;

        // Cache genesis hash if this is the first block
        if self.genesis_hash.is_none() && block.header.parent_hashes.is_empty() {
            self.genesis_hash = Some(hash);
        }

        // Add to hybrid storage (ONLY place block data is stored)
        // PERF: Storage receives &Block to avoid redundant clone
        self.storage.add_block(block)?;

        // Cache the header fields the work rule and the sort comparator read
        // (avoids disk reads in hot path)
        self.nodes.insert(hash, DagNode::of(block).1);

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

        // Incremental blue set update (only affected subtree); full recalc when empty (e.g. genesis)
        if self.blue_set.is_empty() {
            self.update_blue_set()?;
        } else {
            self.update_blue_set_incremental(hash)?;
        }

        // Optional checkpoint pruning: drop blocks with enough confirmations to bound memory
        let n = self.storage.confirmations_for_checkpoint();
        if n > 0 {
            self.prune_below_checkpoint(n)?;
        }

        // Periodic checkpoint: save consensus state every N blocks
        let checkpoint_interval = self.storage.confirmations_for_checkpoint();
        if checkpoint_interval > 0 {
            let blocks_since = self.storage.increment_checkpoint_counter();
            if blocks_since >= checkpoint_interval {
                // Save checkpoint (non-blocking: log warning on failure but continue)
                if let Err(e) = self.storage.save_checkpoint(
                    self.genesis_hash,
                    &self.blue_set,
                    &self.blue_score,
                    &self.ordering,
                ) {
                    warn!("[GhostDAG] Failed to save checkpoint: {}", e);
                } else {
                    self.storage.reset_checkpoint_counter();
                }
            }
        }

        Ok(())
    }

    /// Prune blocks that have at least `confirmations` (blocks before them in ordering).
    /// Ordering is blue-score desc so index 0 = tip; block at index i has i confirmations.
    fn prune_below_checkpoint(
        &mut self,
        confirmations: usize,
    ) -> crate::error::BlockchainResult<()> {
        // Keep a buffer above the finality depth so get_finalized_block_hash() can return a value.
        // Prune only when ordering exceeds the high water mark to avoid truncating on every block.
        let buffer = confirmations; // Keep 2x confirmations (200 entries) before pruning
        let high_water_mark = confirmations + buffer;

        if self.ordering.len() <= high_water_mark {
            return Ok(()); // Don't prune until we have enough buffer
        }

        // Keep the most recent `high_water_mark` entries, prune the rest
        let to_prune: Vec<Hash> = self.ordering[high_water_mark..].to_vec();
        for h in &to_prune {
            self.blue_set.remove(h);
            self.blue_score.remove(h);
            self.blue_work.remove(h);
            self.red_set.remove(h);
            self.nodes.remove(h);
        }
        self.ordering.truncate(high_water_mark);
        self.storage.prune_blocks_by_hash(&to_prune);
        Ok(())
    }

    /// Update blue set using GhostDAG algorithm
    fn update_blue_set(&mut self) -> crate::error::BlockchainResult<()> {
        // Get genesis hash (cached or from storage)
        let genesis_hash = if let Some(genesis) = self.genesis_hash {
            genesis
        } else {
            // No genesis cached yet - this shouldn't happen, but handle gracefully
            return Ok(());
        };

        // Verify genesis block exists in storage
        let genesis_block = match self.storage.get_block(&genesis_hash)? {
            Some(block) => block,
            None => return Ok(()), // Genesis not found, skip
        };

        // Verify it's actually a genesis block
        if !genesis_block.header.parent_hashes.is_empty() {
            return Ok(()); // Not a genesis block
        }

        let genesis_blocks = vec![genesis_hash];

        // Reset blue set and scores
        self.blue_score.clear();
        self.blue_work.clear();
        self.blue_set.clear();
        self.red_set.clear();

        // Initialize genesis blocks
        for genesis_hash in &genesis_blocks {
            self.blue_set.insert(*genesis_hash);
        }

        // BFS traversal to find the blue set. It reaches a block through the first
        // of its parents it visits, before the others may be known, so scores are
        // assigned afterwards, parents first (`recompute_blue_work`).
        let mut queue = VecDeque::from(genesis_blocks);
        let mut visited = HashSet::new();

        for genesis in &queue {
            visited.insert(*genesis);
        }

        while let Some(current) = queue.pop_front() {
            // Process children of current block
            // Get children from storage (hot cache or disk)
            let children = self.storage.get_children(&current)?;

            for child_hash in children {
                if visited.contains(&child_hash) {
                    continue;
                }
                visited.insert(child_hash);
                queue.push_back(child_hash);

                // A block with a blue parent is blue
                // Get block from storage (hot cache or disk)
                let block = match self.storage.get_block(&child_hash)? {
                    Some(block) => block,
                    None => continue, // Block not found, skip
                };

                let has_blue_parent = block
                    .header
                    .parent_hashes
                    .iter()
                    .any(|parent_hash| self.blue_set.contains(parent_hash));

                if has_blue_parent {
                    self.blue_set.insert(child_hash);
                } else {
                    // No blue parents - mark as red
                    self.red_set.insert(child_hash);
                }
            }
        }

        // Blue scores and cumulative work in parents-first order, then order blue
        // blocks by fork choice (most cumulative work first)
        self.ordering = self.blue_set.iter().copied().collect();
        self.recompute_blue_work(true)
    }

    /// Rebuild the entire blue set from scratch.
    ///
    /// This is a public method for startup/recovery scenarios when the DAG state
    /// needs to be fully recalculated. This performs a full BFS traversal from
    /// genesis and rebuilds the blue_set, red_set, blue_score, and ordering.
    ///
    /// Note: This is O(n²) and should only be used when necessary (startup, recovery,
    /// or explicit user request). During normal operation, use the incremental update.
    pub fn rebuild_from_scratch(&mut self) -> crate::error::BlockchainResult<()> {
        self.update_blue_set()
    }

    /// Rebuild ordering from blocks already in storage.
    ///
    /// This is a recovery method for when checkpoint loading fails or returns
    /// an ordering that's too short for finalization (len <= finality_depth).
    /// It loads all blocks from storage, sorts them by block number, and
    /// rebuilds the ordering, blue_set, and header cache. All stored blocks are
    /// considered "blue". Blue scores are left empty: the caller assigns them
    /// parents first (`recompute_blue_work`), because in a DAG a block's position
    /// by number is not its highest parent's score plus one.
    fn rebuild_ordering_from_storage(&mut self) -> crate::error::BlockchainResult<usize> {
        // Get all blocks from storage (hot cache + disk)
        let blocks = self.storage.get_all_blocks()?;

        if blocks.is_empty() {
            return Ok(0);
        }

        // Sort blocks by block number (topological order for linear chain)
        let mut sorted_blocks = blocks;
        sorted_blocks.sort_by_key(|b| b.header.block_number);

        // Clear existing state
        self.blue_set.clear();
        self.red_set.clear();
        self.blue_score.clear();
        self.nodes.clear();
        self.ordering.clear();

        // Rebuild ordering and blue_set from sorted blocks: all blocks are blue.
        for block in &sorted_blocks {
            let hash = block.hash;

            self.blue_set.insert(hash);
            self.nodes.insert(hash, DagNode::of(block).1);
            self.ordering.push(hash);

            // Detect genesis (no parents)
            if block.header.parent_hashes.is_empty() && self.genesis_hash.is_none() {
                self.genesis_hash = Some(hash);
            }
        }

        // Ordering is built with oldest block at index 0 (ascending by block number).
        // But GhostDAG ordering expects: highest blue score first (descending).
        // Reverse to match expected ordering: tip first, genesis last.
        self.ordering.reverse();

        Ok(self.ordering.len())
    }

    /// Incremental blue set update: only recompute for the new block and its descendants.
    /// Avoids full BFS from genesis (O(n²) → O(affected)).
    fn update_blue_set_incremental(
        &mut self,
        new_block_hash: Hash,
    ) -> crate::error::BlockchainResult<()> {
        let genesis_hash = match self.genesis_hash {
            Some(h) => h,
            None => return Ok(()),
        };
        if self.storage.get_block(&genesis_hash)?.is_none() {
            return Ok(());
        }

        // STALE CHECKPOINT DETECTION:
        // If the new block's parents are in hot_blocks but NOT in blue_set, the checkpoint
        // blue_set is stale (from a previous chain state). Clear and rebuild from scratch.
        // This happens when blocks are loaded from disk but checkpoint blue_set doesn't match.
        if let Some(block) = self.storage.get_block(&new_block_hash)? {
            let parents = &block.header.parent_hashes;
            if !parents.is_empty() {
                let hot_blocks = self.storage.get_hot_blocks();
                let parents_in_hot = parents.iter().any(|p| hot_blocks.contains_key(p));
                let parents_in_blue = parents.iter().any(|p| self.blue_set.contains(p));

                if parents_in_hot && !parents_in_blue {
                    if !self.checkpoint_stale_rebuilt {
                        // First occurrence: genuine stale checkpoint from disk. Rebuild once.
                        warn!(
                            "[GhostDAG] Stale checkpoint detected: parents in hot_blocks but not in blue_set. Rebuilding blue_set from {} hot blocks",
                            hot_blocks.len()
                        );
                        self.blue_set.clear();
                        self.red_set.clear();
                        self.blue_score.clear();
                        self.ordering.clear();
                        self.checkpoint_stale_rebuilt = true;
                        return self.update_blue_set();
                    } else {
                        // Already rebuilt this session. Parent arrived out-of-order during burst
                        // sync — insert it directly rather than triggering another O(n²) BFS.
                        // Its score follows its own blue parents, like every other
                        // block's, so it stays below the scores of its children.
                        for p in parents.iter() {
                            if let Some(parent_block) = hot_blocks.get(p) {
                                if !self.blue_set.contains(p) {
                                    let score = parent_block
                                        .header
                                        .parent_hashes
                                        .iter()
                                        .filter_map(|g| self.blue_score.get(g).copied())
                                        .max()
                                        .map_or(1, |s| s + 1);
                                    let work = self.cumulative_work(parent_block);
                                    self.blue_set.insert(*p);
                                    self.blue_score.entry(*p).or_insert(score);
                                    self.blue_work.entry(*p).or_insert(work);
                                }
                            }
                        }
                    }
                }
            }
        }

        // OPTIMIZATION 3: Early exit for tip blocks (90%+ of blocks during normal mining)
        // If the new block has no children, the affected set is just the block itself.
        let children = self.storage.get_children(&new_block_hash)?;
        let affected = if children.is_empty() {
            // Tip block: skip BFS entirely
            HashSet::from([new_block_hash])
        } else {
            // Block has descendants (out-of-order arrival or sync): run full BFS
            let mut affected = HashSet::new();
            let mut queue = VecDeque::new();
            queue.push_back(new_block_hash);
            affected.insert(new_block_hash);
            while let Some(h) = queue.pop_front() {
                let children = self.storage.get_children(&h)?;
                for child in children {
                    if affected.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
            affected
        };

        // 2) Remove affected entries so we recompute them (keep rest of DAG unchanged)
        // Track changes for incremental ordering update
        let mut blocks_added_to_blue: HashSet<Hash> = HashSet::new();
        let mut blocks_removed_from_blue: HashSet<Hash> = HashSet::new();
        for h in &affected {
            // Track blocks being removed from blue_set (for ordering update)
            if self.blue_set.remove(h) {
                blocks_removed_from_blue.insert(*h);
            }
            self.blue_score.remove(h);
            self.blue_work.remove(h);
            self.red_set.remove(h);
        }

        // 3) Topological order of affected set (parents before children)
        // In-degree = number of parents that are in affected set
        let mut in_degree: HashMap<Hash, u32> = HashMap::new();
        for &h in &affected {
            let block = match self.storage.get_block(&h)? {
                Some(b) => b,
                None => continue,
            };
            let parents_in_affected = block
                .header
                .parent_hashes
                .iter()
                .filter(|p| {
                    let parent: Hash = **p;
                    affected.contains(&parent)
                })
                .count();
            in_degree.insert(h, parents_in_affected as u32);
        }
        let mut topo = Vec::with_capacity(affected.len());
        let mut topo_queue = VecDeque::new();
        for &h in &affected {
            if in_degree.get(&h).copied().unwrap_or(1) == 0 {
                topo_queue.push_back(h);
            }
        }
        while let Some(h) = topo_queue.pop_front() {
            topo.push(h);
            let children = self.storage.get_children(&h)?;
            for child in children {
                if affected.contains(&child) {
                    if let Some(d) = in_degree.get_mut(&child) {
                        *d = d.saturating_sub(1);
                        if *d == 0 {
                            topo_queue.push_back(child);
                        }
                    }
                }
            }
        }

        // 4) Process in topological order: blue score = max(blue parent scores) + 1
        for hash in topo {
            let block = match self.storage.get_block(&hash)? {
                Some(b) => b,
                None => continue,
            };
            let parent_scores: Vec<u64> = block
                .header
                .parent_hashes
                .iter()
                .filter(|p| self.blue_set.contains(*p))
                .filter_map(|p| self.blue_score.get(p).copied())
                .collect();
            self.nodes.insert(hash, DagNode::of(&block).1);
            if parent_scores.is_empty() {
                // Special case: genesis block has no parents, always blue with score 1
                if block.header.parent_hashes.is_empty() {
                    self.blue_set.insert(hash);
                    self.blue_score.insert(hash, 1);
                    self.blue_work.insert(hash, self.cumulative_work(&block));
                } else {
                    self.red_set.insert(hash);
                    // Track if this block was previously blue (now moved to red)
                    if blocks_removed_from_blue.contains(&hash) {
                        // Already tracked in blocks_removed_from_blue
                    }
                }
            } else {
                let max_parent = parent_scores.into_iter().max().unwrap_or(0);
                let score = max_parent + 1;
                let work = self.cumulative_work(&block);
                self.blue_score.insert(hash, score);
                self.blue_work.insert(hash, work);
                self.blue_set.insert(hash);
                // Track blocks newly added to blue_set
                if blocks_removed_from_blue.contains(&hash) {
                    // Block was blue, still blue - no net change to ordering
                    blocks_removed_from_blue.remove(&hash);
                } else {
                    // Block is newly added to blue_set
                    blocks_added_to_blue.insert(hash);
                }
            }
        }

        // FALLBACK: Ensure new blocks are correctly classified as blue on linear chains
        // This handles cases where the incremental update might miss blocks due to
        // checkpoint loading inconsistencies or hash comparison issues.
        // On a linear chain (single miner), if all parents are blue, the block should be blue.

        // Collect information about blocks that might need reclassification
        // We do this in separate steps to avoid borrow checker issues with closures
        let mut new_block_node: Option<DagNode> = None;
        let mut affected_red_blocks: Vec<(Hash, DagNode)> = Vec::new();

        // Check the new block if it wasn't added to blue_set
        let new_block_in_blue = self.blue_set.contains(&new_block_hash);
        if !new_block_in_blue {
            if let Ok(Some(block)) = self.storage.get_block(&new_block_hash) {
                let parents = &block.header.parent_hashes;
                let all_parents_blue = parents.iter().all(|p| self.blue_set.contains(p));
                if all_parents_blue || parents.is_empty() {
                    new_block_node = Some(DagNode::of(&block).1);
                }
            }
        }

        // Check affected blocks that are in red_set
        for hash in &affected {
            if self.red_set.contains(hash) && !self.blue_set.contains(hash) {
                if let Ok(Some(block)) = self.storage.get_block(hash) {
                    let parents = &block.header.parent_hashes;
                    let all_parents_blue = parents.iter().all(|p| self.blue_set.contains(p));
                    if all_parents_blue || parents.is_empty() {
                        affected_red_blocks.push((*hash, DagNode::of(&block).1));
                    }
                }
            }
        }

        // Score and cumulative work for a block reclassified as blue
        let reclassify = |this: &Self, node: &DagNode| -> (u64, u128) {
            let score = node
                .parents
                .iter()
                .filter_map(|p| this.blue_score.get(p).copied())
                .max()
                .map_or(1, |s| s + 1);
            (score, order::cumulative_work(this, node))
        };

        // Process the new block if it needs to be classified as blue
        if let Some(node) = new_block_node {
            let (score, work) = reclassify(self, &node);
            self.blue_score.insert(new_block_hash, score);
            self.blue_work.insert(new_block_hash, work);
            self.blue_set.insert(new_block_hash);
            self.red_set.remove(&new_block_hash);
            blocks_added_to_blue.insert(new_block_hash);
        }

        // Process affected blocks that should be blue
        for (hash, node) in affected_red_blocks {
            let (score, work) = reclassify(self, &node);
            self.blue_score.insert(hash, score);
            self.blue_work.insert(hash, work);
            self.blue_set.insert(hash);
            self.red_set.remove(&hash);
            blocks_removed_from_blue.remove(&hash);
            blocks_added_to_blue.insert(hash);
        }

        // Remove blocks that transitioned from blue to red
        for h in &blocks_removed_from_blue {
            if let Some(pos) = self.ordering.iter().position(|x| *x == *h) {
                self.ordering.remove(pos);
            }
        }

        if affected.len() > 1 {
            // Out-of-order arrival: blocks that stayed blue may have new work, so
            // their positions are stale. Rare; re-sort everything.
            for h in &blocks_added_to_blue {
                if !self.ordering.contains(h) {
                    self.ordering.push(*h);
                }
            }
            self.sort_ordering();
        } else {
            // Common case (new tip): binary-insert newly blue blocks by fork choice
            for h in &blocks_added_to_blue {
                let pos = self
                    .ordering
                    .binary_search_by(|probe| self.fork_choice_cmp(probe, h))
                    .unwrap_or_else(|idx| idx);
                self.ordering.insert(pos, *h);
            }
        }

        Ok(())
    }

    /// Get blocks in final consensus order
    ///
    /// Note: Returns owned blocks since storage may return from disk.
    /// For performance, consider caching frequently accessed blocks.
    pub fn get_ordered_blocks(&self) -> crate::error::BlockchainResult<Vec<Block>> {
        let mut blocks = Vec::new();
        for hash in &self.ordering {
            if let Some(block) = self.storage.get_block(hash)? {
                blocks.push(block);
            }
        }
        Ok(blocks)
    }

    /// Get blue set (selected blocks for consensus)
    pub fn get_blue_set(&self) -> &HashSet<Hash> {
        &self.blue_set
    }

    /// Get red set (blocks not selected)
    pub fn get_red_set(&self) -> &HashSet<Hash> {
        &self.red_set
    }

    /// Get blue score for a block
    pub fn get_blue_score(&self, hash: &Hash) -> Option<u64> {
        self.blue_score.get(hash).copied()
    }

    /// Cumulative work of the block: its own work and that of its whole blue past
    /// (Fork 1). This is what fork choice ranks by.
    pub fn get_blue_work(&self, hash: &Hash) -> Option<u128> {
        self.blue_work.get(hash).copied()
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

    /// Hash of the finalized tip (block with at least finality_depth confirmations). None if not enough blocks.
    pub fn get_finalized_block_hash(&self) -> crate::error::BlockchainResult<Option<Hash>> {
        let depth = self.finality_depth();
        if self.ordering.len() <= depth {
            return Ok(None);
        }
        Ok(Some(self.ordering[depth]))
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
        self.genesis_hash = None;
        self.blue_set.clear();
        self.red_set.clear();
        self.blue_score.clear();
        self.blue_work.clear();
        self.nodes.clear();
        self.ordering.clear();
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
        self.blue_set.len()
    }

    /// Get number of red blocks
    pub fn get_red_block_count(&self) -> usize {
        self.red_set.len()
    }

    /// Calculate transactions per second from ordered blocks
    pub fn get_tps(&self, duration_seconds: u64) -> f64 {
        if self.ordering.is_empty() {
            return 0.0;
        }

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Get blocks from recent duration (from storage)
        let mut recent_blocks: Vec<Block> = Vec::new();
        for hash in &self.ordering {
            if let Ok(Some(block)) = self.storage.get_block(hash) {
                let age = current_time.saturating_sub(block.header.timestamp);
                if age <= duration_seconds {
                    recent_blocks.push(block);
                }
            }
        }

        if recent_blocks.is_empty() {
            return 0.0;
        }

        let total_txs: usize = recent_blocks.iter().map(|b| b.transactions.len()).sum();

        let timestamps: Vec<u64> = recent_blocks.iter().map(|b| b.header.timestamp).collect();

        let time_span = timestamps
            .iter()
            .max()
            .and_then(|max| timestamps.iter().min().map(|min| max - min))
            .unwrap_or(1);

        if time_span == 0 {
            return 0.0;
        }

        total_txs as f64 / time_span as f64
    }

    /// Get DAG statistics
    ///
    /// Note: Statistics are calculated from hot cache only for performance.
    /// For complete statistics including disk blocks, this would need to scan storage.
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

        // Derive red_blocks from total - blue to ensure consistency
        // (red_set may contain stale entries from incremental updates)
        let blue_blocks = self.blue_set.len();
        let red_blocks = if total_blocks > blue_blocks {
            total_blocks - blue_blocks
        } else {
            0
        };

        DAGStats {
            total_blocks,
            blue_blocks,
            red_blocks,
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

    /// Get block by hash
    ///
    /// Returns block from storage (hot cache or disk).
    pub fn get_block(&self, hash: &Hash) -> crate::error::BlockchainResult<Option<Block>> {
        self.storage.get_block(hash)
    }

    /// Check if block is in blue set
    pub fn is_blue(&self, hash: &Hash) -> bool {
        self.blue_set.contains(hash)
    }

    /// Check if block is in red set
    pub fn is_red(&self, hash: &Hash) -> bool {
        self.red_set.contains(hash)
    }

    /// Get current DAG tips (blocks with no children), heaviest first.
    ///
    /// Tips are blocks in the DAG that have no children pointing to them.
    /// Returns up to K tips ranked by fork choice: most cumulative work, then
    /// blue score, timestamp and hash. Red tips rank last.
    /// If DAG is empty or only has genesis, returns genesis hash.
    pub fn get_tips(&self) -> Vec<Hash> {
        // If no blocks in DAG, return empty
        if self.blue_set.is_empty() && self.red_set.is_empty() {
            return Vec::new();
        }

        // Get genesis hash if available
        let genesis = match self.genesis_hash {
            Some(h) => h,
            None => return Vec::new(),
        };

        // Find all blocks that have no children (tips)
        // A block is a tip if get_children(hash) returns empty (or the lookup fails).
        // Red tips carry no cumulative work, so fork choice ranks them last.
        let is_tip = |hash: &Hash| {
            self.storage
                .get_children(hash)
                .map(|children| children.is_empty())
                .unwrap_or(true)
        };
        let mut tips: Vec<Hash> = self
            .blue_set
            .iter()
            .chain(self.red_set.iter())
            .filter(|h| is_tip(h))
            .copied()
            .collect();

        // If no tips found but we have genesis, return genesis
        if tips.is_empty() {
            return vec![genesis];
        }

        // Heaviest first; return the top K (the GhostDAG security parameter)
        tips.sort_by(|a, b| self.fork_choice_cmp(a, b));
        tips.dedup(); // red_set can hold stale entries that are also blue
        tips.truncate(self.k);
        tips
    }
}

/// The work rule reads the blue blocks whose work is known.
impl order::WorkSet for GhostDAG {
    fn fork_choice_key(&self, hash: &Hash) -> Option<order::ForkChoiceKey> {
        if !self.blue_set.contains(hash) {
            return None;
        }
        let node = self.nodes.get(hash)?;
        Some((
            *self.blue_work.get(hash)?,
            self.blue_score.get(hash).copied().unwrap_or(0),
            Reverse(node.timestamp),
            Reverse(*hash),
        ))
    }

    fn node(&self, hash: &Hash) -> Option<&DagNode> {
        self.nodes.get(hash)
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
