//! GhostDAG storage integration
//!
//! Implements hybrid storage: hot DAG in RAM, finalized blocks on disk.
//! This solves the "in-memory consensus will crash at scale" problem.

use crate::blockchain::Block;
use crate::storage::Database;
use crate::types::Hash;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tracing::debug;

/// Configuration for DAG storage
pub struct DagStorageConfig {
    /// Number of recent blocks to keep in RAM (hot cache)
    pub hot_cache_size: usize,
}

impl Default for DagStorageConfig {
    fn default() -> Self {
        Self {
            hot_cache_size: 1000,
        }
    }
}

/// Hybrid storage for GhostDAG
///
/// Architecture:
/// - Hot DAG (recent blocks) in RAM for fast access
/// - Finalized blocks on disk (database)
/// - LRU-style eviction: insertion order (oldest inserted evicted first)
pub struct HybridDagStorage {
    /// Database for persistent storage
    database: Option<Arc<Database>>,

    /// Hot cache: recent blocks in RAM. Empty with a database: every block is on
    /// disk, and the chain holds its own copy of the recent ones.
    hot_blocks: HashMap<Hash, Block>,

    /// Eviction order: hashes in insertion order (front = oldest). Kept in sync with hot_blocks.
    hot_blocks_order: VecDeque<Hash>,

    /// Configuration
    config: DagStorageConfig,
}

impl HybridDagStorage {
    /// Create new hybrid storage
    pub fn new(config: DagStorageConfig) -> Self {
        Self {
            database: None,
            hot_blocks: HashMap::new(),
            hot_blocks_order: VecDeque::new(),
            config,
        }
    }

    /// Create with database
    pub fn with_database(database: Arc<Database>, config: DagStorageConfig) -> Self {
        Self {
            database: Some(database),
            hot_blocks: HashMap::new(),
            hot_blocks_order: VecDeque::new(),
            config,
        }
    }

    /// Whether blocks added here are written to `database`.
    pub fn uses_database(&self, database: &Arc<Database>) -> bool {
        self.database
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, database))
    }

    /// Get block (checks hot cache first, then disk)
    pub fn get_block(&self, hash: &Hash) -> crate::error::BlockchainResult<Option<Block>> {
        // Check hot cache first (fast)
        if let Some(block) = self.hot_blocks.get(hash) {
            return Ok(Some(block.clone()));
        }

        // Check disk if database available
        if let Some(ref db) = self.database {
            use crate::storage::BlockStore;
            let block_store = BlockStore::new(db);
            return block_store.get(hash);
        }

        Ok(None)
    }

    /// Add block to storage
    ///
    /// PERF: Takes &Block reference to avoid expensive clone of transaction data.
    /// Without a database the block is cloned once into `hot_blocks`. With one it
    /// goes to disk only: a copy here would double what each recent transaction
    /// costs in memory, and the node never reads it.
    pub fn add_block(&mut self, block: &Block) -> crate::error::BlockchainResult<()> {
        let hash = block.hash;

        // Add to hot cache; record insertion order only for new blocks (eviction = oldest first)
        if self.database.is_none() {
            if !self.hot_blocks.contains_key(&hash) {
                self.hot_blocks_order.push_back(hash);
            }
            self.hot_blocks.insert(hash, block.clone());
        }

        if let Some(ref db) = self.database {
            crate::storage::BlockStore::new(db).put(block)?;
        }

        // Prune hot cache if it exceeds size
        if self.hot_blocks.len() > self.config.hot_cache_size {
            self.prune_hot_cache();
        }

        Ok(())
    }

    /// Prune hot cache by evicting oldest-inserted blocks (LRU-style ordered eviction).
    /// Evicts from the front of the insertion order until at or below target size.
    fn prune_hot_cache(&mut self) {
        let target_size = self.config.hot_cache_size;
        let mut remove_count = self.hot_blocks.len().saturating_sub(target_size);
        if remove_count == 0 {
            return;
        }
        while remove_count > 0 {
            let hash = match self.hot_blocks_order.pop_front() {
                Some(h) => h,
                None => break,
            };
            if self.hot_blocks.remove(&hash).is_some() {
                remove_count -= 1;
            }
        }
    }

    /// Get all hot blocks (for fast iteration)
    pub fn get_hot_blocks(&self) -> &HashMap<Hash, Block> {
        &self.hot_blocks
    }

    /// Evict hot-cache entries numbered more than `finality_depth` below
    /// `current_height`, to bound memory. Only the cache: with a database the
    /// blocks stay on disk and are read from there. This has nothing to do with
    /// Fork 3 colours; every block old enough is evicted, blue or red.
    /// Returns the number of evicted blocks.
    pub fn evict_old_hot_blocks(&mut self, current_height: u64, finality_depth: u64) -> usize {
        if current_height <= finality_depth {
            return 0;
        }
        let threshold = current_height - finality_depth;

        let to_prune: Vec<Hash> = self
            .hot_blocks
            .iter()
            .filter(|(_, block)| block.header.block_number < threshold)
            .map(|(hash, _)| *hash)
            .collect();

        let pruned_count = to_prune.len();

        // Remove pruned blocks from all hot caches
        for hash in &to_prune {
            self.hot_blocks.remove(hash);
        }

        // Update the order queue
        let prune_set: HashSet<Hash> = to_prune.into_iter().collect();
        self.hot_blocks_order.retain(|h| !prune_set.contains(h));

        if pruned_count > 0 {
            debug!(
                "Evicted {} cached blocks below height {}",
                pruned_count, threshold
            );
        }

        pruned_count
    }

    /// Clear all storage (used during full resync)
    pub fn clear(&mut self) {
        self.hot_blocks.clear();
        self.hot_blocks_order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// With a database a block is written there and not kept in memory too. It is
    /// read back in full.
    #[test]
    fn a_block_with_a_database_is_on_disk_only() {
        use crate::blockchain::BlockHeader;
        use crate::types::StreamType;

        let dir = TempDir::new().unwrap();
        let db = Arc::new(Database::open(dir.path().join("db")).unwrap());
        let mut storage = HybridDagStorage::with_database(db, DagStorageConfig::default());
        let block = |parents, number| {
            let header = BlockHeader::new(parents, number, StreamType::StreamA, 1, 1_000_000_000);
            Block::new(header, vec![])
        };
        let parent = block(vec![], 0);
        let child = block(vec![parent.hash], 1);
        storage.add_block(&parent).unwrap();
        storage.add_block(&child).unwrap();

        assert!(storage.get_hot_blocks().is_empty());
        let stored = storage.get_block(&child.hash).unwrap().unwrap();
        assert_eq!(
            bincode::serialize(&stored).unwrap(),
            bincode::serialize(&child).unwrap()
        );
    }

    #[test]
    fn evict_old_hot_blocks_drops_only_blocks_below_the_depth() {
        use crate::blockchain::BlockHeader;
        use crate::types::StreamType;

        let mut storage = HybridDagStorage::new(DagStorageConfig::default());
        let mut hashes = Vec::new();
        for number in [10u64, 50, 99, 100, 150] {
            let header = BlockHeader::new(vec![], number, StreamType::StreamA, 1, 1_000_000_000);
            let block = Block::new(header, vec![]);
            hashes.push(block.hash);
            storage.add_block(&block).unwrap();
        }

        // Too short a chain: nothing is old enough.
        assert_eq!(storage.evict_old_hot_blocks(100, 100), 0);

        // Height 200, depth 100: blocks numbered below 100 go, the rest stay.
        assert_eq!(storage.evict_old_hot_blocks(200, 100), 3);
        for (hash, kept) in hashes.iter().zip([false, false, false, true, true]) {
            assert_eq!(storage.get_hot_blocks().contains_key(hash), kept);
        }
    }
}
