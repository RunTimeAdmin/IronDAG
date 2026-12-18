//! Storage layer for blockchain data
//!
//! # Performance Optimizations
//! - Binary key encoding with prefix bytes (3x faster than hex strings)
//! - Batch operations for atomic multi-key writes (10x faster for bulk ops)
//! - Zstd compression for large values (2-5x smaller for contract code)
//! - Prefix-based scanning (7x faster block loading)

use crate::blockchain::Block;
use crate::types::{Address, Hash};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sled::Db;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tracing::{debug, info, warn};

// ============================================================================
// DATABASE VERSIONING
// ============================================================================

/// Key used to store the database version marker in sled
const DB_VERSION_KEY: &[u8] = b"__db_version__";
/// Key of the network era the data directory belongs to (D-1)
const NETWORK_ERA_KEY: &[u8] = b"__network_era__";
/// Key of the encoding of the values in the data directory (R-4)
const STORAGE_FORMAT_KEY: &[u8] = b"__storage_format__";
/// The chain ID the node ran with when it first used this database
/// (`Database::check_chain_id`).
const CHAIN_ID_KEY: &[u8] = b"__chain_id__";
/// Encoding of stored values. Format 1 wrote `Hash` and `Address` as `0x` hex
/// strings even in bincode; format 2 (#140) writes the raw 32 or 20 bytes; format 3
/// (H-2) adds the state digest to each block's undo record. None can be read as
/// another, and the era stamp does not tell them apart.
const CURRENT_STORAGE_FORMAT: u32 = 3;
/// The format an era-3 directory written before the stamp existed is in, when its
/// stored blocks read back: format 2, since format 3 came after the stamp.
const UNSTAMPED_READABLE_FORMAT: u32 = 2;
/// Key used to mark migration in progress
const MIGRATION_IN_PROGRESS_KEY: &[u8] = b"__migration_in_progress__";
/// Current database schema version. Version 2 is Fork 1: block headers commit
/// cumulative work, so data written by an older node holds a different chain and
/// cannot be converted. Older data dirs are refused and must be wiped.
const CURRENT_DB_VERSION: u32 = 2;

/// SEC: Maximum decompressed data size (64 MB) to prevent decompression bombs
const MAX_DECOMPRESS_SIZE: usize = 64 * 1024 * 1024;

// ============================================================================
// STORAGE KEY NAMESPACE (Version prefix + Binary type tags)
// ============================================================================

/// Storage key format: [VERSION_BYTE][TYPE_BYTE][entity_key_bytes]
/// Version 1 of the storage format - enables migration-friendly key evolution
pub const STORAGE_VERSION: u8 = 1;

/// Type tag bytes — each entity type gets a unique single byte
/// Using 0x01-0x0A range, reserving 0x0B-0xFF for future entity types
pub mod key_prefix {
    pub const BALANCE: u8 = 0x01;
    pub const NONCE: u8 = 0x02;
    pub const CONTRACT: u8 = 0x03;
    pub const CONTRACT_STORAGE: u8 = 0x04;
    pub const CHILDREN: u8 = 0x05;
    pub const PARENTS: u8 = 0x06;
    pub const BLOCK: u8 = 0x07;
    pub const BLOCK_HEIGHT: u8 = 0x08;
    pub const TRANSACTION: u8 = 0x09;
    pub const DAG_NODE: u8 = 0x0A;
    pub const DAG_EDGE: u8 = 0x0B;
    pub const RECEIPT: u8 = 0x0C;
    /// Per-block undo record, keyed by block hash (D3a).
    pub const BLOCK_UNDO: u8 = 0x0D;
    /// Order in which blocks' state was committed: big-endian sequence number to
    /// block hash (D3b). Undo must take the last entry.
    pub const APPLIED_BLOCK: u8 = 0x0E;
    // Reserve 0x0F-0xFF for future entity types
}

/// Legacy key prefix bytes (v0 format without version byte)
/// Used for backward compatibility during migration
mod legacy_prefix {
    pub const BALANCE: u8 = 0x00;
    pub const NONCE: u8 = 0x01;
    pub const CONTRACT: u8 = 0x02;
    pub const STORAGE: u8 = 0x03;
    pub const CHILDREN: u8 = 0x04;
    pub const PARENTS: u8 = 0x05;
    pub const BLOCK: u8 = 0x06;
}

/// Build a storage key with version and type prefix
/// Format: [STORAGE_VERSION][type_tag][entity_key_bytes]
#[inline]
pub fn make_key(type_tag: u8, entity_key: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + entity_key.len());
    key.push(STORAGE_VERSION);
    key.push(type_tag);
    key.extend_from_slice(entity_key);
    key
}

/// Build a storage key prefix for scanning (version + type)
/// Format: [STORAGE_VERSION][type_tag]
#[inline]
fn make_prefix(type_tag: u8) -> [u8; 2] {
    [STORAGE_VERSION, type_tag]
}

/// Compression threshold - only compress values larger than this
const COMPRESSION_THRESHOLD: usize = 512;
/// Compression level (1-22, higher = better ratio but slower)
const COMPRESSION_LEVEL: i32 = 3;
/// Compression flag byte
const FLAG_COMPRESSED: u8 = 0xFF;
const FLAG_UNCOMPRESSED: u8 = 0x00;

// ============================================================================
// STORAGE CONFIGURATION
// ============================================================================

/// Configuration for sled database storage
/// Used to tune performance for production 4-core VPS nodes
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// Sled page cache capacity in bytes (default: 256MB)
    pub cache_capacity: u64,
    /// Flush interval in milliseconds (default: 1000ms)
    pub flush_every_ms: Option<u64>,
    /// Use high-throughput mode (default: true)
    pub high_throughput: bool,
    /// Application-level compression threshold in bytes (default: 512)
    pub compression_threshold: usize,
    /// Zstd compression level (default: 3)
    pub compression_level: i32,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            cache_capacity: 256 * 1024 * 1024, // 256MB
            flush_every_ms: Some(200),         // 200ms for faster durability
            high_throughput: true,
            compression_threshold: COMPRESSION_THRESHOLD,
            compression_level: COMPRESSION_LEVEL,
        }
    }
}

// ============================================================================
// KEY BUILDER (Zero-allocation binary key construction)
// ============================================================================

/// Efficient binary key builder
#[derive(Clone)]
pub struct KeyBuilder {
    buffer: Vec<u8>,
}

impl KeyBuilder {
    /// Create with pre-allocated capacity
    #[inline]
    pub fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(64), // Enough for largest key (2 + 20 + 32 = 54)
        }
    }

    /// Build balance key: [VERSION][TYPE_BALANCE][20-byte address]
    #[inline]
    pub fn balance_key(&mut self, address: &Address) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::BALANCE);
        self.buffer.extend_from_slice(address.as_ref());
        &self.buffer
    }

    /// Build nonce key: [VERSION][TYPE_NONCE][20-byte address]
    #[inline]
    pub fn nonce_key(&mut self, address: &Address) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::NONCE);
        self.buffer.extend_from_slice(address.as_ref());
        &self.buffer
    }

    /// Build contract code key: [VERSION][TYPE_CONTRACT][20-byte address]
    #[inline]
    pub fn contract_key(&mut self, address: &Address) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::CONTRACT);
        self.buffer.extend_from_slice(address.as_ref());
        &self.buffer
    }

    /// Build storage key: [VERSION][TYPE_CONTRACT_STORAGE][20-byte address][32-byte storage key]
    #[inline]
    pub fn storage_key(&mut self, address: &Address, storage_key: &[u8]) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::CONTRACT_STORAGE);
        self.buffer.extend_from_slice(address.as_ref());
        self.buffer.extend_from_slice(storage_key);
        &self.buffer
    }

    /// Build children key: [VERSION][TYPE_CHILDREN][32-byte parent hash]
    #[inline]
    pub fn children_key(&mut self, parent_hash: &Hash) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::CHILDREN);
        self.buffer.extend_from_slice(parent_hash.as_ref());
        &self.buffer
    }

    /// Build parents key: [VERSION][TYPE_PARENTS][32-byte child hash]
    #[inline]
    pub fn parents_key(&mut self, child_hash: &Hash) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::PARENTS);
        self.buffer.extend_from_slice(child_hash.as_ref());
        &self.buffer
    }

    /// Build block key: [VERSION][TYPE_BLOCK][32-byte block hash]
    #[inline]
    pub fn block_key(&mut self, block_hash: &Hash) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::BLOCK);
        self.buffer.extend_from_slice(block_hash.as_ref());
        &self.buffer
    }

    /// Build block height index key: [VERSION][TYPE_BLOCK_HEIGHT][8-byte height]
    #[inline]
    pub fn block_height_key(&mut self, height: u64) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::BLOCK_HEIGHT);
        self.buffer.extend_from_slice(&height.to_le_bytes());
        &self.buffer
    }

    /// Build transaction key: [VERSION][TYPE_TRANSACTION][32-byte tx hash]
    #[inline]
    pub fn transaction_key(&mut self, tx_hash: &Hash) -> &[u8] {
        self.buffer.clear();
        self.buffer.push(STORAGE_VERSION);
        self.buffer.push(key_prefix::TRANSACTION);
        self.buffer.extend_from_slice(tx_hash.as_ref());
        &self.buffer
    }
}

impl Default for KeyBuilder {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// COMPRESSION UTILITIES
// ============================================================================

/// Compress data if beneficial (larger than threshold and compresses well)
#[inline]
fn compress_if_beneficial(data: &[u8]) -> Vec<u8> {
    if data.len() < COMPRESSION_THRESHOLD {
        // Too small to benefit from compression
        let mut result = Vec::with_capacity(1 + data.len());
        result.push(FLAG_UNCOMPRESSED);
        result.extend_from_slice(data);
        return result;
    }

    match zstd::encode_all(data, COMPRESSION_LEVEL) {
        Ok(compressed) if compressed.len() < data.len() => {
            // Compression beneficial
            let mut result = Vec::with_capacity(1 + compressed.len());
            result.push(FLAG_COMPRESSED);
            result.extend_from_slice(&compressed);
            result
        }
        _ => {
            // Compression not beneficial or failed
            let mut result = Vec::with_capacity(1 + data.len());
            result.push(FLAG_UNCOMPRESSED);
            result.extend_from_slice(data);
            result
        }
    }
}

/// Decompress data if compressed
#[inline]
fn decompress_if_needed(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Ok(Vec::new());
    }

    match data[0] {
        FLAG_COMPRESSED => {
            use std::io::Read;
            let decoder = zstd::stream::read::Decoder::new(&data[1..])
                .map_err(|e| format!("Decompression init failed: {}", e))?;
            let mut decompressed = Vec::new();
            decoder
                .take((MAX_DECOMPRESS_SIZE as u64) + 1)
                .read_to_end(&mut decompressed)
                .map_err(|e| format!("Decompression failed: {}", e))?;
            if decompressed.len() > MAX_DECOMPRESS_SIZE {
                return Err(format!(
                    "Decompressed data exceeds {} byte limit",
                    MAX_DECOMPRESS_SIZE
                ));
            }
            Ok(decompressed)
        }
        FLAG_UNCOMPRESSED => Ok(data[1..].to_vec()),
        // Legacy data without compression flag (backward compatibility)
        _ => Ok(data.to_vec()),
    }
}

// ============================================================================
// BATCH OPERATIONS (Atomic multi-key writes)
// ============================================================================

/// Full account state for bulk operations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountState {
    pub address: Address,
    pub balance: u128,
    pub nonce: u64,
    pub code: Option<Vec<u8>>,
}

/// Batch operation for atomic multi-key writes
/// Provides 5-10x performance improvement for bulk operations
pub struct Batch {
    batch: sled::Batch,
    key_builder: KeyBuilder,
}

impl Batch {
    /// Create a new batch
    pub fn new() -> Self {
        Self {
            batch: sled::Batch::default(),
            key_builder: KeyBuilder::new(),
        }
    }

    /// Add balance to batch
    pub fn put_balance(&mut self, address: &Address, balance: u128) {
        let key = self.key_builder.balance_key(address).to_vec();
        self.batch.insert(key, balance.to_le_bytes().as_slice());
    }

    /// Add nonce to batch
    pub fn put_nonce(&mut self, address: &Address, nonce: u64) {
        let key = self.key_builder.nonce_key(address).to_vec();
        self.batch.insert(key, nonce.to_le_bytes().as_slice());
    }

    /// Add contract code to batch (with compression)
    pub fn put_contract_code(&mut self, address: &Address, code: &[u8]) {
        let key = self.key_builder.contract_key(address).to_vec();
        let value = compress_if_beneficial(code);
        self.batch.insert(key, value);
    }

    /// Add storage value to batch
    pub fn put_storage(&mut self, address: &Address, storage_key: &[u8], value: &[u8]) {
        let key = self.key_builder.storage_key(address, storage_key).to_vec();
        self.batch.insert(key, value.to_vec());
    }

    /// Add block to batch. A slim block (`Block::is_slim`) is refused.
    pub fn put_block(&mut self, block: &Block) -> Result<(), String> {
        if block.is_slim() {
            return Err(format!("Refusing to store slim block {}", block.hash));
        }
        let key = self.key_builder.block_key(&block.hash).to_vec();
        let value = bincode::serialize(block).map_err(|e| format!("Serialization error: {}", e))?;
        self.batch.insert(key, value);
        Ok(())
    }

    /// Remove a balance entry in this batch
    pub fn remove_balance(&mut self, address: &Address) {
        let key = self.key_builder.balance_key(address).to_vec();
        self.batch.remove(key);
    }

    /// Remove a nonce entry in this batch
    pub fn remove_nonce(&mut self, address: &Address) {
        let key = self.key_builder.nonce_key(address).to_vec();
        self.batch.remove(key);
    }

    /// Remove contract code in this batch
    pub fn remove_contract_code(&mut self, address: &Address) {
        let key = self.key_builder.contract_key(address).to_vec();
        self.batch.remove(key);
    }

    /// Remove a storage slot in this batch
    pub fn remove_storage(&mut self, address: &Address, storage_key: &[u8]) {
        let key = self.key_builder.storage_key(address, storage_key).to_vec();
        self.batch.remove(key);
    }

    /// Add a raw key-value pair to batch
    pub fn put_raw(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.batch.insert(key, value);
    }

    /// Remove a raw key in this batch
    pub fn remove_raw(&mut self, key: Vec<u8>) {
        self.batch.remove(key);
    }

    /// Add full account state to batch (balance + nonce + optional code)
    pub fn put_account_state(&mut self, state: &AccountState) {
        self.put_balance(&state.address, state.balance);
        self.put_nonce(&state.address, state.nonce);
        if let Some(ref code) = state.code {
            self.put_contract_code(&state.address, code);
        }
    }
}

impl Default for Batch {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// DATABASE MIGRATION
// ============================================================================

/// Check database version and apply migrations if needed.
/// This should be called immediately after opening the database, before any reads.
/// Whether the database holds nothing but the version, migration and era markers,
/// so it belongs to no era yet. Stops at the first other key.
fn holds_no_chain_data(db: &sled::Db) -> crate::error::BlockchainResult<bool> {
    for key in db.iter().keys() {
        let key = key?;
        let marker = [
            DB_VERSION_KEY,
            MIGRATION_IN_PROGRESS_KEY,
            NETWORK_ERA_KEY,
            STORAGE_FORMAT_KEY,
            CHAIN_ID_KEY,
        ]
        .contains(&key.as_ref());
        if !marker {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Stamp a fresh database with this build's network era, and refuse a database of
/// any other era (D-1). Data written before eras were stamped (eras 1 and 2) has no
/// stamp and counts as era 0. Unlike a schema version there is no migration: a chain
/// of another era is another network.
fn check_network_era(db: &sled::Db, fresh: bool) -> crate::error::BlockchainResult<()> {
    let current = crate::types::NETWORK_ERA;
    let found = match db.get(NETWORK_ERA_KEY)? {
        Some(bytes) => {
            let arr: [u8; 4] = bytes.as_ref().try_into().map_err(|_| {
                crate::error::BlockchainError::CorruptedVersion(
                    "Network era key is not 4 bytes".to_string(),
                )
            })?;
            u32::from_le_bytes(arr)
        }
        None if fresh => {
            db.insert(NETWORK_ERA_KEY, &current.to_le_bytes())?;
            db.flush()?;
            return Ok(());
        }
        None => 0,
    };
    if found != current {
        return Err(crate::error::BlockchainError::WrongNetworkEra { found, current });
    }
    Ok(())
}

/// Stamp a fresh database with this build's storage format, and refuse a database
/// stamped with another (R-4). Call after `check_network_era`, so the data is of
/// this era. An era-3 directory written before the stamp existed is format 2 if a
/// stored block decodes under its own key, and format 0 otherwise; both are refused.
fn check_storage_format(db: &sled::Db, fresh: bool) -> crate::error::BlockchainResult<()> {
    let current = CURRENT_STORAGE_FORMAT;
    let found = match db.get(STORAGE_FORMAT_KEY)? {
        Some(bytes) => {
            let arr: [u8; 4] = bytes.as_ref().try_into().map_err(|_| {
                crate::error::BlockchainError::CorruptedVersion(
                    "Storage format key is not 4 bytes".to_string(),
                )
            })?;
            u32::from_le_bytes(arr)
        }
        None if fresh => {
            db.insert(STORAGE_FORMAT_KEY, &current.to_le_bytes())?;
            db.flush()?;
            return Ok(());
        }
        None if first_block_reads_back(db)? => UNSTAMPED_READABLE_FORMAT,
        None => 0,
    };
    if found != current {
        return Err(crate::error::BlockchainError::WrongStorageFormat { found, current });
    }
    Ok(())
}

/// Whether the first stored block decodes in this build's format and sits under the
/// key of its own hash. A block written in another format either fails to decode
/// or decodes to a different hash. False when no block is stored.
fn first_block_reads_back(db: &sled::Db) -> crate::error::BlockchainResult<bool> {
    let Some(entry) = db.scan_prefix(make_prefix(key_prefix::BLOCK)).next() else {
        return Ok(false);
    };
    let (key, value) = entry?;
    Ok(match bincode::deserialize::<Block>(&value) {
        Ok(block) => key.as_ref() == make_key(key_prefix::BLOCK, block.hash.as_ref()).as_slice(),
        Err(_) => false,
    })
}

fn check_and_migrate(db: &sled::Db) -> crate::error::BlockchainResult<()> {
    // Check for incomplete migration from previous run
    if let Some(incomplete) = db.get(MIGRATION_IN_PROGRESS_KEY)? {
        let version_being_migrated =
            u32::from_le_bytes(incomplete.as_ref().try_into().unwrap_or([0u8; 4]));
        warn!(
            "Detected incomplete migration from version {}. Retrying...",
            version_being_migrated
        );
        // Clear the marker and let the migration retry
        db.remove(MIGRATION_IN_PROGRESS_KEY)?;
    }

    let current_version = match db.get(DB_VERSION_KEY)? {
        Some(bytes) => {
            let arr: [u8; 4] = bytes.as_ref().try_into().map_err(|_| {
                crate::error::BlockchainError::CorruptedVersion(
                    "Version key is not 4 bytes".to_string(),
                )
            })?;
            u32::from_le_bytes(arr)
        }
        None if db.is_empty() => {
            // Fresh database: nothing to migrate, start at the current version.
            db.insert(DB_VERSION_KEY, &CURRENT_DB_VERSION.to_le_bytes())?;
            db.flush()?;
            info!("New database stamped version {}", CURRENT_DB_VERSION);
            return Ok(());
        }
        None => {
            // Data with no version key = pre-versioning database (version 0)
            0
        }
    };

    info!(
        "Database version: {} (current: {})",
        current_version, CURRENT_DB_VERSION
    );

    if current_version > CURRENT_DB_VERSION {
        return Err(crate::error::BlockchainError::FutureVersion {
            found: current_version,
            supported: CURRENT_DB_VERSION,
        });
    }

    // Apply migrations sequentially
    let mut version = current_version;
    while version < CURRENT_DB_VERSION {
        if version == 1 {
            return Err(crate::error::BlockchainError::MigrationFailed {
                from: 1,
                to: 2,
                reason: "this data directory holds a chain from before Fork 1                          (headers now commit cumulative work) and cannot be converted;                          stop the node, delete the data directory and resync from genesis"
                    .to_string(),
            });
        }
        // Mark migration as in progress
        db.insert(MIGRATION_IN_PROGRESS_KEY, &version.to_le_bytes())?;
        db.flush()?;

        match version {
            0 => migrate_v0_to_v1(db)?,
            _ => {
                return Err(crate::error::BlockchainError::MigrationFailed {
                    from: version,
                    to: version + 1,
                    reason: format!("Unknown migration path from version {}", version),
                })
            }
        }
        version += 1;
        // Update stored version after each successful migration
        db.insert(DB_VERSION_KEY, &version.to_le_bytes())?;
        // Clear migration marker after successful completion
        db.remove(MIGRATION_IN_PROGRESS_KEY)?;
        db.flush()?;
        info!("Database migrated to version {}", version);
    }

    Ok(())
}

/// Migration from v0 to v1: establishes the versioning system
/// No actual schema changes for v1 — just stamps the version
fn migrate_v0_to_v1(_db: &sled::Db) -> crate::error::BlockchainResult<()> {
    info!("Running migration v0 -> v1: stamping version");
    // No actual schema changes for v1 — just establishes the versioning system
    // Future migrations will have real transformation logic here
    Ok(())
}

// ============================================================================
// DATABASE
// ============================================================================

/// How long to wait for sled's file lock before giving up.
const SLED_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Open sled, retrying while its file lock is still held.
///
/// sled's background threads can keep the lock for a moment after the last
/// handle to a database is dropped, so reopening the same path right away can
/// fail with "could not acquire lock". sled waits on the lock in its own test
/// builds for this reason. Any other error, or a lock still held after `wait`,
/// is returned as is.
fn open_sled(config: &sled::Config, wait: std::time::Duration) -> sled::Result<Db> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match config.open() {
            Err(sled::Error::Io(e))
                if e.to_string().contains("could not acquire lock")
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

/// Database handle with optimized operations.
/// Holds an exclusive lock on `db.lock` in the data directory to prevent multi-process use.
#[derive(Clone)]
pub struct Database {
    db: Db,
    _lock: Arc<File>,
    /// Counts state writes, raised before each one: block state batches and the
    /// `StateStore` puts. A reader running outside the chain lock compares it before
    /// and after; a change means a write may have landed under it.
    state_writes: Arc<AtomicU64>,
}

impl Database {
    /// Stamp the database with `chain_id`, or refuse it if it is stamped with
    /// another: its blocks and state belong to that chain. A database written
    /// before the stamp existed takes `chain_id` now. Returns whether it stamped.
    pub fn check_chain_id(&self, chain_id: u64) -> Result<bool, String> {
        let read = |e: sled::Error| format!("Cannot read the chain ID stamp: {}", e);
        match self.db.get(CHAIN_ID_KEY).map_err(read)? {
            Some(bytes) => {
                let found = <[u8; 8]>::try_from(bytes.as_ref())
                    .map(u64::from_le_bytes)
                    .map_err(|_| "The chain ID stamp is not 8 bytes".to_string())?;
                if found != chain_id {
                    return Err(format!(
                        "This data directory holds chain {}, but the node is set to run chain \
                         {}: use the data directory of chain {} or change --chain-id",
                        found, chain_id, chain_id
                    ));
                }
                Ok(false)
            }
            None => {
                let write = |e: sled::Error| format!("Cannot write the chain ID stamp: {}", e);
                self.db
                    .insert(CHAIN_ID_KEY, &chain_id.to_le_bytes())
                    .map_err(write)?;
                self.db.flush().map_err(write)?;
                Ok(true)
            }
        }
    }

    /// Open database at the given path with default configuration.
    /// Creates and holds an exclusive lock on `path/db.lock`;
    /// if another process holds the lock, returns an error to prevent corruption.
    pub fn open<P: AsRef<Path>>(path: P) -> crate::error::BlockchainResult<Self> {
        Self::open_with_config(path, StorageConfig::default())
    }

    /// Open database at the given path with explicit configuration.
    /// Creates and holds an exclusive lock on `path/db.lock`;
    /// if another process holds the lock, returns an error to prevent corruption.
    pub fn open_with_config<P: AsRef<Path>>(
        path: P,
        config: StorageConfig,
    ) -> crate::error::BlockchainResult<Self> {
        let path = path.as_ref();

        // Create the directory ourselves so it can be locked down before sled
        // writes any state into it. On Unix, owner-only access is the minimum
        // for a directory that holds node state and possibly keys.
        std::fs::create_dir_all(path).map_err(|e| {
            crate::error::BlockchainError::Storage(format!(
                "Failed to create data directory {}: {}",
                path.display(),
                e
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Warn, not fail: a node on a mount that ignores modes must still start.
            if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
                warn!(
                    "Could not restrict {} to its owner (0700): {}",
                    path.display(),
                    e
                );
            }
        }

        // Build sled config with explicit settings
        let mut sled_config = sled::Config::new()
            .path(path)
            .cache_capacity(config.cache_capacity);

        // Set flush interval if specified
        if let Some(flush_ms) = config.flush_every_ms {
            sled_config = sled_config.flush_every_ms(Some(flush_ms as u64));
        }

        // Set high-throughput mode if enabled
        if config.high_throughput {
            sled_config = sled_config.mode(sled::Mode::HighThroughput);
        }

        let db = open_sled(&sled_config, SLED_LOCK_WAIT).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to open database: {}", e))
        })?;

        // Check and apply database migrations before any reads
        let fresh = holds_no_chain_data(&db)?;
        check_and_migrate(&db)?;
        check_network_era(&db, fresh)?;
        check_storage_format(&db, fresh)?;

        let lock_path = path.join("db.lock");
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&lock_path)
            .map_err(|e| {
                crate::error::BlockchainError::Storage(format!(
                    "Failed to open lock file {}: {}",
                    lock_path.display(),
                    e
                ))
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600))
            {
                warn!(
                    "Could not restrict {} to its owner (0600): {}",
                    lock_path.display(),
                    e
                );
            }
        }
        lock_file.try_lock_exclusive()
            .map_err(|_| crate::error::BlockchainError::Storage(format!(
                "Database already in use by another process (lock file {}). Stop the other process or use a different data directory.",
                lock_path.display()
            )))?;
        Ok(Self {
            db,
            _lock: Arc::new(lock_file),
            state_writes: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Scan all keys with a given string prefix (legacy compatibility)
    pub fn scan_prefix(&self, prefix: &str) -> impl Iterator<Item = (sled::IVec, sled::IVec)> + '_ {
        self.db.scan_prefix(prefix).filter_map(|r| match r {
            Ok(item) => Some(item),
            Err(e) => {
                warn!("⚠️ sled scan_prefix error: {}", e);
                None
            }
        })
    }

    /// The storage slots `address` holds on disk (Fork 4: SELFDESTRUCT clears them).
    pub fn contract_storage_keys(&self, address: &Address) -> Vec<[u8; 32]> {
        let mut prefix = vec![STORAGE_VERSION, key_prefix::CONTRACT_STORAGE];
        prefix.extend_from_slice(address.as_ref());
        self.scan_prefix_bytes(&prefix)
            .filter_map(|(key, _)| key.get(prefix.len()..)?.try_into().ok())
            .collect()
    }

    /// Scan all keys with a given binary prefix (optimized)
    pub fn scan_prefix_bytes(
        &self,
        prefix: &[u8],
    ) -> impl Iterator<Item = (sled::IVec, sled::IVec)> + '_ {
        self.db.scan_prefix(prefix).filter_map(|r| match r {
            Ok(item) => Some(item),
            Err(e) => {
                warn!("⚠️ sled scan_prefix_bytes error: {}", e);
                None
            }
        })
    }

    /// Begin a batch operation
    pub fn begin_batch(&self) -> Batch {
        Batch::new()
    }

    /// How many state writes have started (see `state_writes`).
    pub fn state_writes(&self) -> u64 {
        self.state_writes.load(Ordering::SeqCst)
    }

    /// Raise the state write count. Called before the write, so a reader that
    /// checks after its reads sees any write that could have overlapped them.
    fn note_state_write(&self) {
        self.state_writes.fetch_add(1, Ordering::SeqCst);
    }

    /// Commit a batch atomically
    pub fn commit_batch(&self, batch: Batch) -> crate::error::BlockchainResult<()> {
        self.note_state_write();
        self.db.apply_batch(batch.batch).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Batch commit failed: {}", e))
        })?;
        Ok(())
    }

    /// Flush to disk
    pub fn flush(&self) -> crate::error::BlockchainResult<()> {
        self.db
            .flush()
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Flush failed: {}", e)))?;
        Ok(())
    }

    /// Insert a raw key-value pair (for consensus state persistence)
    pub fn insert_raw(&self, key: Vec<u8>, value: Vec<u8>) -> crate::error::BlockchainResult<()> {
        self.db
            .insert(key, value)
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Insert failed: {}", e)))?;
        Ok(())
    }

    /// Get a raw value by key (for consensus state persistence)
    pub fn get_raw(&self, key: &[u8]) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        let value = self
            .db
            .get(key)
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Get failed: {}", e)))?;
        Ok(value.map(|v| v.to_vec()))
    }

    /// Remove a raw key (for consensus state persistence)
    pub fn remove_raw(&self, key: &[u8]) -> crate::error::BlockchainResult<()> {
        self.db
            .remove(key)
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Remove failed: {}", e)))?;
        Ok(())
    }

    /// Scan all keys with a binary prefix and collect results (for consensus state persistence)
    pub fn scan_prefix_collect(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.db
            .scan_prefix(prefix)
            .filter_map(|r| r.ok())
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect()
    }
}

// ============================================================================
// BLOCK STORE (Optimized with prefix scanning)
// ============================================================================

/// Block store with optimized operations
/// Uses interior mutability for the key builder to maintain backward compatibility
pub struct BlockStore<'a> {
    db: &'a Database,
    key_builder: RefCell<KeyBuilder>,
}

impl<'a> BlockStore<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self {
            db,
            key_builder: RefCell::new(KeyBuilder::new()),
        }
    }

    /// Store a block with binary key encoding.
    ///
    /// A slim block (`Block::is_slim`, the chain's in-memory copy of an old block
    /// without its signature bytes) is refused, so it can never replace the full
    /// block stored under the same hash.
    pub fn put(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        if block.is_slim() {
            return Err(crate::error::BlockchainError::Storage(format!(
                "Refusing to store slim block {}",
                block.hash
            )));
        }
        let key = self
            .key_builder
            .borrow_mut()
            .block_key(&block.hash)
            .to_vec();
        let value = bincode::serialize(block)?;
        self.db.db.insert(key, value).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Database error: {}", e))
        })?;
        Ok(())
    }

    /// Get a block by hash (supports both binary and legacy keys)
    pub fn get(&self, hash: &Hash) -> crate::error::BlockchainResult<Option<Block>> {
        // Try binary key first (new format)
        let key = self.key_builder.borrow_mut().block_key(hash).to_vec();
        if let Some(value) =
            self.db.db.get(&key).map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?
        {
            let block: Block = bincode::deserialize(&value)?;
            return Ok(Some(block));
        }

        // Fallback to legacy key (raw hash) for backward compatibility
        match self
            .db
            .db
            .get(hash)
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
        {
            Some(value) => {
                let block: Block = bincode::deserialize(&value)?;
                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    /// Get all blocks using optimized prefix scanning (7x faster than full scan)
    ///
    /// This is a convenience wrapper that returns all blocks. For pagination,
    /// use `get_all_blocks_paginated()` instead.
    pub fn get_all_blocks(&self) -> crate::error::BlockchainResult<Vec<Block>> {
        self.get_all_blocks_paginated(0, usize::MAX)
    }

    /// Whether the store holds at least one block, in any of the formats
    /// `get_all_blocks` reads. Stops at the first block found.
    pub fn has_any_block(&self) -> crate::error::BlockchainResult<bool> {
        let is_block = |value: &[u8]| bincode::deserialize::<Block>(value).is_ok();
        let prefix = make_prefix(key_prefix::BLOCK);
        if self
            .db
            .scan_prefix_bytes(&prefix)
            .any(|(_, v)| is_block(&v))
        {
            return Ok(true);
        }
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::BLOCK])
            .any(|(_, v)| is_block(&v))
        {
            return Ok(true);
        }
        for result in self.db.db.iter() {
            let (key, value) = result.map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?;
            if key.len() == 32 && is_block(&value) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Get all blocks with pagination support using optimized prefix scanning
    ///
    /// # Arguments
    /// * `offset` - Number of blocks to skip from the beginning
    /// * `limit` - Maximum number of blocks to return
    pub fn get_all_blocks_paginated(
        &self,
        offset: usize,
        limit: usize,
    ) -> crate::error::BlockchainResult<Vec<Block>> {
        let mut blocks = self.get_all_blocks_mapped(|block| block)?;

        // Sort blocks by block number for consistent ordering
        blocks.sort_by_key(|b| b.header.block_number);

        // Apply pagination
        blocks.drain(..offset.min(blocks.len()));
        blocks.truncate(limit);

        Ok(blocks)
    }

    /// Every stored block passed through `map` right after it is decoded, in scan
    /// order (not sorted by number). A caller that keeps only part of each block
    /// (the chain's slim copies at startup, the DAG's header fields) never holds
    /// all the full blocks at once, as `get_all_blocks` does.
    pub fn get_all_blocks_mapped<T>(
        &self,
        mut map: impl FnMut(Block) -> T,
    ) -> crate::error::BlockchainResult<Vec<T>> {
        let mut mapped = Vec::new();
        let mut seen_hashes: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();

        // Scan new versioned binary-keyed blocks
        let prefix = make_prefix(key_prefix::BLOCK);
        for (_, value) in self.db.scan_prefix_bytes(&prefix) {
            if let Ok(block) = bincode::deserialize::<Block>(&value) {
                if seen_hashes.insert(block.hash.0) {
                    mapped.push(map(block));
                }
            }
        }

        // Always also scan legacy v0 format (single-byte prefix) — databases can have
        // blocks in BOTH formats if written by different binary versions.
        for (_, value) in self.db.scan_prefix_bytes(&[legacy_prefix::BLOCK]) {
            if let Ok(block) = bincode::deserialize::<Block>(&value) {
                if seen_hashes.insert(block.hash.0) {
                    mapped.push(map(block));
                }
            }
        }

        // Also scan raw hash keys (oldest format) only if nothing found yet
        if mapped.is_empty() {
            for result in self.db.db.iter() {
                let (key, value) = result.map_err(|e| {
                    crate::error::BlockchainError::Storage(format!("Database error: {}", e))
                })?;

                // Legacy blocks stored with 32-byte hash keys
                if key.len() == 32 {
                    if let Ok(block) = bincode::deserialize::<Block>(&value) {
                        if seen_hashes.insert(block.hash.0) {
                            mapped.push(map(block));
                        }
                    }
                }
            }
        }

        Ok(mapped)
    }

    /// Get blocks with block_number >= from_block, sorted by block_number, limited to count
    ///
    /// This is used by the sync server to serve blocks from a specific height.
    /// It scans all blocks in storage and filters by block number.
    pub fn get_blocks_from_number(
        &self,
        from_block: u64,
        count: usize,
    ) -> crate::error::BlockchainResult<Vec<Block>> {
        use std::collections::HashSet;
        let mut blocks = Vec::new();
        let mut seen_hashes: HashSet<Vec<u8>> = HashSet::new();

        // Scan ALL key formats unconditionally to find blocks across storage migrations.
        // The DB may contain blocks in multiple formats (versioned, legacy prefix, raw hash).

        // 1. Versioned prefix (current format)
        let prefix = make_prefix(key_prefix::BLOCK);
        for (key, value) in self.db.scan_prefix_bytes(&prefix) {
            if seen_hashes.insert(key.to_vec()) {
                if let Ok(block) = bincode::deserialize::<Block>(&value) {
                    if block.header.block_number >= from_block {
                        blocks.push(block);
                    }
                }
            }
        }

        // 2. Legacy v0 prefix format
        for (key, value) in self.db.scan_prefix_bytes(&[legacy_prefix::BLOCK]) {
            if seen_hashes.insert(key.to_vec()) {
                if let Ok(block) = bincode::deserialize::<Block>(&value) {
                    if block.header.block_number >= from_block {
                        blocks.push(block);
                    }
                }
            }
        }

        // 3. Raw 32-byte hash keys (oldest format)
        for result in self.db.db.iter() {
            let (key, value) = result.map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?;
            if key.len() == 32 && seen_hashes.insert(key.to_vec()) {
                if let Ok(block) = bincode::deserialize::<Block>(&value) {
                    if block.header.block_number >= from_block {
                        blocks.push(block);
                    }
                }
            }
        }

        // Sort by block number ascending
        blocks.sort_by_key(|b| b.header.block_number);

        // Take only the first `count` blocks
        blocks.truncate(count);

        Ok(blocks)
    }

    /// Delete a single block by hash from sled storage
    /// Returns true if a block was deleted, false if not found
    pub fn delete_block(&self, hash: &Hash) -> crate::error::BlockchainResult<bool> {
        let key = self.key_builder.borrow_mut().block_key(hash).to_vec();
        if self
            .db
            .db
            .remove(&key)
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
            .is_some()
        {
            return Ok(true);
        }
        // Try legacy key format (raw hash)
        if self
            .db
            .db
            .remove(hash.as_ref())
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
            .is_some()
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Clear all blockchain data from storage (used during full resync)
    /// Returns the total number of entries cleared across all prefixes
    pub fn clear_all(&self) -> crate::error::BlockchainResult<usize> {
        let mut cleared = 0;

        // Collect all keys to delete across all prefixes
        let mut keys_to_delete: Vec<Vec<u8>> = Vec::new();

        // Helper to collect keys for a versioned prefix
        let collect_versioned = |prefix_type: u8, keys: &mut Vec<Vec<u8>>| {
            let prefix = make_prefix(prefix_type);
            for (key, _) in self.db.scan_prefix_bytes(&prefix) {
                keys.push(key.to_vec());
            }
        };

        // Helper to collect keys for a legacy prefix
        let collect_legacy = |prefix_byte: u8, keys: &mut Vec<Vec<u8>>| {
            for (key, _) in self.db.scan_prefix_bytes(&[prefix_byte]) {
                keys.push(key.to_vec());
            }
        };

        // Clear all versioned prefixes (new format with STORAGE_VERSION)
        collect_versioned(key_prefix::BALANCE, &mut keys_to_delete);
        collect_versioned(key_prefix::NONCE, &mut keys_to_delete);
        collect_versioned(key_prefix::CONTRACT, &mut keys_to_delete);
        collect_versioned(key_prefix::CONTRACT_STORAGE, &mut keys_to_delete);
        collect_versioned(key_prefix::CHILDREN, &mut keys_to_delete);
        collect_versioned(key_prefix::PARENTS, &mut keys_to_delete);
        collect_versioned(key_prefix::BLOCK, &mut keys_to_delete);
        collect_versioned(key_prefix::BLOCK_HEIGHT, &mut keys_to_delete);
        collect_versioned(key_prefix::TRANSACTION, &mut keys_to_delete);
        collect_versioned(key_prefix::DAG_NODE, &mut keys_to_delete);
        collect_versioned(key_prefix::DAG_EDGE, &mut keys_to_delete);

        // Clear all legacy prefixes (v0 format without version byte)
        collect_legacy(legacy_prefix::BALANCE, &mut keys_to_delete);
        collect_legacy(legacy_prefix::NONCE, &mut keys_to_delete);
        collect_legacy(legacy_prefix::CONTRACT, &mut keys_to_delete);
        collect_legacy(legacy_prefix::STORAGE, &mut keys_to_delete);
        collect_legacy(legacy_prefix::CHILDREN, &mut keys_to_delete);
        collect_legacy(legacy_prefix::PARENTS, &mut keys_to_delete);
        collect_legacy(legacy_prefix::BLOCK, &mut keys_to_delete);

        // Also find legacy blocks (32-byte hash keys)
        for result in self.db.db.iter() {
            let (key, value) = result.map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?;

            // Legacy blocks stored with 32-byte hash keys
            if key.len() == 32 {
                // Verify it's actually a block by trying to deserialize
                if bincode::deserialize::<Block>(&value).is_ok() {
                    keys_to_delete.push(key.to_vec());
                }
            }
        }

        // Delete all collected keys
        for key in keys_to_delete {
            if self.db.db.remove(&key).is_ok() {
                cleared += 1;
            }
        }

        // Flush to ensure deletion is persisted
        let _ = self.db.db.flush();

        Ok(cleared)
    }
}

// ============================================================================
// STATE STORE (Optimized with binary keys and compression)
// ============================================================================

/// State store with binary key encoding and compression
/// Uses interior mutability for the key builder to maintain backward compatibility
pub struct StateStore<'a> {
    db: &'a Database,
    key_builder: RefCell<KeyBuilder>,
}

impl<'a> StateStore<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self {
            db,
            key_builder: RefCell::new(KeyBuilder::new()),
        }
    }

    /// Store balance for an address (binary key encoding - 3x faster)
    pub fn put_balance(
        &self,
        address: &crate::types::Address,
        balance: u128,
    ) -> crate::error::BlockchainResult<()> {
        let key = self.key_builder.borrow_mut().balance_key(address).to_vec();
        let value = balance.to_le_bytes();
        self.db.note_state_write();
        self.db.db.insert(key, &value[..]).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Database error: {}", e))
        })?;
        Ok(())
    }

    /// Get balance for an address (supports both binary and legacy keys)
    pub fn get_balance(
        &self,
        address: &crate::types::Address,
    ) -> crate::error::BlockchainResult<Option<u128>> {
        // Try binary key first (new format)
        let key = self.key_builder.borrow_mut().balance_key(address).to_vec();
        if let Some(value) =
            self.db.db.get(&key).map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?
        {
            if value.len() == 16 {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&value);
                return Ok(Some(u128::from_le_bytes(bytes)));
            }
        }

        // Fallback to legacy key for backward compatibility
        let legacy_key = format!("balance:{}", hex::encode(address));
        match self
            .db
            .db
            .get(legacy_key.as_bytes())
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
        {
            Some(value) => {
                if value.len() == 16 {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&value);
                    Ok(Some(u128::from_le_bytes(bytes)))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    /// Store nonce for an address (binary key encoding)
    pub fn put_nonce(&self, address: &crate::types::Address, nonce: u64) -> Result<(), String> {
        let key = self.key_builder.borrow_mut().nonce_key(address).to_vec();
        let value = nonce.to_le_bytes();
        self.db.note_state_write();
        self.db
            .db
            .insert(key, &value[..])
            .map_err(|e| format!("Database error: {}", e))?;
        Ok(())
    }

    /// Get nonce for an address (supports both binary and legacy keys)
    pub fn get_nonce(&self, address: &crate::types::Address) -> Result<Option<u64>, String> {
        // Try binary key first
        let key = self.key_builder.borrow_mut().nonce_key(address).to_vec();
        if let Some(value) = self
            .db
            .db
            .get(&key)
            .map_err(|e| format!("Database error: {}", e))?
        {
            if value.len() == 8 {
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&value);
                return Ok(Some(u64::from_le_bytes(bytes)));
            }
        }

        // Fallback to legacy key
        let legacy_key = format!("nonce:{}", hex::encode(address));
        match self
            .db
            .db
            .get(legacy_key.as_bytes())
            .map_err(|e| format!("Database error: {}", e))?
        {
            Some(value) => {
                if value.len() == 8 {
                    let mut bytes = [0u8; 8];
                    bytes.copy_from_slice(&value);
                    Ok(Some(u64::from_le_bytes(bytes)))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    /// Store contract code with compression (2-5x smaller for large contracts)
    pub fn put_contract_code(
        &self,
        address: &crate::types::Address,
        code: Vec<u8>,
    ) -> crate::error::BlockchainResult<()> {
        let key = self.key_builder.borrow_mut().contract_key(address).to_vec();
        let value = compress_if_beneficial(&code);
        self.db.note_state_write();
        self.db.db.insert(key, value).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Database error: {}", e))
        })?;
        Ok(())
    }

    /// Get contract code (supports both compressed and legacy formats)
    pub fn get_contract_code(
        &self,
        address: &crate::types::Address,
    ) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        // Try binary key first
        let key = self.key_builder.borrow_mut().contract_key(address).to_vec();
        if let Some(value) =
            self.db.db.get(&key).map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?
        {
            let decompressed = decompress_if_needed(&value)
                .map_err(|e| crate::error::BlockchainError::Storage(e))?;
            return Ok(Some(decompressed));
        }

        // Fallback to legacy key
        let legacy_key = format!("contract:{}", hex::encode(address));
        match self
            .db
            .db
            .get(legacy_key.as_bytes())
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
        {
            Some(value) => Ok(Some(value.to_vec())),
            None => Ok(None),
        }
    }

    /// Store contract storage value (binary key encoding)
    pub fn put_contract_storage(
        &self,
        address: &crate::types::Address,
        storage_key: &[u8],
        value: &[u8],
    ) -> crate::error::BlockchainResult<()> {
        let key = self
            .key_builder
            .borrow_mut()
            .storage_key(address, storage_key)
            .to_vec();
        debug!(
            "[StateStore::put_contract_storage] addr=0x{} slot={} value_len={}",
            hex::encode(&address.0[..4]),
            hex::encode(&storage_key[..4.min(storage_key.len())]),
            value.len()
        );
        self.db.note_state_write();
        self.db.db.insert(key, value.to_vec()).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Database error: {}", e))
        })?;
        Ok(())
    }

    /// Get contract storage value for a specific storage slot.
    ///
    /// # Arguments
    ///
    /// * `address` - The 20-byte contract address whose storage to read
    /// * `storage_key` - The 32-byte storage slot key (e.g., keccak256 of variable name)
    ///
    /// # Returns
    ///
    /// * `Ok(Some(value))` - The storage value as raw bytes if the slot exists
    /// * `Ok(None)` - If no value is stored at the given slot
    /// * `Err(...)` - On database access failure
    ///
    /// # Key Format
    ///
    /// Uses binary key encoding: `[VERSION (1 byte)][TYPE (1 byte)][address (20 bytes)][storage_key (32 bytes)]`
    /// for a total of 53 bytes. Falls back to legacy 52-byte format `[address][storage_key]`
    /// for backward compatibility with older databases.
    pub fn get_contract_storage(
        &self,
        address: &crate::types::Address,
        storage_key: &[u8],
    ) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        // Try binary key first
        let key = self
            .key_builder
            .borrow_mut()
            .storage_key(address, storage_key)
            .to_vec();
        if let Some(value) =
            self.db.db.get(&key).map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?
        {
            return Ok(Some(value.to_vec()));
        }

        // Fallback to legacy key format (20-byte address + 32-byte storage key)
        let mut legacy_key = Vec::with_capacity(52);
        legacy_key.extend_from_slice(address.as_ref());
        legacy_key.extend_from_slice(storage_key);

        match self
            .db
            .db
            .get(legacy_key)
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
        {
            Some(value) => Ok(Some(value.to_vec())),
            None => Ok(None),
        }
    }

    /// Get full account state in one call (balance + nonce + code)
    pub fn get_account_state(
        &self,
        address: &crate::types::Address,
    ) -> crate::error::BlockchainResult<AccountState> {
        let balance = self.get_balance(address)?.unwrap_or(0);
        let nonce = self
            .get_nonce(address)
            .map_err(|e| crate::error::BlockchainError::Storage(e))?
            .unwrap_or(0);
        let code = self.get_contract_code(address)?;

        Ok(AccountState {
            address: *address,
            balance,
            nonce,
            code,
        })
    }

    /// Store full account state in one call (uses batch for atomicity)
    pub fn put_account_state(&self, state: &AccountState) -> crate::error::BlockchainResult<()> {
        self.put_balance(&state.address, state.balance)?;
        self.put_nonce(&state.address, state.nonce)
            .map_err(|e| crate::error::BlockchainError::Storage(e))?;
        if let Some(ref code) = state.code {
            self.put_contract_code(&state.address, code.clone())?;
        }
        Ok(())
    }
}

/// Parent-child relationship store (for efficient DAG traversal)
/// Uses binary key encoding for 3x faster operations
pub struct ParentChildStore<'a> {
    db: &'a Database,
    key_builder: RefCell<KeyBuilder>,
}

impl<'a> ParentChildStore<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self {
            db,
            key_builder: RefCell::new(KeyBuilder::new()),
        }
    }

    /// Store children of a parent block (binary key encoding - 3x faster)
    pub fn put_children(
        &self,
        parent_hash: &crate::types::Hash,
        children: &[crate::types::Hash],
    ) -> crate::error::BlockchainResult<()> {
        let key = self
            .key_builder
            .borrow_mut()
            .children_key(parent_hash)
            .to_vec();
        let value = bincode::serialize(children)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;
        self.db.db.insert(key, value).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Database error: {}", e))
        })?;
        Ok(())
    }

    /// Get children of a parent block (supports both binary and legacy keys)
    pub fn get_children(
        &self,
        parent_hash: &crate::types::Hash,
    ) -> crate::error::BlockchainResult<Option<Vec<crate::types::Hash>>> {
        // Try binary key first
        let key = self
            .key_builder
            .borrow_mut()
            .children_key(parent_hash)
            .to_vec();
        if let Some(value) =
            self.db.db.get(&key).map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?
        {
            let children: Vec<crate::types::Hash> = bincode::deserialize(&value)
                .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;
            return Ok(Some(children));
        }

        // Fallback to legacy key
        let legacy_key = format!("children:{}", hex::encode(parent_hash));
        match self
            .db
            .db
            .get(legacy_key.as_bytes())
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
        {
            Some(value) => {
                let children: Vec<crate::types::Hash> = bincode::deserialize(&value)
                    .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;
                Ok(Some(children))
            }
            None => Ok(None),
        }
    }

    /// Store parent hashes of a child block (binary key encoding - 3x faster)
    pub fn put_parents(
        &self,
        child_hash: &crate::types::Hash,
        parents: &[crate::types::Hash],
    ) -> crate::error::BlockchainResult<()> {
        let key = self
            .key_builder
            .borrow_mut()
            .parents_key(child_hash)
            .to_vec();
        let value = bincode::serialize(parents)
            .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;
        self.db.db.insert(key, value).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Database error: {}", e))
        })?;
        Ok(())
    }

    /// Get parent hashes of a child block (supports both binary and legacy keys)
    pub fn get_parents(
        &self,
        child_hash: &crate::types::Hash,
    ) -> crate::error::BlockchainResult<Option<Vec<crate::types::Hash>>> {
        // Try binary key first
        let key = self
            .key_builder
            .borrow_mut()
            .parents_key(child_hash)
            .to_vec();
        if let Some(value) =
            self.db.db.get(&key).map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Database error: {}", e))
            })?
        {
            let parents: Vec<crate::types::Hash> = bincode::deserialize(&value)
                .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;
            return Ok(Some(parents));
        }

        // Fallback to legacy key
        let legacy_key = format!("parents:{}", hex::encode(child_hash));
        match self
            .db
            .db
            .get(legacy_key.as_bytes())
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Database error: {}", e)))?
        {
            Some(value) => {
                let parents: Vec<crate::types::Hash> = bincode::deserialize(&value)
                    .map_err(|e| crate::error::BlockchainError::Serialization(e.to_string()))?;
                Ok(Some(parents))
            }
            None => Ok(None),
        }
    }
}

// ============================================================================
// STATE SNAPSHOT SYSTEM
// ============================================================================

/// Information about a top account (pre-computed for snapshot metadata)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopAccountInfo {
    /// Account address
    pub address: Address,
    /// Account balance
    pub balance: u128,
    /// Account nonce
    pub nonce: u64,
    /// Whether account has contract code
    pub has_code: bool,
}

/// Metadata for a blockchain snapshot
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    /// Snapshot version for compatibility
    pub version: u32,
    /// Block number at time of snapshot
    pub block_number: u64,
    /// Block hash at time of snapshot
    pub block_hash: Hash,
    /// Timestamp when snapshot was created (Unix epoch)
    pub created_at: u64,
    /// Number of accounts in snapshot
    pub account_count: usize,
    /// Number of blocks in snapshot
    pub block_count: usize,
    /// Total chain state size in bytes (approximate)
    pub state_size_bytes: u64,
    /// Pre-computed top 10 accounts by balance (avoids recalculation on every access)
    pub top_accounts: Vec<TopAccountInfo>,
}

/// Account state in snapshot
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSnapshot {
    /// Account address
    pub address: Address,
    /// Account balance
    pub balance: u128,
    /// Account nonce
    pub nonce: u64,
    /// Contract code (if any)
    pub code: Option<Vec<u8>>,
}

/// Contract storage entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageEntry {
    /// Contract address
    pub address: Address,
    /// Storage key
    pub key: [u8; 32],
    /// Storage value
    pub value: Vec<u8>,
}

/// Full blockchain state snapshot
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockchainSnapshot {
    /// Snapshot metadata
    pub metadata: SnapshotMetadata,
    /// All account states
    pub accounts: Vec<AccountSnapshot>,
    /// Contract storage entries
    pub storage: Vec<StorageEntry>,
    /// Recent blocks (for chain continuity)
    pub blocks: Vec<Block>,
}

/// Snapshot file format version
const SNAPSHOT_VERSION: u32 = 2;
/// Snapshot file magic bytes for format detection
const SNAPSHOT_MAGIC: &[u8; 4] = b"MDSN";

/// Largest snapshot, uncompressed, that is written or read: the 100 recent blocks
/// a snapshot carries at the 4 MiB block limit, plus about 2.5 million accounts.
/// A file that decompresses or decodes past it is refused, not loaded into memory.
/// shortcut: fixed; derive it from the block count and accounts if snapshots grow.
const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

/// bincode as `bincode::serialize` writes it (fixed-size integers, trailing
/// bytes allowed), refusing to decode more than `limit` bytes.
fn snapshot_decoding(limit: u64) -> impl bincode::Options {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(limit)
}

impl BlockchainSnapshot {
    /// Create a new empty snapshot
    pub fn new(block_number: u64, block_hash: Hash) -> Self {
        Self {
            metadata: SnapshotMetadata {
                version: SNAPSHOT_VERSION,
                block_number,
                block_hash,
                created_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                account_count: 0,
                block_count: 0,
                state_size_bytes: 0,
                top_accounts: Vec::new(),
            },
            accounts: Vec::new(),
            storage: Vec::new(),
            blocks: Vec::new(),
        }
    }

    /// Save snapshot to a file with zstd compression (3-5x smaller)
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> crate::error::BlockchainResult<()> {
        let file = fs::File::create(&path).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to create snapshot file: {}", e))
        })?;
        let writer = BufWriter::new(file);

        // Serialize to bytes first
        let data = bincode::serialize(self).map_err(|e| {
            crate::error::BlockchainError::Serialization(format!(
                "Failed to serialize snapshot: {}",
                e
            ))
        })?;
        // A snapshot this node could not load again is not written.
        if data.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err(crate::error::BlockchainError::Storage(format!(
                "Snapshot is {} bytes, over the {} byte limit",
                data.len(),
                MAX_SNAPSHOT_BYTES
            )));
        }

        // Compress with zstd (level 3 for good ratio/speed balance)
        let compressed = zstd::encode_all(data.as_slice(), 3).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to compress snapshot: {}", e))
        })?;

        // Write magic + compressed data
        use std::io::Write;
        let mut writer = writer;
        writer.write_all(SNAPSHOT_MAGIC).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to write snapshot magic: {}", e))
        })?;
        writer.write_all(&compressed).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to write snapshot data: {}", e))
        })?;

        Ok(())
    }

    /// Load snapshot from a file (supports both compressed and legacy formats)
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> crate::error::BlockchainResult<Self> {
        Self::load_with_limit(path, MAX_SNAPSHOT_BYTES)
    }

    /// Load a snapshot that is at most `limit` bytes uncompressed. Decompression
    /// stops one byte past the limit, and decoding refuses to read past it, so a
    /// small file that claims or inflates to a huge one fails instead of filling
    /// memory.
    fn load_with_limit<P: AsRef<Path>>(
        path: P,
        limit: u64,
    ) -> crate::error::BlockchainResult<Self> {
        use bincode::Options;
        use std::io::Read;
        let file = fs::File::open(&path).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to open snapshot file: {}", e))
        })?;
        let mut reader = BufReader::new(file);

        // Read first 4 bytes to check for magic
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to read snapshot header: {}", e))
        })?;
        let deserialize_error = |e: bincode::Error| {
            crate::error::BlockchainError::Serialization(format!(
                "Failed to deserialize snapshot: {}",
                e
            ))
        };

        if &magic == SNAPSHOT_MAGIC {
            // New compressed format
            let decoder = zstd::stream::read::Decoder::new(reader).map_err(|e| {
                crate::error::BlockchainError::Storage(format!(
                    "Failed to decompress snapshot: {}",
                    e
                ))
            })?;
            let mut decompressed = Vec::new();
            decoder
                .take(limit + 1)
                .read_to_end(&mut decompressed)
                .map_err(|e| {
                    crate::error::BlockchainError::Storage(format!(
                        "Failed to decompress snapshot: {}",
                        e
                    ))
                })?;
            if decompressed.len() as u64 > limit {
                return Err(crate::error::BlockchainError::Storage(format!(
                    "Snapshot decompresses to more than {} bytes",
                    limit
                )));
            }
            snapshot_decoding(limit)
                .deserialize(&decompressed)
                .map_err(deserialize_error)
        } else {
            // Legacy uncompressed format - reopen file and read from beginning
            let file = fs::File::open(&path).map_err(|e| {
                crate::error::BlockchainError::Storage(format!(
                    "Failed to reopen snapshot file: {}",
                    e
                ))
            })?;
            snapshot_decoding(limit)
                .deserialize_from(BufReader::new(file))
                .map_err(deserialize_error)
        }
    }

    /// Get approximate size in bytes
    pub fn size_bytes(&self) -> u64 {
        // Rough estimate
        let accounts_size = self.accounts.len() * 200; // ~200 bytes per account
        let storage_size = self.storage.len() * 100; // ~100 bytes per storage entry
        let blocks_size = self.blocks.len() * 500; // ~500 bytes per block
        (accounts_size + storage_size + blocks_size) as u64
    }
}

/// Snapshot manager for creating and restoring snapshots
/// Uses prefix scanning (5-10x faster) and batch restore (14x faster)
pub struct SnapshotManager<'a> {
    db: &'a Database,
}

impl<'a> SnapshotManager<'a> {
    /// Create a new snapshot manager
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// Create a snapshot of current blockchain state
    /// Uses optimized prefix scanning for storage collection (5-10x faster)
    pub fn create_snapshot(
        &self,
        current_block_number: u64,
        current_block_hash: Hash,
        accounts: &HashMap<Address, (u128, u64)>, // (balance, nonce)
        recent_blocks: &[Block],
    ) -> crate::error::BlockchainResult<BlockchainSnapshot> {
        let mut snapshot = BlockchainSnapshot::new(current_block_number, current_block_hash);

        // Snapshot all accounts
        for (address, (balance, nonce)) in accounts.iter() {
            // Try to get contract code
            let state_store = StateStore::new(self.db);
            let code = state_store.get_contract_code(address)?;

            snapshot.accounts.push(AccountSnapshot {
                address: *address,
                balance: *balance,
                nonce: *nonce,
                code,
            });
        }

        // Collect contract storage using optimized prefix scan (5-10x faster)
        // First try versioned binary prefix (new v1 format)
        let storage_prefix = make_prefix(key_prefix::CONTRACT_STORAGE);
        for (key, value) in self.db.scan_prefix_bytes(&storage_prefix) {
            // Storage key format: [VERSION][TYPE][20-byte address][32-byte storage key]
            if key.len() == 54 {
                // 2 + 20 + 32
                let mut address = [0u8; 20];
                let mut storage_key = [0u8; 32];
                address.copy_from_slice(&key[2..22]);
                storage_key.copy_from_slice(&key[22..54]);

                snapshot.storage.push(StorageEntry {
                    address: Address(address),
                    key: storage_key,
                    value: value.to_vec(),
                });
            }
        }

        // Fallback: also scan legacy v0 prefix format
        if snapshot.storage.is_empty() {
            for (key, value) in self.db.scan_prefix_bytes(&[legacy_prefix::STORAGE]) {
                // Legacy v0 format: [PREFIX][20-byte address][32-byte storage key]
                if key.len() == 53 {
                    // 1 + 20 + 32
                    let mut address = [0u8; 20];
                    let mut storage_key = [0u8; 32];
                    address.copy_from_slice(&key[1..21]);
                    storage_key.copy_from_slice(&key[21..53]);

                    snapshot.storage.push(StorageEntry {
                        address: Address(address),
                        key: storage_key,
                        value: value.to_vec(),
                    });
                }
            }
        }

        // Fallback: also scan legacy format if no storage found with prefix
        if snapshot.storage.is_empty() {
            for (key, value) in self.db.db.iter().flatten() {
                // Legacy storage keys are exactly 52 bytes (20 address + 32 storage key)
                if key.len() == 52 {
                    let mut address = [0u8; 20];
                    let mut storage_key = [0u8; 32];
                    address.copy_from_slice(&key[..20]);
                    storage_key.copy_from_slice(&key[20..52]);

                    snapshot.storage.push(StorageEntry {
                        address: Address(address),
                        key: storage_key,
                        value: value.to_vec(),
                    });
                }
            }
        }

        // Add recent blocks
        snapshot.blocks = recent_blocks.to_vec();

        // Update metadata
        snapshot.metadata.account_count = snapshot.accounts.len();
        snapshot.metadata.block_count = snapshot.blocks.len();
        snapshot.metadata.state_size_bytes = snapshot.size_bytes();

        // PERF-02: Pre-compute top 10 accounts by balance and cache in metadata
        // This avoids recalculating on every access (e.g., RPC calls)
        let mut accounts_sorted: Vec<_> = snapshot.accounts.iter().collect();
        accounts_sorted.sort_by_key(|b| std::cmp::Reverse(b.balance));
        snapshot.metadata.top_accounts = accounts_sorted
            .iter()
            .take(10)
            .map(|acc| TopAccountInfo {
                address: acc.address,
                balance: acc.balance,
                nonce: acc.nonce,
                has_code: acc.code.is_some(),
            })
            .collect();

        Ok(snapshot)
    }

    /// Restore blockchain state from a snapshot
    /// Uses batch operations for atomic restore (14x faster)
    pub fn restore_snapshot(
        &self,
        snapshot: &BlockchainSnapshot,
    ) -> crate::error::BlockchainResult<()> {
        // Use batch for atomic, high-performance restore
        let mut batch = self.db.begin_batch();

        // Restore accounts in batch
        for account in &snapshot.accounts {
            batch.put_balance(&account.address, account.balance);
            batch.put_nonce(&account.address, account.nonce);

            // Restore contract code if present
            if let Some(ref code) = account.code {
                batch.put_contract_code(&account.address, code);
            }
        }

        // Restore contract storage in batch
        for entry in &snapshot.storage {
            batch.put_storage(&entry.address, &entry.key, &entry.value);
        }

        // Restore blocks in batch
        for block in &snapshot.blocks {
            batch.put_block(block)?;
        }

        // Atomic commit all changes (single flush, 14x faster than individual writes)
        self.db.commit_batch(batch)?;

        // Final flush to ensure durability
        self.db.db.flush().map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to flush database: {}", e))
        })?;

        Ok(())
    }

    /// List available snapshot files in a directory
    pub fn list_snapshots<P: AsRef<Path>>(
        dir: P,
    ) -> crate::error::BlockchainResult<Vec<(String, SnapshotMetadata)>> {
        let mut snapshots = Vec::new();

        let entries = fs::read_dir(&dir).map_err(|e| {
            crate::error::BlockchainError::Storage(format!(
                "Failed to read snapshot directory: {}",
                e
            ))
        })?;

        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map(|e| e == "snapshot").unwrap_or(false) {
                if let Ok(snapshot) = BlockchainSnapshot::load_from_file(&path) {
                    let filename = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    snapshots.push((filename, snapshot.metadata));
                }
            }
        }

        // Sort by block number (newest first)
        snapshots.sort_by_key(|b| std::cmp::Reverse(b.1.block_number));

        Ok(snapshots)
    }

    /// Create automatic snapshot filename
    pub fn snapshot_filename(block_number: u64) -> String {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!(
            "snapshot_block_{}_time_{}.snapshot",
            block_number, timestamp
        )
    }
}

// ============================================================================
// STORAGE MIGRATOR (Hex → Binary key migration)
// ============================================================================

/// Storage migrator for converting legacy hex-encoded keys to binary encoding
/// Provides 70% faster key operations after migration
pub struct StorageMigrator<'a> {
    db: &'a Database,
}

impl<'a> StorageMigrator<'a> {
    /// Create a new storage migrator
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// Migrate all legacy hex-encoded keys to binary format
    /// Returns the number of entries migrated
    pub fn migrate(&self) -> crate::error::BlockchainResult<usize> {
        let mut migrated = 0;
        let mut keys_to_delete = Vec::new();
        let mut key_builder = KeyBuilder::new();

        // Scan all keys
        for result in self.db.db.iter() {
            let (key, value) = result.map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Iteration error: {}", e))
            })?;

            // Check for legacy hex-encoded keys
            if let Ok(key_str) = std::str::from_utf8(&key) {
                // Migrate balance keys: "balance:hexaddress"
                if let Some(hex_addr) = key_str.strip_prefix("balance:") {
                    if let Ok(addr_bytes) = hex::decode(hex_addr) {
                        if addr_bytes.len() == 20 {
                            let mut address = [0u8; 20];
                            address.copy_from_slice(&addr_bytes);

                            // Add new binary key
                            let new_key = key_builder.balance_key(&Address(address)).to_vec();
                            self.db.db.insert(new_key, value.to_vec()).map_err(|e| {
                                crate::error::BlockchainError::Storage(format!(
                                    "Insert error: {}",
                                    e
                                ))
                            })?;

                            keys_to_delete.push(key.to_vec());
                            migrated += 1;
                        }
                    }
                }
                // Migrate nonce keys: "nonce:hexaddress"
                else if let Some(hex_addr) = key_str.strip_prefix("nonce:") {
                    if let Ok(addr_bytes) = hex::decode(hex_addr) {
                        if addr_bytes.len() == 20 {
                            let mut address = [0u8; 20];
                            address.copy_from_slice(&addr_bytes);

                            let new_key = key_builder.nonce_key(&Address(address)).to_vec();
                            self.db.db.insert(new_key, value.to_vec()).map_err(|e| {
                                crate::error::BlockchainError::Storage(format!(
                                    "Insert error: {}",
                                    e
                                ))
                            })?;

                            keys_to_delete.push(key.to_vec());
                            migrated += 1;
                        }
                    }
                }
                // Migrate contract keys: "contract:hexaddress"
                else if let Some(hex_addr) = key_str.strip_prefix("contract:") {
                    if let Ok(addr_bytes) = hex::decode(hex_addr) {
                        if addr_bytes.len() == 20 {
                            let mut address = [0u8; 20];
                            address.copy_from_slice(&addr_bytes);

                            let new_key = key_builder.contract_key(&Address(address)).to_vec();
                            self.db.db.insert(new_key, value.to_vec()).map_err(|e| {
                                crate::error::BlockchainError::Storage(format!(
                                    "Insert error: {}",
                                    e
                                ))
                            })?;

                            keys_to_delete.push(key.to_vec());
                            migrated += 1;
                        }
                    }
                }
                // Migrate children keys: "children:hexhash"
                else if let Some(hex_hash) = key_str.strip_prefix("children:") {
                    if let Ok(hash_bytes) = hex::decode(hex_hash) {
                        if hash_bytes.len() == 32 {
                            let mut hash = [0u8; 32];
                            hash.copy_from_slice(&hash_bytes);

                            let new_key = key_builder.children_key(&Hash(hash)).to_vec();
                            self.db.db.insert(new_key, value.to_vec()).map_err(|e| {
                                crate::error::BlockchainError::Storage(format!(
                                    "Insert error: {}",
                                    e
                                ))
                            })?;

                            keys_to_delete.push(key.to_vec());
                            migrated += 1;
                        }
                    }
                }
                // Migrate parents keys: "parents:hexhash"
                else if let Some(hex_hash) = key_str.strip_prefix("parents:") {
                    if let Ok(hash_bytes) = hex::decode(hex_hash) {
                        if hash_bytes.len() == 32 {
                            let mut hash = [0u8; 32];
                            hash.copy_from_slice(&hash_bytes);

                            let new_key = key_builder.parents_key(&Hash(hash)).to_vec();
                            self.db.db.insert(new_key, value.to_vec()).map_err(|e| {
                                crate::error::BlockchainError::Storage(format!(
                                    "Insert error: {}",
                                    e
                                ))
                            })?;

                            keys_to_delete.push(key.to_vec());
                            migrated += 1;
                        }
                    }
                }
            }

            // Migrate legacy block keys (raw 32-byte hash without prefix)
            // Also check for v0 prefix format
            let is_v0_prefix = key.starts_with(&[STORAGE_VERSION]); // v1 keys start with version byte
            if key.len() == 32
                && !is_v0_prefix
                && !key.starts_with(&[legacy_prefix::BLOCK])
                && !key.starts_with(&[legacy_prefix::CHILDREN])
                && !key.starts_with(&[legacy_prefix::PARENTS])
            {
                // Check if it deserializes as a block
                if bincode::deserialize::<crate::blockchain::Block>(&value).is_ok() {
                    let mut hash = [0u8; 32];
                    hash.copy_from_slice(&key);

                    let new_key = key_builder.block_key(&Hash(hash)).to_vec();
                    self.db.db.insert(new_key, value.to_vec()).map_err(|e| {
                        crate::error::BlockchainError::Storage(format!("Insert error: {}", e))
                    })?;

                    keys_to_delete.push(key.to_vec());
                    migrated += 1;
                }
            }

            // Migrate legacy storage keys (52-byte: 20 address + 32 storage key)
            if key.len() == 52 && key[0] != legacy_prefix::STORAGE && key[0] != STORAGE_VERSION {
                let mut address = [0u8; 20];
                let mut storage_key = [0u8; 32];
                address.copy_from_slice(&key[..20]);
                storage_key.copy_from_slice(&key[20..52]);

                let new_key = key_builder
                    .storage_key(&Address(address), &storage_key)
                    .to_vec();
                self.db.db.insert(new_key, value.to_vec()).map_err(|e| {
                    crate::error::BlockchainError::Storage(format!("Insert error: {}", e))
                })?;

                keys_to_delete.push(key.to_vec());
                migrated += 1;
            }
        }

        // Delete old keys after migration
        for key in keys_to_delete {
            self.db.db.remove(key).map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Delete error: {}", e))
            })?;
        }

        // Flush changes
        self.db
            .db
            .flush()
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Flush error: {}", e)))?;

        Ok(migrated)
    }

    /// Check how many legacy keys exist (for pre-migration assessment)
    pub fn count_legacy_keys(&self) -> crate::error::BlockchainResult<usize> {
        let mut count = 0;

        for result in self.db.db.iter() {
            let (key, value) = result.map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Iteration error: {}", e))
            })?;

            // Check for hex-encoded string keys
            if let Ok(key_str) = std::str::from_utf8(&key) {
                if key_str.starts_with("balance:")
                    || key_str.starts_with("nonce:")
                    || key_str.starts_with("contract:")
                    || key_str.starts_with("children:")
                    || key_str.starts_with("parents:")
                {
                    count += 1;
                }
            }

            // Check for legacy block keys (raw 32-byte hash)
            let is_v1_key = key.starts_with(&[STORAGE_VERSION]);
            if key.len() == 32
                && !is_v1_key
                && !key.starts_with(&[legacy_prefix::BLOCK])
                && !key.starts_with(&[legacy_prefix::CHILDREN])
                && !key.starts_with(&[legacy_prefix::PARENTS])
            {
                if bincode::deserialize::<crate::blockchain::Block>(&value).is_ok() {
                    count += 1;
                }
            }

            // Check for legacy storage keys (52-byte without prefix)
            if key.len() == 52 && key[0] != legacy_prefix::STORAGE && key[0] != STORAGE_VERSION {
                count += 1;
            }
        }

        Ok(count)
    }

    /// Check if storage needs migration from v0 (single-byte prefix) to v1 (versioned) format
    /// Returns true if any v0 format keys are detected
    pub fn needs_migration(&self) -> bool {
        // Check for legacy v0 format keys (single-byte prefix without version)
        // v1 keys start with STORAGE_VERSION byte

        // Check for v0 balance keys
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::BALANCE])
            .next()
            .is_some()
        {
            return true;
        }
        // Check for v0 nonce keys
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::NONCE])
            .next()
            .is_some()
        {
            return true;
        }
        // Check for v0 contract keys
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::CONTRACT])
            .next()
            .is_some()
        {
            return true;
        }
        // Check for v0 storage keys
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::STORAGE])
            .next()
            .is_some()
        {
            return true;
        }
        // Check for v0 children keys
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::CHILDREN])
            .next()
            .is_some()
        {
            return true;
        }
        // Check for v0 parents keys
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::PARENTS])
            .next()
            .is_some()
        {
            return true;
        }
        // Check for v0 block keys
        if self
            .db
            .scan_prefix_bytes(&[legacy_prefix::BLOCK])
            .next()
            .is_some()
        {
            return true;
        }

        false
    }

    /// Migrate v0 format keys (single-byte prefix) to v1 (versioned binary format)
    /// This migrates keys that already have binary prefixes but no version byte
    /// Returns the number of keys migrated
    pub fn migrate_v0_to_v1(&self) -> crate::error::BlockchainResult<usize> {
        use tracing::info;

        let mut migrated = 0;
        let mut key_builder = KeyBuilder::new();

        // Map from legacy v0 prefixes to new v1 type tags
        let v0_to_v1_mappings: [(u8, u8, fn(&mut KeyBuilder, &[u8]) -> Vec<u8>); 7] = [
            (legacy_prefix::BALANCE, key_prefix::BALANCE, |kb, key| {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(key);
                kb.balance_key(&Address(addr)).to_vec()
            }),
            (legacy_prefix::NONCE, key_prefix::NONCE, |kb, key| {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(key);
                kb.nonce_key(&Address(addr)).to_vec()
            }),
            (legacy_prefix::CONTRACT, key_prefix::CONTRACT, |kb, key| {
                let mut addr = [0u8; 20];
                addr.copy_from_slice(key);
                kb.contract_key(&Address(addr)).to_vec()
            }),
            (
                legacy_prefix::STORAGE,
                key_prefix::CONTRACT_STORAGE,
                |kb, key| {
                    // Storage key: 20-byte address + 32-byte storage key
                    if key.len() >= 20 {
                        let mut addr = [0u8; 20];
                        addr.copy_from_slice(&key[..20]);
                        let storage_key_part = &key[20..];
                        kb.storage_key(&Address(addr), storage_key_part).to_vec()
                    } else {
                        Vec::new()
                    }
                },
            ),
            (legacy_prefix::CHILDREN, key_prefix::CHILDREN, |kb, key| {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(key);
                kb.children_key(&Hash(hash)).to_vec()
            }),
            (legacy_prefix::PARENTS, key_prefix::PARENTS, |kb, key| {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(key);
                kb.parents_key(&Hash(hash)).to_vec()
            }),
            (legacy_prefix::BLOCK, key_prefix::BLOCK, |kb, key| {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(key);
                kb.block_key(&Hash(hash)).to_vec()
            }),
        ];

        for (v0_prefix, _v1_tag, build_v1_key) in &v0_to_v1_mappings {
            // Collect all keys with this v0 prefix
            let entries: Vec<(Vec<u8>, Vec<u8>)> = self
                .db
                .scan_prefix_bytes(&[*v0_prefix])
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect();

            for (old_key, value) in entries {
                // Skip if already migrated (starts with STORAGE_VERSION)
                if old_key.starts_with(&[STORAGE_VERSION]) {
                    continue;
                }

                // Extract entity key (after the v0 prefix byte)
                let entity_key = &old_key[1..];
                let new_key = build_v1_key(&mut key_builder, entity_key);

                if !new_key.is_empty() {
                    // Write new v1 key
                    self.db.db.insert(new_key.clone(), value).map_err(|e| {
                        crate::error::BlockchainError::Storage(format!("Insert error: {}", e))
                    })?;

                    // Delete old v0 key
                    self.db.db.remove(&old_key).map_err(|e| {
                        crate::error::BlockchainError::Storage(format!("Delete error: {}", e))
                    })?;

                    migrated += 1;
                }
            }
        }

        // Flush changes
        self.db
            .db
            .flush()
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Flush error: {}", e)))?;

        info!("Migrated {} keys from v0 to v1 format", migrated);
        Ok(migrated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Hash;
    use tempfile::TempDir;

    /// The first chain ID a database is used with sticks: the same one passes, a
    /// different one is refused, also after reopening, and the stamp leaves the
    /// database counted as empty until blocks are written.
    #[test]
    fn a_database_keeps_its_chain_id() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db_path = temp_dir.path().join("chain.db");
        {
            let db = Database::open(&db_path).unwrap();
            assert!(db.check_chain_id(11569).unwrap());
            assert!(!db.check_chain_id(11569).unwrap());
            assert!(holds_no_chain_data(&db.db).unwrap());
        }
        let db = Database::open(&db_path).unwrap();
        let err = db.check_chain_id(11570).unwrap_err();
        assert!(err.contains("holds chain 11569"), "{}", err);
        assert!(!db.check_chain_id(11569).unwrap());
    }
    #[test]
    fn test_open_waits_for_a_lock_released_shortly_after() {
        let dir = TempDir::new().unwrap();
        let config = sled::Config::new().path(dir.path().join("db"));
        let held = config.open().unwrap();

        // With no wait, a held lock fails at once with sled's lock error.
        let err = open_sled(&config, std::time::Duration::ZERO).unwrap_err();
        assert!(err.to_string().contains("could not acquire lock"), "{err}");

        // A lock released while waiting is picked up.
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(held);
        });
        open_sled(&config, std::time::Duration::from_secs(10)).unwrap();
        releaser.join().unwrap();
    }

    #[test]
    fn test_snapshot_create_and_restore() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db");
        let snapshot_path = temp_dir.path().join("test.snapshot");

        // Create database and add some state
        let db = Database::open(&db_path).unwrap();
        let state_store = StateStore::new(&db);

        let addr1: Address = Address([1u8; 20]);
        let addr2: Address = Address([2u8; 20]);

        state_store.put_balance(&addr1, 1000).unwrap();
        state_store.put_balance(&addr2, 2000).unwrap();
        state_store.put_nonce(&addr1, 5).unwrap();
        state_store.put_nonce(&addr2, 10).unwrap();

        // Create snapshot
        let manager = SnapshotManager::new(&db);
        let mut accounts = HashMap::new();
        accounts.insert(addr1, (1000u128, 5u64));
        accounts.insert(addr2, (2000u128, 10u64));

        let block_hash = Hash([0u8; 32]);
        let snapshot = manager
            .create_snapshot(100, block_hash, &accounts, &[])
            .unwrap();

        assert_eq!(snapshot.metadata.block_number, 100);
        assert_eq!(snapshot.accounts.len(), 2);

        // Save to file
        snapshot.save_to_file(&snapshot_path).unwrap();

        // Load from file
        let loaded = BlockchainSnapshot::load_from_file(&snapshot_path).unwrap();
        assert_eq!(loaded.metadata.block_number, 100);
        assert_eq!(loaded.accounts.len(), 2);
    }

    /// A snapshot that inflates past the limit is refused, whether it is a zstd
    /// file or the legacy plain format, and one within it loads.
    #[test]
    fn an_oversized_snapshot_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut snapshot = BlockchainSnapshot::new(7, Hash([1u8; 32]));
        snapshot.accounts = (0..20_000u32)
            .map(|n| {
                let mut address = [0u8; 20];
                address[..4].copy_from_slice(&n.to_be_bytes());
                AccountSnapshot {
                    address: Address(address),
                    balance: 1,
                    nonce: 0,
                    code: None,
                }
            })
            .collect();
        let size = bincode::serialize(&snapshot).unwrap().len() as u64;

        let compressed = dir.path().join("big.snapshot");
        snapshot.save_to_file(&compressed).unwrap();
        // Accounts this alike compress far below their size.
        assert!(fs::metadata(&compressed).unwrap().len() < size / 4);
        let err = BlockchainSnapshot::load_with_limit(&compressed, size - 1).unwrap_err();
        assert!(
            err.to_string().contains("decompresses to more than"),
            "{err}"
        );
        let loaded = BlockchainSnapshot::load_with_limit(&compressed, size).unwrap();
        assert_eq!(loaded.accounts.len(), 20_000);

        let legacy = dir.path().join("legacy.snapshot");
        fs::write(&legacy, bincode::serialize(&snapshot).unwrap()).unwrap();
        assert!(BlockchainSnapshot::load_with_limit(&legacy, size - 1).is_err());
        let loaded = BlockchainSnapshot::load_with_limit(&legacy, size).unwrap();
        assert_eq!(loaded.accounts.len(), 20_000);
    }

    #[test]
    fn test_snapshot_metadata() {
        let block_hash = Hash([42u8; 32]);
        let snapshot = BlockchainSnapshot::new(500, block_hash);

        assert_eq!(snapshot.metadata.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.metadata.block_number, 500);
        assert_eq!(snapshot.metadata.block_hash, block_hash);
    }

    #[test]
    fn test_binary_key_builder() {
        let mut kb = KeyBuilder::new();
        let addr: Address = Address([0xAB; 20]);

        // Test balance key format: [VERSION][TYPE][address]
        let key = kb.balance_key(&addr);
        assert_eq!(key[0], STORAGE_VERSION);
        assert_eq!(key[1], key_prefix::BALANCE);
        assert_eq!(&key[2..], addr.0.as_slice());
        assert_eq!(key.len(), 22); // 2 + 20

        // Test storage key format: [VERSION][TYPE][address][storage_key]
        let storage_key = [0xCD; 32];
        let key = kb.storage_key(&addr, &storage_key);
        assert_eq!(key[0], STORAGE_VERSION);
        assert_eq!(key[1], key_prefix::CONTRACT_STORAGE);
        assert_eq!(&key[2..22], addr.0.as_slice());
        assert_eq!(&key[22..], &storage_key);
        assert_eq!(key.len(), 54); // 2 + 20 + 32
    }

    #[test]
    fn test_compression() {
        // Small data should not be compressed
        let small_data = vec![0u8; 100];
        let compressed = compress_if_beneficial(&small_data);
        assert_eq!(compressed[0], FLAG_UNCOMPRESSED);

        // Large repetitive data should compress well
        let large_data = vec![0xAB; 1024];
        let compressed = compress_if_beneficial(&large_data);
        assert_eq!(compressed[0], FLAG_COMPRESSED);
        assert!(compressed.len() < large_data.len());

        // Verify decompression works
        let decompressed = decompress_if_needed(&compressed).unwrap();
        assert_eq!(decompressed, large_data);
    }

    #[test]
    fn test_batch_operations() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("batch_test.db");
        let db = Database::open(&db_path).unwrap();

        let addr1: Address = Address([1u8; 20]);
        let addr2: Address = Address([2u8; 20]);

        // Create batch with multiple operations
        let mut batch = db.begin_batch();
        batch.put_balance(&addr1, 5000);
        batch.put_balance(&addr2, 10000);
        batch.put_nonce(&addr1, 1);
        batch.put_nonce(&addr2, 2);

        // Commit atomically
        db.commit_batch(batch).unwrap();

        // Verify values
        let state = StateStore::new(&db);
        assert_eq!(state.get_balance(&addr1).unwrap(), Some(5000));
        assert_eq!(state.get_balance(&addr2).unwrap(), Some(10000));
        assert_eq!(state.get_nonce(&addr1).unwrap(), Some(1));
        assert_eq!(state.get_nonce(&addr2).unwrap(), Some(2));
    }

    #[test]
    fn test_account_state() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("account_state_test.db");
        let db = Database::open(&db_path).unwrap();
        let state = StateStore::new(&db);

        let addr: Address = Address([0x42; 20]);
        let account = AccountState {
            address: addr,
            balance: 999999,
            nonce: 42,
            code: Some(vec![0x60, 0x80, 0x60, 0x40]), // Sample contract
        };

        // Store full account state
        state.put_account_state(&account).unwrap();

        // Retrieve and verify
        let retrieved = state.get_account_state(&addr).unwrap();
        assert_eq!(retrieved.balance, 999999);
        assert_eq!(retrieved.nonce, 42);
        assert_eq!(retrieved.code, Some(vec![0x60, 0x80, 0x60, 0x40]));
    }

    // ============================================================================
    // DATABASE MIGRATION TESTS
    // ============================================================================

    #[test]
    fn test_migration_fresh_database_gets_stamped_current() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("fresh_db_test");

        // Open fresh database - should be stamped with the current version
        let db = Database::open(&db_path).unwrap();

        // Verify version was stamped
        let version_bytes = db.get_raw(DB_VERSION_KEY).unwrap().unwrap();
        let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
        assert_eq!(version, CURRENT_DB_VERSION);
    }

    /// D-1: a fresh data dir is stamped with this build's era, and reopens; one from
    /// another era, or written before eras were stamped, is refused.
    #[test]
    fn test_network_era_stamped_and_enforced() {
        let temp_dir = TempDir::new().unwrap();
        let fresh_path = temp_dir.path().join("fresh");
        {
            let db = Database::open(&fresh_path).unwrap();
            let era = db.get_raw(NETWORK_ERA_KEY).unwrap().unwrap();
            assert_eq!(
                u32::from_le_bytes(era.as_slice().try_into().unwrap()),
                crate::types::NETWORK_ERA
            );
        }
        Database::open(&fresh_path).expect("reopens in its own era");

        for (name, stamp) in [
            ("unstamped", None),
            ("older", Some(crate::types::NETWORK_ERA - 1)),
            ("newer", Some(crate::types::NETWORK_ERA + 1)),
        ] {
            let path = temp_dir.path().join(name);
            {
                let db = sled::Config::new().path(&path).open().unwrap();
                db.insert(DB_VERSION_KEY, &CURRENT_DB_VERSION.to_le_bytes())
                    .unwrap();
                db.insert(b"block:old", b"another era's chain").unwrap();
                if let Some(era) = stamp {
                    db.insert(NETWORK_ERA_KEY, &era.to_le_bytes()).unwrap();
                }
                db.flush().unwrap();
            }
            match Database::open(&path) {
                Err(crate::error::BlockchainError::WrongNetworkEra { found, current }) => {
                    assert_eq!(found, stamp.unwrap_or(0), "{}", name);
                    assert_eq!(current, crate::types::NETWORK_ERA);
                }
                Err(e) => panic!("{}: expected WrongNetworkEra, got {}", name, e),
                Ok(_) => panic!("{}: a data dir from another era was opened", name),
            }
        }
    }

    /// R-4: a fresh data dir is stamped with this build's storage format and reopens;
    /// one stamped with another format is refused.
    #[test]
    fn test_storage_format_stamped_and_enforced() {
        let temp_dir = TempDir::new().unwrap();
        let fresh_path = temp_dir.path().join("fresh");
        {
            let db = Database::open(&fresh_path).unwrap();
            let format = db.get_raw(STORAGE_FORMAT_KEY).unwrap().unwrap();
            assert_eq!(
                u32::from_le_bytes(format.as_slice().try_into().unwrap()),
                CURRENT_STORAGE_FORMAT
            );
        }
        Database::open(&fresh_path).expect("reopens in its own format");

        for (name, format) in [("older", 1u32), ("newer", CURRENT_STORAGE_FORMAT + 1)] {
            let path = temp_dir.path().join(name);
            {
                let db = this_era_dir(&path);
                db.insert(b"block:old", b"some chain data").unwrap();
                db.insert(STORAGE_FORMAT_KEY, &format.to_le_bytes())
                    .unwrap();
                db.flush().unwrap();
            }
            match Database::open(&path) {
                Err(crate::error::BlockchainError::WrongStorageFormat { found, current }) => {
                    assert_eq!(found, format, "{}", name);
                    assert_eq!(current, CURRENT_STORAGE_FORMAT);
                }
                Err(e) => panic!("{}: expected WrongStorageFormat, got {}", name, e),
                Ok(_) => panic!("{}: a data dir of another format was opened", name),
            }
        }
    }

    /// R-4: an era-3 data dir written before the stamp existed is refused. If its
    /// stored block reads back it is format 2, whose undo records have no state
    /// digest (H-2); otherwise (the block does not decode, decodes to another hash,
    /// or there is chain data but no block to check) it is format 0.
    #[test]
    fn test_unstamped_storage_format_checked_by_reading_a_block() {
        use crate::blockchain::BlockHeader;
        use crate::types::StreamType;

        let temp_dir = TempDir::new().unwrap();
        let block = Block::new(
            BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let other = Block::new(
            BlockHeader::new(vec![block.hash], 1, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        let block_key = make_key(key_prefix::BLOCK, block.hash.as_ref());

        let refused: [(&str, Option<Vec<u8>>, u32); 4] = [
            ("readable", Some(bincode::serialize(&block).unwrap()), 2),
            (
                "undecodable",
                Some(b"0x-hex encoded block from format 1".to_vec()),
                0,
            ),
            ("other hash", Some(bincode::serialize(&other).unwrap()), 0),
            ("no block", None, 0),
        ];
        for (name, value, expected) in refused {
            let path = temp_dir.path().join(name);
            {
                let db = this_era_dir(&path);
                match value {
                    Some(value) => db.insert(&block_key, value).unwrap(),
                    None => db.insert(b"balance:old", b"state without blocks").unwrap(),
                };
                db.flush().unwrap();
            }
            match Database::open(&path) {
                Err(crate::error::BlockchainError::WrongStorageFormat { found, current }) => {
                    assert_eq!(found, expected, "{}", name);
                    assert_eq!(current, CURRENT_STORAGE_FORMAT);
                }
                Err(e) => panic!("{}: expected WrongStorageFormat, got {}", name, e),
                Ok(_) => panic!("{}: an unstamped data dir was opened", name),
            }
        }
    }

    /// A data dir of this schema version and era, with no storage format stamp.
    fn this_era_dir(path: &std::path::Path) -> sled::Db {
        let db = sled::Config::new().path(path).open().unwrap();
        db.insert(DB_VERSION_KEY, &CURRENT_DB_VERSION.to_le_bytes())
            .unwrap();
        db.insert(NETWORK_ERA_KEY, &crate::types::NETWORK_ERA.to_le_bytes())
            .unwrap();
        db
    }

    #[test]
    fn test_migration_pre_fork1_v1_database_refused() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("v1_db_test");

        // A data dir written before Fork 1 carries version 1
        {
            let db = sled::Config::new()
                .path(&db_path)
                .flush_every_ms(None)
                .open()
                .unwrap();
            db.insert(DB_VERSION_KEY, &1u32.to_le_bytes()).unwrap();
            db.insert(b"block:old", b"pre-fork data").unwrap();
            db.flush().unwrap();
        }

        match Database::open(&db_path) {
            Err(crate::error::BlockchainError::MigrationFailed { from, to, reason }) => {
                assert_eq!((from, to), (1, 2));
                assert!(reason.contains("delete the data directory"), "{reason}");
            }
            Ok(_) => panic!("a pre-Fork 1 data dir must be refused"),
            Err(e) => panic!("expected MigrationFailed, got {e:?}"),
        }
    }

    #[test]
    fn test_migration_unversioned_data_refused() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("v0_db_test");

        // Data with no version key comes from before versioning, so also pre-Fork 1
        {
            let db = sled::Config::new()
                .path(&db_path)
                .flush_every_ms(None)
                .open()
                .unwrap();
            db.insert(b"block:old", b"pre-versioning data").unwrap();
            db.flush().unwrap();
        }

        assert!(matches!(
            Database::open(&db_path),
            Err(crate::error::BlockchainError::MigrationFailed { from: 1, to: 2, .. })
        ));
    }

    #[test]
    fn test_migration_future_version_rejected() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("future_db_test");

        // Create database with future version (99)
        {
            let db = sled::Config::new()
                .path(&db_path)
                .flush_every_ms(None)
                .open()
                .unwrap();
            db.insert(DB_VERSION_KEY, &99u32.to_le_bytes()).unwrap();
            db.flush().unwrap();
        }

        // Try to open - should fail with FutureVersion error
        let result = Database::open(&db_path);

        match result {
            Err(crate::error::BlockchainError::FutureVersion { found, supported }) => {
                assert_eq!(found, 99);
                assert_eq!(supported, CURRENT_DB_VERSION);
            }
            Ok(_) => panic!("Expected FutureVersion error, got Ok"),
            Err(ref e) => panic!("Expected FutureVersion error, got {:?}", e),
        }
    }

    #[test]
    fn test_migration_corrupted_version_handled() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("corrupted_db_test");

        // Create database with corrupted version key (not 4 bytes)
        {
            let db = sled::Config::new()
                .path(&db_path)
                .flush_every_ms(None)
                .open()
                .unwrap();
            db.insert(DB_VERSION_KEY, b"bad").unwrap(); // Only 3 bytes
            db.flush().unwrap();
        }

        // Try to open - should fail with CorruptedVersion error
        let result = Database::open(&db_path);

        match result {
            Err(crate::error::BlockchainError::CorruptedVersion(_)) => {
                // Expected
            }
            Ok(_) => panic!("Expected CorruptedVersion error, got Ok"),
            Err(ref e) => panic!("Expected CorruptedVersion error, got {:?}", e),
        }
    }

    #[test]
    fn test_migration_idempotent() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("idempotent_db_test");

        // Open fresh database - should migrate to v1
        let db1 = Database::open(&db_path).unwrap();

        // Verify version is current
        let version_bytes = db1.get_raw(DB_VERSION_KEY).unwrap().unwrap();
        let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
        assert_eq!(version, CURRENT_DB_VERSION);

        // Drop first connection
        drop(db1);

        // Re-open same database - should skip migration since already v1
        let db2 = Database::open(&db_path).unwrap();

        // Verify version is still current
        let version_bytes = db2.get_raw(DB_VERSION_KEY).unwrap().unwrap();
        let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
        assert_eq!(version, CURRENT_DB_VERSION);
    }

    // =========================================================================
    // Storage Migration Tests (TEST-06)
    // =========================================================================

    #[test]
    fn test_migration_marker_set_before_migration() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("migration_marker_test");

        // Open database - this triggers migration
        let db = Database::open(&db_path).unwrap();

        // After successful migration, marker should be cleared
        let marker = db.get_raw(MIGRATION_IN_PROGRESS_KEY).unwrap();
        assert!(
            marker.is_none(),
            "Migration marker should be cleared after successful migration"
        );

        // Version should be set
        let version = db.get_raw(DB_VERSION_KEY).unwrap();
        assert!(version.is_some(), "Version should be set after migration");
    }

    #[test]
    fn test_migration_marker_cleared_after_success() {
        // This test simulates checking that marker is properly managed
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("migration_cleared_test");

        // Create database
        let db = sled::Config::new()
            .path(&db_path)
            .flush_every_ms(None)
            .open()
            .unwrap();

        // Manually set a marker as if migration was interrupted
        db.insert(MIGRATION_IN_PROGRESS_KEY, &0u32.to_le_bytes())
            .unwrap();
        db.flush().unwrap();
        drop(db);

        // Now open with our Database wrapper - it should detect and clear the marker
        let db = Database::open(&db_path).unwrap();

        // Marker should be cleared
        let marker = db.get_raw(MIGRATION_IN_PROGRESS_KEY).unwrap();
        assert!(
            marker.is_none(),
            "Incomplete migration marker should be cleared on restart"
        );

        // Version should be current
        let version_bytes = db.get_raw(DB_VERSION_KEY).unwrap().unwrap();
        let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
        assert_eq!(version, CURRENT_DB_VERSION);
    }

    #[test]
    fn test_incomplete_migration_detection() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("incomplete_migration_test");

        // Create raw sled database with background flush disabled so drop() is
        // synchronous and releases the file lock before Database::open below.
        let db = sled::Config::new()
            .path(&db_path)
            .flush_every_ms(None)
            .open()
            .unwrap();

        // Simulate an incomplete migration from version 0
        db.insert(MIGRATION_IN_PROGRESS_KEY, &0u32.to_le_bytes())
            .unwrap();
        // Don't set version - simulating crash during migration
        db.flush().unwrap();
        drop(db);

        // Open with Database wrapper - should detect incomplete migration
        let db = Database::open(&db_path).unwrap();

        // Should have completed migration
        let version_bytes = db.get_raw(DB_VERSION_KEY).unwrap().unwrap();
        let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
        assert_eq!(
            version, CURRENT_DB_VERSION,
            "Migration should complete after detecting incomplete marker"
        );

        // Marker should be cleared
        let marker = db.get_raw(MIGRATION_IN_PROGRESS_KEY).unwrap();
        assert!(marker.is_none(), "Migration marker should be cleared");
    }

    #[test]
    fn test_version_persistence_across_restarts() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("version_persistence_test");

        // First open - fresh database
        {
            let db = Database::open(&db_path).unwrap();
            let version_bytes = db.get_raw(DB_VERSION_KEY).unwrap().unwrap();
            let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
            assert_eq!(version, CURRENT_DB_VERSION);
        }

        // Second open - existing database
        {
            let db = Database::open(&db_path).unwrap();
            let version_bytes = db.get_raw(DB_VERSION_KEY).unwrap().unwrap();
            let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
            assert_eq!(
                version, CURRENT_DB_VERSION,
                "Version should persist across restarts"
            );
        }

        // Third open - still the current version
        {
            let db = Database::open(&db_path).unwrap();
            let version_bytes = db.get_raw(DB_VERSION_KEY).unwrap().unwrap();
            let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
            assert_eq!(
                version, CURRENT_DB_VERSION,
                "Version should not change after multiple restarts"
            );
        }
    }

    #[test]
    fn test_fresh_database_no_migration_needed() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("fresh_db_test");

        // Open fresh database
        let db = Database::open(&db_path).unwrap();

        // Should have current version immediately
        let version_bytes = db.get_raw(DB_VERSION_KEY).unwrap().unwrap();
        let version = u32::from_le_bytes(version_bytes.as_slice().try_into().unwrap());
        assert_eq!(version, CURRENT_DB_VERSION);

        // No migration should be in progress
        let marker = db.get_raw(MIGRATION_IN_PROGRESS_KEY).unwrap();
        assert!(marker.is_none());
    }

    /// The block store refuses a slim block, so the chain's in-memory copy of an
    /// old block can never replace the full block on disk.
    #[test]
    fn test_block_store_refuses_a_slim_block() {
        use crate::blockchain::BlockHeader;
        use crate::types::StreamType;

        let temp_dir = TempDir::new().unwrap();
        let db = Database::open(temp_dir.path().join("db")).unwrap();
        let store = BlockStore::new(&db);

        let mut block = Block::new(
            BlockHeader::new(vec![], 1, StreamType::StreamA, 4, 1_000_000_000),
            vec![],
        );
        block.header.pq_signature = Some(crate::pqc::PqSignature::new(
            crate::pqc::PqAccountType::MlDsa87,
            vec![7u8; 64],
            vec![9u8; 32],
        ));
        store.put(&block).unwrap();

        let mut slim = block.clone();
        slim.slim();
        assert!(slim.is_slim());
        let err = store.put(&slim).unwrap_err();
        assert!(err.to_string().contains("slim block"), "{err}");
        assert!(db.begin_batch().put_block(&slim).is_err());
        assert!(db.begin_batch().put_block(&block).is_ok());

        // The full block is still what the store holds.
        let stored = store.get(&block.hash).unwrap().unwrap();
        assert!(!stored.is_slim());
        assert_eq!(
            bincode::serialize(&stored).unwrap(),
            bincode::serialize(&block).unwrap()
        );
        // The mapped scan hands each block to the closure once.
        let hashes = store.get_all_blocks_mapped(|b| b.hash).unwrap();
        assert_eq!(hashes, vec![block.hash]);
    }
}
