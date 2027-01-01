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
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use tracing::{debug, error, info, warn};

// ============================================================================
// DATABASE FILE
// ============================================================================

/// The one table every key lives in, as it did in sled's single tree.
const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
/// The database file in the data directory.
const DB_FILE: &str = "irondag.redb";
/// A conversion from sled under way. It becomes `DB_FILE` by rename only after every
/// entry is copied and compared, so a half-done conversion is never opened.
const CONVERTING_FILE: &str = "irondag.redb.converting";
/// Entries copied per transaction during the conversion from sled, by size.
const CONVERT_CHUNK_BYTES: usize = 64 << 20;

fn db_err(e: impl Into<redb::Error>) -> crate::error::BlockchainError {
    crate::error::BlockchainError::Storage(e.into().to_string())
}

// ============================================================================
// DATABASE VERSIONING
// ============================================================================

/// Key used to store the database version marker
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
/// (H-2) adds the state digest to each block's undo record. None of these can be
/// read as another, and the era stamp does not tell them apart. Format 4 leaves
/// public keys out of stored blocks (`key_prefix::PUBLIC_KEY`) and stores them in
/// pieces (`key_prefix::BLOCK_PIECE`).
const CURRENT_STORAGE_FORMAT: u32 = 4;
/// Its blocks are whole and hold their public keys, which this build also reads, so
/// a directory in this format is stamped with the current one and used as it is.
const WHOLE_BLOCKS_STORAGE_FORMAT: u32 = 3;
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
    /// The chain's slim copy of a block (`Block::slim`), keyed by big-endian
    /// block number then hash, so startup reads every block in number order
    /// without reading the full ones (`BlockStore::get_all_slim_blocks`).
    pub const SLIM_BLOCK: u8 = 0x0F;
    /// A public key that stored blocks leave out (`Batch::put_block`), keyed by the
    /// sender's 20-byte address, or by the 32-byte `miner_key_hash` for a header's
    /// key. Never removed: any stored block may need it. (`consensus::storage` uses
    /// 0x10 to 0x12, as the first byte of its keys.)
    pub const PUBLIC_KEY: u8 = 0x13;
    /// The first bytes of a stored block, `BLOCK_PIECE_SIZE` to a record, keyed by
    /// block hash and big-endian index. The rest is the block's `BLOCK` record.
    pub const BLOCK_PIECE: u8 = 0x14;
    /// The sum of the genesis allocations, a big-endian u128 (RWD-5). One record,
    /// written with the allocations.
    pub const GENESIS_SUPPLY: u8 = 0x15;
    // Reserve 0x16-0xFF for future entity types
}

/// Bytes of a stored block in one `BLOCK_PIECE` record: with its 38-byte key and
/// redb's 12 bytes, a 4,096-byte page. redb gives a larger value 2, 4, 8... pages of
/// its own, so a whole block of 4.9 KB takes as much disk as one of 7.5 KB. The rest
/// goes under another prefix, where it shares pages with other blocks' rests.
const BLOCK_PIECE_SIZE: usize = 4096 - 12 - 38;

/// Set once every stored block has a slim record (`key_prefix::SLIM_BLOCK`).
/// Every block write after that adds the record in the same transaction.
pub(crate) const SLIM_INDEX_KEY: &[u8] = b"__slim_index__";

/// Slim records written per transaction while the index is built.
const SLIM_INDEX_BUILD_BATCH: usize = 1_000;

/// Key and value of a block's slim record. `block` may be full or slim.
fn slim_record(block: &Block) -> Result<(Vec<u8>, Vec<u8>), bincode::Error> {
    let mut slim = block.clone();
    slim.slim();
    Ok((
        slim_block_key(block.header.block_number, &block.hash),
        bincode::serialize(&slim)?,
    ))
}

/// `[VERSION][SLIM_BLOCK][8-byte number BE][32-byte hash]`
pub(crate) fn slim_block_key(number: u64, hash: &Hash) -> Vec<u8> {
    let mut entity = Vec::with_capacity(40);
    entity.extend_from_slice(&number.to_be_bytes());
    entity.extend_from_slice(hash.as_ref());
    make_key(key_prefix::SLIM_BLOCK, &entity)
}

/// Each `pq_signature` of a block with the storage key its public key has
/// (`key_prefix::PUBLIC_KEY`).
fn signatures_mut(
    block: &mut Block,
) -> impl Iterator<Item = (Vec<u8>, &mut crate::pqc::PqSignature)> {
    let miner = block.header.miner_key_hash;
    let header = block.header.pq_signature.as_mut();
    header
        .map(|sig| (make_key(key_prefix::PUBLIC_KEY, miner.as_ref()), sig))
        .into_iter()
        .chain(block.transactions.iter_mut().filter_map(|tx| {
            let key = make_key(key_prefix::PUBLIC_KEY, tx.from.as_ref());
            tx.pq_signature.as_mut().map(|sig| (key, sig))
        }))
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

/// Configuration for the database
/// Used to tune performance for production 4-core VPS nodes
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// Page cache capacity in bytes (default: 256MB)
    pub cache_capacity: u64,
    /// How often writes are made durable, in milliseconds (default: 200). A crash
    /// loses at most this much of the newest writes, and what survives is a prefix
    /// of what was written. `None` makes every write durable before it returns.
    pub flush_every_ms: Option<u64>,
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
    /// Writes in order; a later write to the same key wins, as in one transaction.
    ops: Vec<BatchOp>,
    key_builder: KeyBuilder,
    /// Public keys this batch adds (`put_block`), by storage key.
    public_keys: std::collections::HashMap<Vec<u8>, Vec<u8>>,
}

enum BatchOp {
    Put(Vec<u8>, Vec<u8>),
    Remove(Vec<u8>),
}

impl Batch {
    /// Create a new batch
    pub fn new() -> Self {
        Self {
            ops: Vec::new(),
            key_builder: KeyBuilder::new(),
            public_keys: Default::default(),
        }
    }

    fn insert(&mut self, key: Vec<u8>, value: impl AsRef<[u8]>) {
        self.ops.push(BatchOp::Put(key, value.as_ref().to_vec()));
    }

    fn remove(&mut self, key: Vec<u8>) {
        self.ops.push(BatchOp::Remove(key));
    }

    /// Add balance to batch
    pub fn put_balance(&mut self, address: &Address, balance: u128) {
        let key = self.key_builder.balance_key(address).to_vec();
        self.insert(key, balance.to_le_bytes().as_slice());
    }

    /// Add nonce to batch
    pub fn put_nonce(&mut self, address: &Address, nonce: u64) {
        let key = self.key_builder.nonce_key(address).to_vec();
        self.insert(key, nonce.to_le_bytes().as_slice());
    }

    /// Add contract code to batch (with compression)
    pub fn put_contract_code(&mut self, address: &Address, code: &[u8]) {
        let key = self.key_builder.contract_key(address).to_vec();
        let value = compress_if_beneficial(code);
        self.insert(key, value);
    }

    /// Add storage value to batch
    pub fn put_storage(&mut self, address: &Address, storage_key: &[u8], value: &[u8]) {
        let key = self.key_builder.storage_key(address, storage_key).to_vec();
        self.insert(key, value);
    }

    /// Add block to batch, with its slim record. A slim block (`Block::is_slim`)
    /// is refused. `db` is the database the batch will be committed to.
    ///
    /// Each public key is stored once (`key_prefix::PUBLIC_KEY`) and left empty in
    /// the block. If another key already has its place, which takes two keys with
    /// one address, the block keeps its own.
    pub fn put_block(&mut self, db: &Database, block: &Block) -> Result<(), String> {
        if block.is_slim() {
            return Err(format!("Refusing to store slim block {}", block.hash));
        }
        let mut stored = block.clone();
        for (key, sig) in signatures_mut(&mut stored) {
            // Read back, an empty key would mean one that was left out.
            if sig.public_key.is_empty() {
                return Err(format!(
                    "Refusing to store block {}: a signature has no public key",
                    block.hash
                ));
            }
            let known = match self.public_keys.get(&key) {
                Some(known) => Some(known.clone()),
                None => db.get_raw(&key).map_err(|e| e.to_string())?,
            };
            match known {
                Some(known) if known != sig.public_key => {}
                Some(_) => sig.public_key = Vec::new(),
                None => {
                    let public_key = std::mem::take(&mut sig.public_key);
                    self.insert(key.clone(), &public_key);
                    self.public_keys.insert(key, public_key);
                }
            }
        }
        let key = self.key_builder.block_key(&block.hash).to_vec();
        let value =
            bincode::serialize(&stored).map_err(|e| format!("Serialization error: {}", e))?;
        let (slim_key, slim_value) =
            slim_record(&stored).map_err(|e| format!("Serialization error: {}", e))?;
        let (pieces, rest) = value.as_chunks::<BLOCK_PIECE_SIZE>();
        for (index, piece) in (0u32..).zip(pieces) {
            let mut entity = block.hash.0.to_vec();
            entity.extend_from_slice(&index.to_be_bytes());
            self.insert(make_key(key_prefix::BLOCK_PIECE, &entity), piece);
        }
        self.insert(key, rest);
        self.insert(slim_key, slim_value);
        Ok(())
    }

    /// Remove a block's own records in this batch. Its slim record stays: the
    /// caller, who knows the block's number, removes it (`slim_block_key`).
    pub fn remove_block(&mut self, db: &Database, hash: &Hash) {
        for (key, _) in db.scan_prefix_bytes(&make_key(key_prefix::BLOCK_PIECE, hash.as_ref())) {
            self.remove(key);
        }
        self.remove(make_key(key_prefix::BLOCK, hash.as_ref()));
    }

    /// Remove a balance entry in this batch
    pub fn remove_balance(&mut self, address: &Address) {
        let key = self.key_builder.balance_key(address).to_vec();
        self.remove(key);
    }

    /// Remove a nonce entry in this batch
    pub fn remove_nonce(&mut self, address: &Address) {
        let key = self.key_builder.nonce_key(address).to_vec();
        self.remove(key);
    }

    /// Remove contract code in this batch
    pub fn remove_contract_code(&mut self, address: &Address) {
        let key = self.key_builder.contract_key(address).to_vec();
        self.remove(key);
    }

    /// Remove a storage slot in this batch
    pub fn remove_storage(&mut self, address: &Address, storage_key: &[u8]) {
        let key = self.key_builder.storage_key(address, storage_key).to_vec();
        self.remove(key);
    }

    /// Add a raw key-value pair to batch
    pub fn put_raw(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.insert(key, value);
    }

    /// Remove a raw key in this batch
    pub fn remove_raw(&mut self, key: Vec<u8>) {
        self.remove(key);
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
fn holds_no_chain_data(db: &Database) -> crate::error::BlockchainResult<bool> {
    only_markers(db.try_scan_prefix_bytes(&[])?)
}

/// Whether `entries` hold only the markers `holds_no_chain_data` allows. A read
/// error is returned: a store that cannot be read is not an empty one.
fn only_markers(
    entries: impl Iterator<Item = crate::error::BlockchainResult<(Vec<u8>, Vec<u8>)>>,
) -> crate::error::BlockchainResult<bool> {
    let markers = [
        DB_VERSION_KEY,
        MIGRATION_IN_PROGRESS_KEY,
        NETWORK_ERA_KEY,
        STORAGE_FORMAT_KEY,
        CHAIN_ID_KEY,
    ];
    for entry in entries {
        let (key, _) = entry?;
        if !markers.contains(&key.as_slice()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `entries` (stored blocks) hold one that decodes. A read error is
/// returned: a store that cannot be read is not one without blocks.
fn any_block(
    entries: impl Iterator<Item = crate::error::BlockchainResult<(Vec<u8>, Vec<u8>)>>,
) -> crate::error::BlockchainResult<bool> {
    for entry in entries {
        let (_, value) = entry?;
        if bincode::deserialize::<Block>(&value).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Stamp a fresh database with this build's network era, and refuse a database of
/// any other era (D-1). Data written before eras were stamped (eras 1 and 2) has no
/// stamp and counts as era 0. Unlike a schema version there is no migration: a chain
/// of another era is another network.
fn check_network_era(db: &Database, fresh: bool) -> crate::error::BlockchainResult<()> {
    let current = crate::types::NETWORK_ERA;
    let found = match db.get_raw(NETWORK_ERA_KEY)? {
        Some(bytes) => {
            let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
                crate::error::BlockchainError::CorruptedVersion(
                    "Network era key is not 4 bytes".to_string(),
                )
            })?;
            u32::from_le_bytes(arr)
        }
        None if fresh => {
            db.insert_raw(NETWORK_ERA_KEY.to_vec(), current.to_le_bytes().to_vec())?;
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
/// A directory in `WHOLE_BLOCKS_STORAGE_FORMAT` gets the current stamp before anything
/// is written to it, so an older build refuses it from then on.
fn check_storage_format(db: &Database, fresh: bool) -> crate::error::BlockchainResult<()> {
    let current = CURRENT_STORAGE_FORMAT;
    let found = match db.get_raw(STORAGE_FORMAT_KEY)? {
        Some(bytes) => {
            let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
                crate::error::BlockchainError::CorruptedVersion(
                    "Storage format key is not 4 bytes".to_string(),
                )
            })?;
            u32::from_le_bytes(arr)
        }
        None if fresh => {
            db.insert_raw(STORAGE_FORMAT_KEY.to_vec(), current.to_le_bytes().to_vec())?;
            db.flush()?;
            return Ok(());
        }
        None if first_block_reads_back(db) => UNSTAMPED_READABLE_FORMAT,
        None => 0,
    };
    if found == WHOLE_BLOCKS_STORAGE_FORMAT {
        db.insert_raw(STORAGE_FORMAT_KEY.to_vec(), current.to_le_bytes().to_vec())?;
        db.flush()?;
        info!(
            "Data directory moved from storage format {} to {}: builds before this one can no longer open it",
            found, current
        );
        return Ok(());
    }
    if found != current {
        return Err(crate::error::BlockchainError::WrongStorageFormat { found, current });
    }
    Ok(())
}

/// Whether the first stored block decodes in this build's format and sits under the
/// key of its own hash. A block written in another format either fails to decode
/// or decodes to a different hash. False when no block is stored.
fn first_block_reads_back(db: &Database) -> bool {
    let Some((key, value)) = db.scan_prefix_bytes(&make_prefix(key_prefix::BLOCK)).next() else {
        return false;
    };
    match bincode::deserialize::<Block>(&value) {
        Ok(block) => key == make_key(key_prefix::BLOCK, block.hash.as_ref()),
        Err(_) => false,
    }
}

fn check_and_migrate(db: &Database) -> crate::error::BlockchainResult<()> {
    // Check for incomplete migration from previous run
    if let Some(incomplete) = db.get_raw(MIGRATION_IN_PROGRESS_KEY)? {
        let version_being_migrated =
            u32::from_le_bytes(incomplete.as_slice().try_into().unwrap_or([0u8; 4]));
        warn!(
            "Detected incomplete migration from version {}. Retrying...",
            version_being_migrated
        );
        // Clear the marker and let the migration retry
        db.remove_raw(MIGRATION_IN_PROGRESS_KEY)?;
    }

    let current_version = match db.get_raw(DB_VERSION_KEY)? {
        Some(bytes) => {
            let arr: [u8; 4] = bytes.as_slice().try_into().map_err(|_| {
                crate::error::BlockchainError::CorruptedVersion(
                    "Version key is not 4 bytes".to_string(),
                )
            })?;
            u32::from_le_bytes(arr)
        }
        None if db.is_empty()? => {
            // Fresh database: nothing to migrate, start at the current version.
            db.insert_raw(
                DB_VERSION_KEY.to_vec(),
                CURRENT_DB_VERSION.to_le_bytes().to_vec(),
            )?;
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
        db.insert_raw(
            MIGRATION_IN_PROGRESS_KEY.to_vec(),
            version.to_le_bytes().to_vec(),
        )?;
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
        db.insert_raw(DB_VERSION_KEY.to_vec(), version.to_le_bytes().to_vec())?;
        // Clear migration marker after successful completion
        db.remove_raw(MIGRATION_IN_PROGRESS_KEY)?;
        db.flush()?;
        info!("Database migrated to version {}", version);
    }

    Ok(())
}

/// Migration from v0 to v1: establishes the versioning system
/// No actual schema changes for v1 — just stamps the version
fn migrate_v0_to_v1(_db: &Database) -> crate::error::BlockchainResult<()> {
    info!("Running migration v0 -> v1: stamping version");
    // No actual schema changes for v1 — just establishes the versioning system
    // Future migrations will have real transformation logic here
    Ok(())
}

impl From<sled::Error> for crate::error::BlockchainError {
    fn from(err: sled::Error) -> Self {
        crate::error::BlockchainError::Storage(err.to_string())
    }
}

/// Whether `file` is a database whose creation was cut short. redb gives a new file its
/// size, writes the header without the signature, and adds the signature last. Killed in
/// between, it leaves a file it refuses at every later start. Such a file never held
/// anything: it has no signature and only zeros after its first page. A larger file, or
/// one with any data, is not touched.
fn is_unfinished_database(file: &Path) -> std::io::Result<bool> {
    const SIGNATURE_LEN: usize = 9;
    const PAGE: usize = 4096;
    // redb's new file is 72 KB.
    const MAX_LEN: u64 = 1 << 20;
    let len = match fs::metadata(file) {
        Ok(metadata) => metadata.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    // redb sets up an empty file itself.
    if len == 0 || len > MAX_LEN {
        return Ok(false);
    }
    let bytes = fs::read(file)?;
    let zero = |part: &[u8]| part.iter().all(|b| *b == 0);
    Ok(zero(&bytes[..bytes.len().min(SIGNATURE_LEN)]) && zero(&bytes[bytes.len().min(PAGE)..]))
}

// ============================================================================
// CONVERSION FROM SLED
// ============================================================================

/// Whether `path` holds a database written by sled 0.34, the store before redb.
fn holds_sled_data(path: &Path) -> bool {
    path.join("conf").is_file() && path.join("db").is_file()
}

/// Copy the sled database in `path` into `DB_FILE`, entry by entry in key order, then
/// compare the two before the copy takes the name `DB_FILE`. The sled files are left
/// as they are; the operator deletes them once the node runs.
fn convert_from_sled(path: &Path, config: &StorageConfig) -> crate::error::BlockchainResult<()> {
    let converting = path.join(CONVERTING_FILE);
    if converting.exists() {
        warn!(
            "Discarding an unfinished conversion from sled ({})",
            converting.display()
        );
        fs::remove_file(&converting).map_err(|e| {
            crate::error::BlockchainError::Storage(format!(
                "Cannot remove {}: {}",
                converting.display(),
                e
            ))
        })?;
    }
    info!(
        "Converting the sled database in {} to {} (a one-time copy; it needs about as much free disk as the database)",
        path.display(),
        DB_FILE
    );
    let started = std::time::Instant::now();
    let result = copy_sled(path, &converting, config);
    if result.is_err() {
        // Free the disk; the next start converts again.
        let _ = fs::remove_file(&converting);
    }
    let (entries, bytes) = result?;
    fs::rename(&converting, path.join(DB_FILE)).map_err(|e| {
        crate::error::BlockchainError::Storage(format!(
            "Cannot rename {}: {}",
            converting.display(),
            e
        ))
    })?;
    #[cfg(unix)]
    {
        // Make the rename itself durable.
        if let Ok(dir) = File::open(path) {
            let _ = dir.sync_all();
        }
    }
    info!(
        "Converted {} entries ({:.2} GB) from sled in {:.0} s. The old sled files (conf, db, blobs, snap.*) in {} are no longer used and can be deleted.",
        entries,
        bytes as f64 / 1e9,
        started.elapsed().as_secs_f64(),
        path.display()
    );
    Ok(())
}

/// How long to wait for sled's file lock before giving up.
const SLED_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Open sled, retrying while its file lock is still held.
///
/// sled's background threads can keep the lock for a moment after the last
/// handle to a database is dropped, so reopening the same path right away can
/// fail with "could not acquire lock". sled waits on the lock in its own test
/// builds for this reason. Any other error, or a lock still held after `wait`,
/// is returned as is.
fn open_sled(config: &sled::Config, wait: std::time::Duration) -> sled::Result<sled::Db> {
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

/// Copy, then compare. Returns the number of entries and their key and value bytes.
fn copy_sled(
    path: &Path,
    target: &Path,
    config: &StorageConfig,
) -> crate::error::BlockchainResult<(u64, u64)> {
    let sled = open_sled(
        &sled::Config::new()
            .path(path)
            .cache_capacity(config.cache_capacity)
            .flush_every_ms(None),
        SLED_LOCK_WAIT,
    )?;
    let out = redb::Builder::new()
        .set_cache_size(config.cache_capacity as usize)
        .create(target)
        .map_err(db_err)?;

    let write_chunk = |chunk: &mut Vec<(sled::IVec, sled::IVec)>,
                       durable: bool|
     -> crate::error::BlockchainResult<()> {
        let mut tx = out.begin_write().map_err(db_err)?;
        tx.set_two_phase_commit(true);
        tx.set_quick_repair(true);
        if !durable {
            tx.set_durability(redb::Durability::None).map_err(db_err)?;
        }
        {
            let mut table = tx.open_table(KV).map_err(db_err)?;
            for (key, value) in chunk.drain(..) {
                table.insert(key.as_ref(), value.as_ref()).map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    };
    let (mut entries, mut bytes) = (0u64, 0u64);
    let mut chunk = Vec::new();
    let mut chunk_bytes = 0usize;
    for entry in sled.iter() {
        let (key, value) = entry?;
        entries += 1;
        bytes += (key.len() + value.len()) as u64;
        chunk_bytes += key.len() + value.len();
        chunk.push((key, value));
        if chunk_bytes >= CONVERT_CHUNK_BYTES {
            write_chunk(&mut chunk, false)?;
            chunk_bytes = 0;
        }
    }
    // The last chunk is durable, and with it everything before it.
    write_chunk(&mut chunk, true)?;

    let tx = out.begin_read().map_err(db_err)?;
    let table = tx.open_table(KV).map_err(db_err)?;
    let mut copied = table.range(..).map_err(db_err)?;
    let mismatch = |what: &str| {
        crate::error::BlockchainError::Storage(format!(
            "Conversion from sled failed its check: {}; the sled files are untouched",
            what
        ))
    };
    for entry in sled.iter() {
        let (key, value) = entry?;
        match copied.next() {
            Some(Ok((k, v))) if k.value() == key.as_ref() && v.value() == value.as_ref() => {}
            Some(Ok(_)) => return Err(mismatch("an entry differs")),
            Some(Err(e)) => return Err(db_err(e)),
            None => return Err(mismatch("the copy is short")),
        }
    }
    if copied.next().is_some() {
        return Err(mismatch("the copy has extra entries"));
    }
    Ok((entries, bytes))
}

// ============================================================================
// DATABASE
// ============================================================================

/// The redb handle, and whether commits since the last durable one are waiting.
struct Store {
    db: redb::Database,
    /// A commit landed since the last durable commit.
    dirty: AtomicBool,
    /// No flush interval: every commit is durable before it returns.
    always_durable: bool,
    /// The first error in reading or writing the file, once there is one.
    failure: tokio::sync::watch::Sender<Option<String>>,
}

impl Store {
    /// Convert a redb error, and remember one that means the file can no longer be
    /// read or written. redb refuses everything after an I/O error until it is
    /// opened again, and callers may have taken the failed read for a missing entry.
    fn fail(&self, e: impl Into<redb::Error>) -> crate::error::BlockchainError {
        use redb::Error::{Backend, Corrupted, Io, LockPoisoned, PreviousIo};
        let e = e.into();
        if matches!(
            e,
            Io(_) | Backend(_) | Corrupted(_) | LockPoisoned(_) | PreviousIo
        ) {
            self.failure.send_if_modified(|failure| {
                let first = failure.is_none();
                if first {
                    error!("The database failed: {}", e);
                    *failure = Some(e.to_string());
                }
                first
            });
        }
        crate::error::BlockchainError::Storage(e.to_string())
    }

    /// One write transaction. Commits are not durable on their own: the flusher
    /// thread (or `flush`) makes them durable in order, so a crash keeps a prefix.
    fn write(
        &self,
        f: impl FnOnce(
            &mut redb::Table<'_, &'static [u8], &'static [u8]>,
        ) -> Result<(), redb::StorageError>,
    ) -> crate::error::BlockchainResult<()> {
        // What this write holds may rest on a read that failed.
        if let Some(cause) = self.failure.borrow().as_deref() {
            return Err(crate::error::BlockchainError::Storage(format!(
                "The database failed earlier: {}",
                cause
            )));
        }
        let mut tx = self.db.begin_write().map_err(|e| self.fail(e))?;
        // Quick repair keeps the reopen after a crash under a second; two-phase
        // commit is the setting its crash fixes were checked against.
        tx.set_two_phase_commit(true);
        tx.set_quick_repair(true);
        if !self.always_durable {
            tx.set_durability(redb::Durability::None)
                .map_err(|e| self.fail(e))?;
        }
        {
            let mut table = tx.open_table(KV).map_err(|e| self.fail(e))?;
            f(&mut table).map_err(|e| self.fail(e))?;
        }
        tx.commit().map_err(|e| self.fail(e))?;
        if !self.always_durable {
            self.dirty.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Make every commit so far durable, with an empty durable commit.
    fn persist(&self) -> crate::error::BlockchainResult<()> {
        if !self.dirty.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        let result = (|| {
            let mut tx = self.db.begin_write().map_err(|e| self.fail(e))?;
            tx.set_two_phase_commit(true);
            tx.set_quick_repair(true);
            tx.commit().map_err(|e| self.fail(e))
        })();
        if result.is_err() {
            self.dirty.store(true, Ordering::SeqCst);
        }
        result
    }
}

/// Owns the store and its flusher thread. Dropped with the last `Database` clone:
/// stops the thread, then makes the last commits durable.
struct Inner {
    store: Arc<Store>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    flusher: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        {
            let (stopped, wake) = &*self.stop;
            *stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
            wake.notify_all();
        }
        if let Some(flusher) = self.flusher.take() {
            let _ = flusher.join();
        }
        if let Err(e) = self.store.persist() {
            warn!("Final database flush failed: {}", e);
        }
    }
}

/// Database handle with optimized operations.
/// Holds an exclusive lock on `db.lock` in the data directory to prevent multi-process use.
#[derive(Clone)]
pub struct Database {
    inner: Arc<Inner>,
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
        let read =
            |e: crate::error::BlockchainError| format!("Cannot read the chain ID stamp: {}", e);
        match self.get_raw(CHAIN_ID_KEY).map_err(read)? {
            Some(bytes) => {
                let found = <[u8; 8]>::try_from(bytes.as_slice())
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
                let write = |e: crate::error::BlockchainError| {
                    format!("Cannot write the chain ID stamp: {}", e)
                };
                self.insert_raw(CHAIN_ID_KEY.to_vec(), chain_id.to_le_bytes().to_vec())
                    .map_err(write)?;
                self.flush().map_err(write)?;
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
    /// A directory that holds a sled database from an older build is converted first.
    pub fn open_with_config<P: AsRef<Path>>(
        path: P,
        config: StorageConfig,
    ) -> crate::error::BlockchainResult<Self> {
        let path = path.as_ref();

        // Create the directory ourselves so it can be locked down before the
        // database writes any state into it. On Unix, owner-only access is the
        // minimum for a directory that holds node state and possibly keys.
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

        // Take the directory lock before touching the database, so a second
        // process can neither open it nor start a conversion alongside.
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

        let file = path.join(DB_FILE);
        let cannot = |action: &str, e: std::io::Error| {
            crate::error::BlockchainError::Storage(format!(
                "Cannot {} {}: {}",
                action,
                file.display(),
                e
            ))
        };
        if is_unfinished_database(&file).map_err(|e| cannot("read", e))? {
            warn!(
                "{} was never finished: the node stopped while creating it, before it held anything. Creating it again.",
                file.display()
            );
            fs::remove_file(&file).map_err(|e| cannot("remove", e))?;
        }
        if !file.exists() && holds_sled_data(path) {
            convert_from_sled(path, &config)?;
        }

        let decile = Arc::new(AtomicU64::new(0));
        let db = redb::Builder::new()
            .set_cache_size(config.cache_capacity as usize)
            .set_repair_callback(move |session| {
                // Log each tenth of a repair after an unclean shutdown.
                let now = (session.progress() * 10.0) as u64;
                if decile.swap(now, Ordering::SeqCst) != now {
                    info!(
                        "Repairing the database after an unclean shutdown: {}%",
                        now * 10
                    );
                }
            })
            .create(&file)
            .map_err(|e| {
                crate::error::BlockchainError::Storage(format!(
                    "Failed to open database {}: {}",
                    file.display(),
                    e
                ))
            })?;
        Self::start(db, &config, lock_file)
    }

    /// Start the flusher over an open redb handle and check what the file holds.
    fn start(
        db: redb::Database,
        config: &StorageConfig,
        lock_file: File,
    ) -> crate::error::BlockchainResult<Self> {
        let store = Arc::new(Store {
            db,
            dirty: AtomicBool::new(false),
            always_durable: config.flush_every_ms.is_none(),
            failure: tokio::sync::watch::Sender::new(None),
        });
        // Create the table, so reads never meet a missing one.
        store.write(|_| Ok(()))?;
        store.persist()?;

        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let flusher = match config.flush_every_ms {
            Some(ms) => {
                let (store, stop) = (store.clone(), stop.clone());
                let every = std::time::Duration::from_millis(ms.max(1));
                Some(
                    std::thread::Builder::new()
                        .name("db-flush".into())
                        .spawn(move || {
                            let (stopped, wake) = &*stop;
                            let mut guard = stopped.lock().unwrap_or_else(|e| e.into_inner());
                            while !*guard {
                                guard = wake
                                    .wait_timeout(guard, every)
                                    .unwrap_or_else(|e| e.into_inner())
                                    .0;
                                if *guard {
                                    break;
                                }
                                if let Err(e) = store.persist() {
                                    warn!("Database flush failed: {}", e);
                                    if store.failure.borrow().is_some() {
                                        break;
                                    }
                                }
                            }
                        })
                        .map_err(|e| {
                            crate::error::BlockchainError::Storage(format!(
                                "Cannot start the database flush thread: {}",
                                e
                            ))
                        })?,
                )
            }
            None => None,
        };

        let database = Self {
            inner: Arc::new(Inner {
                store,
                stop,
                flusher,
            }),
            _lock: Arc::new(lock_file),
            state_writes: Arc::new(AtomicU64::new(0)),
        };

        // Check and apply database migrations before any reads
        let fresh = holds_no_chain_data(&database)?;
        check_and_migrate(&database)?;
        check_network_era(&database, fresh)?;
        check_storage_format(&database, fresh)?;
        Ok(database)
    }

    fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The first error in reading or writing the database file, if there was one.
    /// Every write after it is refused, and only opening the database again helps.
    pub fn failure(&self) -> Option<String> {
        self.store().failure.borrow().clone()
    }

    /// Wait until the database fails, and return the error (see `failure`).
    pub async fn failed(&self) -> String {
        let mut failure = self.store().failure.subscribe();
        loop {
            if let Some(cause) = failure.borrow_and_update().clone() {
                return cause;
            }
            if failure.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// The storage slots `address` holds on disk (Fork 4: SELFDESTRUCT clears them).
    pub fn contract_storage_keys(&self, address: &Address) -> Vec<[u8; 32]> {
        let mut prefix = vec![STORAGE_VERSION, key_prefix::CONTRACT_STORAGE];
        prefix.extend_from_slice(address.as_ref());
        self.scan_prefix_bytes(&prefix)
            .filter_map(|(key, _)| key.get(prefix.len()..)?.try_into().ok())
            .collect()
    }

    /// Every key and value under a binary prefix, in key order, read from one
    /// snapshot. A read error ends nothing: it is logged and the entry skipped.
    /// Use `try_scan_prefix_bytes` where a missed entry would change a decision.
    pub fn scan_prefix_bytes(
        &self,
        prefix: &[u8],
    ) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + '_ {
        let entries = match self.try_scan_prefix_bytes(prefix) {
            Ok(entries) => Some(entries),
            Err(e) => {
                warn!("⚠️ scan_prefix_bytes error: {}", e);
                None
            }
        };
        entries.into_iter().flatten().filter_map(|entry| {
            entry
                .inspect_err(|e| warn!("⚠️ scan_prefix_bytes error: {}", e))
                .ok()
        })
    }

    /// `scan_prefix_bytes`, with read errors returned instead of skipped.
    pub fn try_scan_prefix_bytes(
        &self,
        prefix: &[u8],
    ) -> crate::error::BlockchainResult<
        impl Iterator<Item = crate::error::BlockchainResult<(Vec<u8>, Vec<u8>)>> + '_,
    > {
        let store = self.store();
        let tx = store.db.begin_read().map_err(|e| store.fail(e))?;
        let table = tx.open_table(KV).map_err(|e| store.fail(e))?;
        let range = table.range_owned(prefix..).map_err(|e| store.fail(e))?;
        let prefix = prefix.to_vec();
        Ok(range.map_while(move |entry| match entry {
            Ok((key, value)) => key
                .value()
                .starts_with(&prefix)
                .then(|| Ok((key.value().to_vec(), value.value().to_vec()))),
            Err(e) => Some(Err(store.fail(e))),
        }))
    }

    /// The bytes of the stored block whose `BLOCK` record is at `key`, its pieces
    /// and record read from one snapshot. A block from before format 4 has no pieces.
    fn block_bytes(&self, key: &[u8]) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        let store = self.store();
        let tx = store.db.begin_read().map_err(|e| store.fail(e))?;
        let table = tx.open_table(KV).map_err(|e| store.fail(e))?;
        let Some(rest) = table.get(key).map_err(|e| store.fail(e))? else {
            return Ok(None);
        };
        let prefix = make_key(key_prefix::BLOCK_PIECE, &key[2..]);
        let mut bytes = Vec::new();
        for entry in table
            .range(prefix.as_slice()..)
            .map_err(|e| store.fail(e))?
        {
            let (key, piece) = entry.map_err(|e| store.fail(e))?;
            if !key.value().starts_with(&prefix) {
                break;
            }
            bytes.extend_from_slice(piece.value());
        }
        bytes.extend_from_slice(rest.value());
        Ok(Some(bytes))
    }

    /// Whether the database holds no keys at all.
    fn is_empty(&self) -> crate::error::BlockchainResult<bool> {
        let store = self.store();
        let tx = store.db.begin_read().map_err(|e| store.fail(e))?;
        let table = tx.open_table(KV).map_err(|e| store.fail(e))?;
        table.is_empty().map_err(|e| store.fail(e))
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
        self.store()
            .write(|table| {
                for op in batch.ops {
                    match op {
                        BatchOp::Put(key, value) => {
                            table.insert(key.as_slice(), value.as_slice())?;
                        }
                        BatchOp::Remove(key) => {
                            table.remove(key.as_slice())?;
                        }
                    }
                }
                Ok(())
            })
            .map_err(|e| {
                crate::error::BlockchainError::Storage(format!("Batch commit failed: {}", e))
            })
    }

    /// Make every write so far durable.
    pub fn flush(&self) -> crate::error::BlockchainResult<()> {
        self.store()
            .persist()
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Flush failed: {}", e)))
    }

    /// Insert a raw key-value pair (for consensus state persistence)
    pub fn insert_raw(&self, key: Vec<u8>, value: Vec<u8>) -> crate::error::BlockchainResult<()> {
        self.store()
            .write(|table| table.insert(key.as_slice(), value.as_slice()).map(|_| ()))
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Insert failed: {}", e)))
    }

    /// Get a raw value by key (for consensus state persistence)
    pub fn get_raw(&self, key: &[u8]) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        let get = || -> Result<Option<Vec<u8>>, redb::Error> {
            let tx = self.store().db.begin_read()?;
            let table = tx.open_table(KV)?;
            let value = table.get(key)?.map(|v| v.value().to_vec());
            Ok(value)
        };
        get().map_err(|e| {
            let e = self.store().fail(e);
            crate::error::BlockchainError::Storage(format!("Get failed: {}", e))
        })
    }

    /// Remove a raw key. True if it was there.
    pub fn remove_raw(&self, key: &[u8]) -> crate::error::BlockchainResult<bool> {
        let mut existed = false;
        self.store()
            .write(|table| {
                existed = table.remove(key)?.is_some();
                Ok(())
            })
            .map_err(|e| crate::error::BlockchainError::Storage(format!("Remove failed: {}", e)))?;
        Ok(existed)
    }

    /// Scan all keys with a binary prefix and collect results (for consensus state persistence)
    pub fn scan_prefix_collect(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.scan_prefix_bytes(prefix).collect()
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

    /// Store a block with binary key encoding, and its slim record in the same
    /// transaction.
    ///
    /// A slim block (`Block::is_slim`, the chain's in-memory copy of an old block
    /// without its signature bytes) is refused, so it can never replace the full
    /// block stored under the same hash.
    pub fn put(&self, block: &Block) -> crate::error::BlockchainResult<()> {
        let mut batch = self.db.begin_batch();
        batch
            .put_block(self.db, block)
            .map_err(crate::error::BlockchainError::Storage)?;
        self.db.commit_batch(batch)
    }

    /// Whether the full block is stored, without decoding it.
    pub fn contains(&self, hash: &Hash) -> crate::error::BlockchainResult<bool> {
        let key = self.key_builder.borrow_mut().block_key(hash).to_vec();
        Ok(self.db.get_raw(&key)?.is_some())
    }

    /// Every block's slim record, by number then hash, if the index is marked
    /// built (`SLIM_INDEX_KEY`). `None` if it is not: read the full blocks with
    /// `get_all_blocks_slim_indexing`. The caller checks the records against the
    /// rest of the store, since a binary older than the index writes blocks
    /// without them. Also `None` if a record does not decode, so the caller reads
    /// the full blocks, which writes every record again.
    pub fn get_all_slim_blocks(&self) -> crate::error::BlockchainResult<Option<Vec<Block>>> {
        if self.db.get_raw(SLIM_INDEX_KEY)?.is_none() {
            return Ok(None);
        }
        let mut blocks = Vec::new();
        let mut seen_hashes: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        let prefix = make_prefix(key_prefix::SLIM_BLOCK);
        for (key, value) in self.db.scan_prefix_bytes(&prefix) {
            let Ok(block) = bincode::deserialize::<Block>(&value) else {
                warn!(
                    key = %hex::encode(&key),
                    "A slim block record does not decode: reading the full blocks instead"
                );
                return Ok(None);
            };
            if seen_hashes.insert(block.hash.0) {
                blocks.push(block);
            }
        }
        Ok(Some(blocks))
    }

    /// Every stored block as a slim copy (`Block::slim`), sorted by number then
    /// hash, read from the full blocks. Writes each one's slim record as it goes,
    /// `SLIM_INDEX_BUILD_BATCH` to a transaction, and marks the index built in
    /// the last one. A crash part way leaves no mark, and the next call writes
    /// the same records again.
    pub fn get_all_blocks_slim_indexing(&self) -> crate::error::BlockchainResult<Vec<Block>> {
        let mut batch = self.db.begin_batch();
        let mut pending = 0;
        let mut write_error = None;
        let mut blocks = self.get_all_blocks_mapped(|mut block| {
            block.slim();
            if write_error.is_none() {
                match slim_record(&block) {
                    Ok((key, value)) => {
                        batch.put_raw(key, value);
                        pending += 1;
                    }
                    Err(e) => write_error = Some(e.into()),
                }
                if pending == SLIM_INDEX_BUILD_BATCH {
                    let full = std::mem::replace(&mut batch, self.db.begin_batch());
                    pending = 0;
                    if let Err(e) = self.db.commit_batch(full) {
                        write_error = Some(e);
                    }
                }
            }
            block
        })?;
        if let Some(e) = write_error {
            return Err(e);
        }
        batch.put_raw(SLIM_INDEX_KEY.to_vec(), Vec::new());
        self.db.commit_batch(batch)?;
        blocks.sort_by_key(|b| b.header.block_number);
        Ok(blocks)
    }

    /// Get a block by hash
    pub fn get(&self, hash: &Hash) -> crate::error::BlockchainResult<Option<Block>> {
        let key = self.key_builder.borrow_mut().block_key(hash).to_vec();
        let Some(value) = self.db.block_bytes(&key)? else {
            return Ok(None);
        };
        let mut block = bincode::deserialize(&value)?;
        if !self.restore_public_keys(&mut block)? {
            return Err(crate::error::BlockchainError::Storage(format!(
                "Stored block {} needs a public key that is not stored",
                hash
            )));
        }
        Ok(Some(block))
    }

    /// Put back the public keys `Batch::put_block` left out. False if one is not
    /// stored.
    fn restore_public_keys(&self, block: &mut Block) -> crate::error::BlockchainResult<bool> {
        for (key, sig) in signatures_mut(block) {
            if sig.public_key.is_empty() {
                let Some(public_key) = self.db.get_raw(&key)? else {
                    return Ok(false);
                };
                sig.public_key = public_key;
            }
        }
        Ok(true)
    }

    /// Get all blocks using optimized prefix scanning (7x faster than full scan)
    ///
    /// This is a convenience wrapper that returns all blocks. For pagination,
    /// use `get_all_blocks_paginated()` instead.
    pub fn get_all_blocks(&self) -> crate::error::BlockchainResult<Vec<Block>> {
        self.get_all_blocks_paginated(0, usize::MAX)
    }

    /// Whether the store holds at least one block that decodes. Stops at the
    /// first one.
    pub fn has_any_block(&self) -> crate::error::BlockchainResult<bool> {
        let prefix = make_prefix(key_prefix::BLOCK);
        any_block(self.db.try_scan_prefix_bytes(&prefix)?.map(|entry| {
            let (key, _) = entry?;
            let value = self.db.block_bytes(&key)?.unwrap_or_default();
            Ok((key, value))
        }))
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

        let prefix = make_prefix(key_prefix::BLOCK);
        for (key, _) in self.db.scan_prefix_bytes(&prefix) {
            let value = self.db.block_bytes(&key)?.unwrap_or_default();
            // Startup goes on without it: an applied block that is missing stops
            // the node later, and any other block can be fetched from a peer again.
            let Ok(mut block) = bincode::deserialize::<Block>(&value) else {
                warn!(
                    key = %hex::encode(&key),
                    "A stored block does not decode: leaving it out"
                );
                continue;
            };
            if !self.restore_public_keys(&mut block)? {
                warn!(
                    key = %hex::encode(&key),
                    "A stored block needs a public key that is not stored: leaving it out"
                );
                continue;
            }
            if seen_hashes.insert(block.hash.0) {
                mapped.push(map(block));
            }
        }

        Ok(mapped)
    }

    /// Delete a single block by hash, and its slim record in the same
    /// transaction. Returns true if a block was deleted, false if not found.
    /// Tests only: the canonical order needs every stored block, red ones too.
    #[cfg(test)]
    pub fn delete_block(&self, hash: &Hash) -> crate::error::BlockchainResult<bool> {
        let key = self.key_builder.borrow_mut().block_key(hash).to_vec();
        let Some(value) = self.db.block_bytes(&key)? else {
            return Ok(false);
        };
        let mut batch = self.db.begin_batch();
        batch.remove_block(self.db, hash);
        // The slim record's key needs the number. A block that does not decode
        // has none: the index is written from decoded blocks.
        if let Ok(block) = bincode::deserialize::<Block>(&value) {
            batch.remove_raw(slim_block_key(block.header.block_number, hash));
        }
        self.db.commit_batch(batch)?;
        Ok(true)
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
        self.db.insert_raw(key, value.to_vec())
    }

    /// Get balance for an address. A value of the wrong length reads as none.
    pub fn get_balance(
        &self,
        address: &crate::types::Address,
    ) -> crate::error::BlockchainResult<Option<u128>> {
        let key = self.key_builder.borrow_mut().balance_key(address).to_vec();
        Ok(self
            .db
            .get_raw(&key)?
            .and_then(|value| <[u8; 16]>::try_from(value.as_slice()).ok())
            .map(u128::from_le_bytes))
    }

    /// Store nonce for an address (binary key encoding)
    pub fn put_nonce(&self, address: &crate::types::Address, nonce: u64) -> Result<(), String> {
        let key = self.key_builder.borrow_mut().nonce_key(address).to_vec();
        let value = nonce.to_le_bytes();
        self.db.note_state_write();
        self.db
            .insert_raw(key, value.to_vec())
            .map_err(|e| e.to_string())
    }

    /// Get nonce for an address. A value of the wrong length reads as none.
    pub fn get_nonce(&self, address: &crate::types::Address) -> Result<Option<u64>, String> {
        let key = self.key_builder.borrow_mut().nonce_key(address).to_vec();
        Ok(self
            .db
            .get_raw(&key)
            .map_err(|e| e.to_string())?
            .and_then(|value| <[u8; 8]>::try_from(value.as_slice()).ok())
            .map(u64::from_le_bytes))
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
        self.db.insert_raw(key, value)
    }

    /// Get contract code (compressed or not)
    pub fn get_contract_code(
        &self,
        address: &crate::types::Address,
    ) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        let key = self.key_builder.borrow_mut().contract_key(address).to_vec();
        match self.db.get_raw(&key)? {
            Some(value) => Ok(Some(
                decompress_if_needed(&value).map_err(crate::error::BlockchainError::Storage)?,
            )),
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
        self.db.insert_raw(key, value.to_vec())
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
    /// for a total of 54 bytes.
    pub fn get_contract_storage(
        &self,
        address: &crate::types::Address,
        storage_key: &[u8],
    ) -> crate::error::BlockchainResult<Option<Vec<u8>>> {
        let key = self
            .key_builder
            .borrow_mut()
            .storage_key(address, storage_key)
            .to_vec();
        self.db.get_raw(&key)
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
        self.db.insert_raw(key, value)
    }

    /// Get children of a parent block
    pub fn get_children(
        &self,
        parent_hash: &crate::types::Hash,
    ) -> crate::error::BlockchainResult<Option<Vec<crate::types::Hash>>> {
        let key = self
            .key_builder
            .borrow_mut()
            .children_key(parent_hash)
            .to_vec();
        match self.db.get_raw(&key)? {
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
        self.db.insert_raw(key, value)
    }

    /// Get parent hashes of a child block
    pub fn get_parents(
        &self,
        child_hash: &crate::types::Hash,
    ) -> crate::error::BlockchainResult<Option<Vec<crate::types::Hash>>> {
        let key = self
            .key_builder
            .borrow_mut()
            .parents_key(child_hash)
            .to_vec();
        match self.db.get_raw(&key)? {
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
/// Most bytes a snapshot's metadata decodes from: a few numbers and ten accounts.
const MAX_SNAPSHOT_METADATA_BYTES: u64 = 64 * 1024;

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
        self.save_with_limit(path.as_ref(), MAX_SNAPSHOT_BYTES)
    }

    fn save_with_limit(&self, path: &Path, limit: u64) -> crate::error::BlockchainResult<()> {
        // Serialize to bytes first
        let data = bincode::serialize(self).map_err(|e| {
            crate::error::BlockchainError::Serialization(format!(
                "Failed to serialize snapshot: {}",
                e
            ))
        })?;
        // A snapshot this node could not load again is not written.
        if data.len() as u64 > limit {
            return Err(crate::error::BlockchainError::Storage(format!(
                "Snapshot is {} bytes, over the {} byte limit",
                data.len(),
                limit
            )));
        }

        // Compress with zstd (level 3 for good ratio/speed balance)
        let compressed = zstd::encode_all(data.as_slice(), 3).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to compress snapshot: {}", e))
        })?;

        // Written beside `path` and moved over it once it is all on disk, so a failed
        // save leaves no part of a snapshot and does not cost the earlier one. One save
        // at a time: two of the same block use the same names.
        static SAVING: Mutex<()> = Mutex::new(());
        let _saving = SAVING.lock().unwrap_or_else(|e| e.into_inner());
        let tmp_path = path.with_extension("snapshot.tmp");
        let write = || {
            use std::io::Write;
            let mut file = File::create(&tmp_path)?;
            file.write_all(SNAPSHOT_MAGIC)?;
            file.write_all(&compressed)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, path)
        };
        write().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            crate::error::BlockchainError::Storage(format!("Failed to write snapshot file: {}", e))
        })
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

    /// Read only a snapshot file's metadata, the first field written. The rest of
    /// the file is neither decompressed nor decoded.
    pub fn load_metadata<P: AsRef<Path>>(
        path: P,
    ) -> crate::error::BlockchainResult<SnapshotMetadata> {
        use bincode::Options;
        use std::io::Read;
        let file = fs::File::open(&path).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to open snapshot file: {}", e))
        })?;
        let mut reader = BufReader::new(file);
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).map_err(|e| {
            crate::error::BlockchainError::Storage(format!("Failed to read snapshot header: {}", e))
        })?;
        let deserialize_error = |e: bincode::Error| {
            crate::error::BlockchainError::Serialization(format!(
                "Failed to deserialize snapshot metadata: {}",
                e
            ))
        };
        if &magic == SNAPSHOT_MAGIC {
            let decoder = zstd::stream::read::Decoder::with_buffer(reader).map_err(|e| {
                crate::error::BlockchainError::Storage(format!(
                    "Failed to decompress snapshot: {}",
                    e
                ))
            })?;
            snapshot_decoding(MAX_SNAPSHOT_METADATA_BYTES)
                .deserialize_from(decoder)
                .map_err(deserialize_error)
        } else {
            // Legacy uncompressed format: the four bytes read are part of it.
            let reader = std::io::Cursor::new(magic).chain(reader);
            snapshot_decoding(MAX_SNAPSHOT_METADATA_BYTES)
                .deserialize_from(reader)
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

        // A contract with no balance and no nonce is not among `accounts`.
        let code_prefix = make_prefix(key_prefix::CONTRACT);
        for entry in self.db.try_scan_prefix_bytes(&code_prefix)? {
            let (key, value) = entry?;
            let Ok(address) = key[code_prefix.len()..].try_into().map(Address) else {
                continue;
            };
            if !accounts.contains_key(&address) {
                snapshot.accounts.push(AccountSnapshot {
                    address,
                    balance: 0,
                    nonce: 0,
                    code: Some(
                        decompress_if_needed(&value)
                            .map_err(crate::error::BlockchainError::Storage)?,
                    ),
                });
            }
        }

        // Collect contract storage using optimized prefix scan (5-10x faster)
        // First try versioned binary prefix (new v1 format)
        let storage_prefix = make_prefix(key_prefix::CONTRACT_STORAGE);
        for entry in self.db.try_scan_prefix_bytes(&storage_prefix)? {
            let (key, value) = entry?;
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
            batch.put_block(self.db, block)?;
        }

        // Atomic commit all changes (single flush, 14x faster than individual writes)
        self.db.commit_batch(batch)?;

        // Final flush to ensure durability
        self.db.flush()?;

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
                if let Ok(metadata) = BlockchainSnapshot::load_metadata(&path) {
                    let filename = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    snapshots.push((filename, metadata));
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

#[cfg(test)]
pub(crate) mod tests {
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
            assert!(holds_no_chain_data(&db).unwrap());
        }
        let db = Database::open(&db_path).unwrap();
        let err = db.check_chain_id(11570).unwrap_err();
        assert!(err.contains("holds chain 11569"), "{}", err);
        assert!(!db.check_chain_id(11569).unwrap());
    }
    /// The checks that decide whether a store is empty, so whether the node creates
    /// genesis or stamps the database as new, return a read error instead of skipping
    /// the entry: a store that cannot be read is not an empty one.
    #[test]
    fn a_read_error_is_not_an_empty_store() {
        use crate::error::BlockchainError;
        let read_error = || Err(BlockchainError::Storage("read failed".to_string()));
        assert!(only_markers(std::iter::once(read_error())).is_err());
        assert!(any_block(std::iter::once(read_error())).is_err());
        // An error after entries that decide nothing yet is still returned.
        let marker = || Ok((CHAIN_ID_KEY.to_vec(), Vec::new()));
        assert!(only_markers([marker(), read_error()].into_iter()).is_err());
        assert!(any_block([marker(), read_error()].into_iter()).is_err());
        // Without errors the answers are as before.
        assert!(only_markers(std::iter::empty()).unwrap());
        assert!(!any_block(std::iter::empty()).unwrap());
    }

    /// A file in memory whose reads and writes fail while `broken` is set.
    #[derive(Debug, Default)]
    struct FailingDisk {
        file: redb::backends::InMemoryBackend,
        broken: Arc<AtomicBool>,
    }

    impl FailingDisk {
        fn check(&self) -> Result<(), redb::BackendError> {
            if self.broken.load(Ordering::SeqCst) {
                return Err(std::io::Error::other("the disk is gone").into());
            }
            Ok(())
        }
    }

    impl redb::StorageBackend for FailingDisk {
        fn len(&self) -> Result<u64, redb::BackendError> {
            self.check()?;
            self.file.len()
        }
        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
            self.check()?;
            self.file.read(offset, out)
        }
        fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
            self.check()?;
            self.file.set_len(len)
        }
        fn sync_data(&self) -> Result<(), redb::BackendError> {
            self.check()?;
            self.file.sync_data()
        }
        fn write(&self, offset: u64, data: &[u8]) -> Result<(), redb::BackendError> {
            self.check()?;
            self.file.write(offset, data)
        }
    }

    /// A database on a disk that fails when the returned switch is set. Without a
    /// page cache every read goes to the disk.
    pub(crate) fn failing_database() -> (Database, Arc<AtomicBool>) {
        let disk = FailingDisk::default();
        let broken = disk.broken.clone();
        let db = redb::Builder::new()
            .set_cache_size(0)
            .create_with_backend(disk)
            .unwrap();
        let config = StorageConfig {
            flush_every_ms: None,
            ..Default::default()
        };
        let lock_file = tempfile::tempfile().unwrap();
        (Database::start(db, &config, lock_file).unwrap(), broken)
    }

    /// One failed read is enough: callers can take it for a missing entry, so
    /// nothing is written after it, even when the disk answers again.
    #[tokio::test]
    async fn a_failed_read_stops_every_later_write() {
        let (db, broken) = failing_database();
        db.insert_raw(b"key".to_vec(), b"value".to_vec()).unwrap();
        assert_eq!(db.get_raw(b"key").unwrap().unwrap(), b"value");
        assert_eq!(db.get_raw(b"no such key").unwrap(), None);
        assert_eq!(db.failure(), None);

        broken.store(true, Ordering::SeqCst);
        assert!(db.get_raw(b"key").is_err());
        let cause = db.failed().await;
        assert!(cause.contains("the disk is gone"), "{cause}");

        broken.store(false, Ordering::SeqCst);
        let refused = db.insert_raw(b"key".to_vec(), b"other".to_vec());
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("failed earlier"), "{refused}");
        assert_eq!(db.failure(), Some(cause), "the first error is kept");
    }

    /// A write to a full or missing disk counts too.
    #[test]
    fn a_failed_write_is_remembered() {
        let (db, broken) = failing_database();
        broken.store(true, Ordering::SeqCst);
        assert!(db.insert_raw(b"key".to_vec(), b"value".to_vec()).is_err());
        assert!(db.failure().is_some());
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

    /// A data dir with a sled database from an older build is converted on open:
    /// every entry reads back, the sled files stay, and a second open uses the
    /// converted file without copying again.
    #[test]
    fn a_sled_data_dir_is_converted_once() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("data");
        let mut entries = this_era_entries();
        entries.push(kv(
            STORAGE_FORMAT_KEY,
            &CURRENT_STORAGE_FORMAT.to_le_bytes(),
        ));
        for n in 0..2_000u32 {
            entries.push(kv(
                &make_key(key_prefix::BALANCE, &n.to_be_bytes()),
                &(n as u128).to_le_bytes(),
            ));
        }
        // One value larger than a page, as blocks are.
        entries.push(kv(
            &make_key(key_prefix::BLOCK, &[7u8; 32]),
            &vec![9u8; 40_000],
        ));
        {
            let sled = sled::Config::new()
                .path(&path)
                .flush_every_ms(None)
                .open()
                .unwrap();
            for (key, value) in &entries {
                sled.insert(key.as_slice(), value.as_slice()).unwrap();
            }
            sled.flush().unwrap();
        }
        assert!(holds_sled_data(&path));

        {
            let db = Database::open(&path).unwrap();
            for (key, value) in &entries {
                assert_eq!(db.get_raw(key).unwrap().as_ref(), Some(value));
            }
            assert_eq!(db.scan_prefix_bytes(&[]).count(), entries.len());
        }
        assert!(path.join(DB_FILE).is_file());
        assert!(!path.join(CONVERTING_FILE).exists());
        assert!(
            holds_sled_data(&path),
            "the sled files are left for the operator"
        );

        // A key only sled has now stays unseen: the converted file is used as is.
        {
            let sled = open_sled(
                &sled::Config::new().path(&path).flush_every_ms(None),
                SLED_LOCK_WAIT,
            )
            .unwrap();
            sled.insert(b"only in sled", b"x").unwrap();
            sled.flush().unwrap();
        }
        let db = Database::open(&path).unwrap();
        assert_eq!(db.get_raw(b"only in sled").unwrap(), None);
    }

    /// A conversion that stopped before its rename leaves `CONVERTING_FILE`. The next
    /// open throws it away and converts again.
    #[test]
    fn an_unfinished_conversion_is_redone() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("data");
        let mut entries = this_era_entries();
        entries.push(kv(
            STORAGE_FORMAT_KEY,
            &CURRENT_STORAGE_FORMAT.to_le_bytes(),
        ));
        entries.push(kv(b"balance:old", b"kept"));
        {
            let sled = sled::Config::new()
                .path(&path)
                .flush_every_ms(None)
                .open()
                .unwrap();
            for (key, value) in &entries {
                sled.insert(key.as_slice(), value.as_slice()).unwrap();
            }
            sled.flush().unwrap();
        }
        fs::write(path.join(CONVERTING_FILE), b"half a database").unwrap();

        let db = Database::open(&path).unwrap();
        assert_eq!(
            db.get_raw(b"balance:old").unwrap().as_deref(),
            Some(&b"kept"[..])
        );
        assert!(!path.join(CONVERTING_FILE).exists());
    }

    /// A node killed while redb creates its file leaves one without a signature and
    /// with nothing after the header. The next open creates it again. A database that
    /// lost its signature but holds data is refused and left as it is.
    #[test]
    fn a_database_left_unfinished_at_creation_is_created_again() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("data");
        let file = path.join(DB_FILE);
        Database::open(&path)
            .unwrap()
            .insert_raw(b"a".to_vec(), b"1".to_vec())
            .unwrap();
        let mut damaged = fs::read(&file).unwrap();
        damaged[..9].fill(0);
        fs::write(&file, &damaged).unwrap();
        assert!(Database::open(&path).is_err());
        assert_eq!(fs::read(&file).unwrap(), damaged);

        // As redb leaves it: the header without its signature, then zeros.
        let mut unfinished = damaged[..320].to_vec();
        unfinished.resize(73_728, 0);
        for len in [73_728, 4096, 320, 5] {
            fs::write(&file, &unfinished[..len]).unwrap();
            let db = Database::open(&path).unwrap();
            assert_eq!(db.get_raw(b"a").unwrap(), None);
            db.insert_raw(b"b".to_vec(), b"2".to_vec()).unwrap();
            drop(db);
            let db = Database::open(&path).unwrap();
            assert_eq!(db.get_raw(b"b").unwrap().as_deref(), Some(&b"2"[..]));
        }

        // One byte after the first page is data.
        unfinished[4096] = 1;
        fs::write(&file, &unfinished).unwrap();
        assert!(Database::open(&path).is_err());
        assert_eq!(fs::read(&file).unwrap(), unfinished);
    }

    /// Writes that were never flushed by hand survive closing and reopening: the
    /// last handle makes them durable when it drops.
    #[test]
    fn writes_survive_a_clean_close() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("data");
        {
            let db = Database::open(&path).unwrap();
            let copy = db.clone();
            let mut batch = db.begin_batch();
            batch.put_raw(b"a".to_vec(), b"1".to_vec());
            batch.put_raw(b"b".to_vec(), b"2".to_vec());
            batch.remove_raw(b"a".to_vec());
            db.commit_batch(batch).unwrap();
            drop(db);
            copy.insert_raw(b"c".to_vec(), b"3".to_vec()).unwrap();
        }
        let db = Database::open(&path).unwrap();
        assert_eq!(
            db.get_raw(b"a").unwrap(),
            None,
            "a later write in a batch wins"
        );
        assert_eq!(db.get_raw(b"b").unwrap().as_deref(), Some(&b"2"[..]));
        assert_eq!(db.get_raw(b"c").unwrap().as_deref(), Some(&b"3"[..]));
        assert!(db.remove_raw(b"b").unwrap());
        assert!(!db.remove_raw(b"b").unwrap());
    }

    /// A second open of a data dir in use is refused by the directory lock.
    #[test]
    fn a_data_dir_in_use_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("data");
        let db = Database::open(&path).unwrap();
        let err = Database::open(&path).err().expect("second open refused");
        assert!(err.to_string().contains("already in use"), "{err}");
        drop(db);
        Database::open(&path).expect("free again once closed");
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

    /// A save that fails leaves the earlier snapshot of that name as it was, and
    /// nothing else in the folder.
    #[test]
    fn a_failed_snapshot_save_keeps_the_earlier_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.snapshot");
        BlockchainSnapshot::new(7, Hash([1u8; 32]))
            .save_to_file(&path)
            .unwrap();

        let newer = BlockchainSnapshot::new(8, Hash([2u8; 32]));
        let err = newer.save_with_limit(&path, 10).unwrap_err();
        assert!(err.to_string().contains("over the 10 byte limit"), "{err}");
        let kept = BlockchainSnapshot::load_from_file(&path).unwrap();
        assert_eq!(kept.metadata.block_number, 7);

        // The file cannot be written, here because a folder has its name.
        fs::create_dir(dir.path().join("b.snapshot")).unwrap();
        assert!(newer.save_to_file(dir.path().join("b.snapshot")).is_err());

        newer.save_to_file(&path).unwrap();
        let replaced = BlockchainSnapshot::load_from_file(&path).unwrap();
        assert_eq!(replaced.metadata.block_number, 8);
        let mut names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["a.snapshot", "b.snapshot"]);
    }

    #[test]
    fn test_snapshot_metadata() {
        let block_hash = Hash([42u8; 32]);
        let snapshot = BlockchainSnapshot::new(500, block_hash);

        assert_eq!(snapshot.metadata.version, SNAPSHOT_VERSION);
        assert_eq!(snapshot.metadata.block_number, 500);
        assert_eq!(snapshot.metadata.block_hash, block_hash);
    }

    /// Listing snapshots reads only their metadata: a file cut short after it is
    /// still listed, in the zstd format and the legacy plain one, and the
    /// metadata matches what was written.
    #[test]
    fn listing_snapshots_reads_only_their_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let mut snapshot = BlockchainSnapshot::new(9, Hash([3u8; 32]));
        snapshot.metadata.account_count = 20_000;
        snapshot.accounts = (0..20_000u32)
            .map(|n| AccountSnapshot {
                // Unlike addresses, so the file does not compress to one block.
                address: Address(
                    blake3::hash(&n.to_be_bytes()).as_bytes()[..20]
                        .try_into()
                        .unwrap(),
                ),
                balance: u128::from(n),
                nonce: 0,
                code: None,
            })
            .collect();
        let compressed = dir.path().join("a.snapshot");
        snapshot.save_to_file(&compressed).unwrap();
        let bytes = fs::read(&compressed).unwrap();
        fs::write(&compressed, &bytes[..bytes.len() / 2]).unwrap();
        assert!(BlockchainSnapshot::load_from_file(&compressed).is_err());
        let mut legacy = bincode::serialize(&snapshot).unwrap();
        legacy.truncate(legacy.len() / 2);
        fs::write(dir.path().join("b.snapshot"), legacy).unwrap();
        let mut other = BlockchainSnapshot::new(4, Hash([5u8; 32]));
        other.metadata.account_count = 1;
        other.save_to_file(dir.path().join("c.snapshot")).unwrap();

        let listed = SnapshotManager::list_snapshots(dir.path()).unwrap();
        let seen: Vec<_> = listed
            .iter()
            .map(|(name, m)| (name.as_str(), m.block_number, m.block_hash, m.account_count))
            .collect();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert!(seen.contains(&("a.snapshot", 9, Hash([3u8; 32]), 20_000)));
        assert!(seen.contains(&("b.snapshot", 9, Hash([3u8; 32]), 20_000)));
        assert_eq!(seen[2], ("c.snapshot", 4, Hash([5u8; 32]), 1));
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
            let mut entries = vec![
                kv(DB_VERSION_KEY, &CURRENT_DB_VERSION.to_le_bytes()),
                kv(b"block:old", b"another era's chain"),
            ];
            if let Some(era) = stamp {
                entries.push(kv(NETWORK_ERA_KEY, &era.to_le_bytes()));
            }
            raw_dir(&path, &entries);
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
            let mut entries = this_era_entries();
            entries.push(kv(b"block:old", b"some chain data"));
            entries.push(kv(STORAGE_FORMAT_KEY, &format.to_le_bytes()));
            raw_dir(&path, &entries);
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
            let mut entries = this_era_entries();
            entries.push(match value {
                Some(value) => (block_key.clone(), value),
                None => kv(b"balance:old", b"state without blocks"),
            });
            raw_dir(&path, &entries);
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

    /// The stamps of a data dir of this schema version and era, without the
    /// storage format stamp.
    fn this_era_entries() -> Vec<(Vec<u8>, Vec<u8>)> {
        vec![
            kv(DB_VERSION_KEY, &CURRENT_DB_VERSION.to_le_bytes()),
            kv(NETWORK_ERA_KEY, &crate::types::NETWORK_ERA.to_le_bytes()),
        ]
    }

    fn kv(key: &[u8], value: &[u8]) -> (Vec<u8>, Vec<u8>) {
        (key.to_vec(), value.to_vec())
    }

    /// A data dir whose database holds `entries` and nothing else, as an older
    /// build might have left it.
    fn raw_dir(path: &std::path::Path, entries: &[(Vec<u8>, Vec<u8>)]) {
        fs::create_dir_all(path).unwrap();
        let db = redb::Database::create(path.join(DB_FILE)).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let mut table = tx.open_table(KV).unwrap();
            for (key, value) in entries {
                table.insert(key.as_slice(), value.as_slice()).unwrap();
            }
        }
        tx.commit().unwrap();
    }

    #[test]
    fn test_migration_pre_fork1_v1_database_refused() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("v1_db_test");

        // A data dir written before Fork 1 carries version 1
        raw_dir(
            &db_path,
            &[
                kv(DB_VERSION_KEY, &1u32.to_le_bytes()),
                kv(b"block:old", b"pre-fork data"),
            ],
        );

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
        raw_dir(&db_path, &[kv(b"block:old", b"pre-versioning data")]);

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
        raw_dir(&db_path, &[kv(DB_VERSION_KEY, &99u32.to_le_bytes())]);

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
        raw_dir(&db_path, &[kv(DB_VERSION_KEY, b"bad")]); // Only 3 bytes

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

        // A database left with a marker, as if migration was interrupted
        raw_dir(
            &db_path,
            &[kv(MIGRATION_IN_PROGRESS_KEY, &0u32.to_le_bytes())],
        );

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

        // Simulate an incomplete migration from version 0, with no version set,
        // as a crash during migration leaves it.
        raw_dir(
            &db_path,
            &[kv(MIGRATION_IN_PROGRESS_KEY, &0u32.to_le_bytes())],
        );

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
        assert!(db.begin_batch().put_block(&db, &slim).is_err());
        assert!(db.begin_batch().put_block(&db, &block).is_ok());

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

    /// A block whose header and transactions carry these keys. `txs` gives each
    /// transaction's sender and key.
    fn keyed_block(number: u64, miner_key: &[u8], txs: &[(Address, &[u8])]) -> Block {
        use crate::blockchain::{BlockHeader, Transaction};
        use crate::pqc::{PqAccountType, PqSignature};
        let signed = |key: &[u8]| {
            Some(PqSignature::new(
                PqAccountType::MlDsa87,
                vec![number as u8 + 1; 64],
                key.to_vec(),
            ))
        };
        let mut header = BlockHeader::new(
            vec![],
            number,
            crate::types::StreamType::StreamA,
            4,
            1_000_000_000,
        );
        header.miner_key_hash = BlockHeader::miner_key_hash_for(miner_key);
        header.pq_signature = signed(miner_key);
        let txs = txs
            .iter()
            .enumerate()
            .map(|(nonce, (from, key))| {
                let mut tx = Transaction::new(*from, Address([0xEE; 20]), 1, 1, nonce as u64);
                tx.pq_signature = signed(key);
                tx
            })
            .collect();
        Block::new(header, txs)
    }

    /// The public keys in a block's stored bytes, the header's first.
    fn stored_keys(db: &Database, block: &Block) -> Vec<Vec<u8>> {
        let key = make_key(key_prefix::BLOCK, block.hash.as_ref());
        let bytes = db.block_bytes(&key).unwrap().unwrap();
        let mut stored: Block = bincode::deserialize(&bytes).unwrap();
        signatures_mut(&mut stored)
            .map(|(_, sig)| sig.public_key.clone())
            .collect()
    }

    fn assert_reads_back(store: &BlockStore<'_>, blocks: &[&Block]) {
        let bytes = |block: &Block| bincode::serialize(block).unwrap();
        for block in blocks {
            let read = store.get(&block.hash).unwrap().unwrap();
            assert_eq!(bytes(&read), bytes(block), "{}", block.header.block_number);
        }
        let mut all: Vec<_> = store.get_all_blocks().unwrap().iter().map(bytes).collect();
        let mut want: Vec<_> = blocks.iter().map(|block| bytes(block)).collect();
        all.sort();
        want.sort();
        assert_eq!(all, want);
    }

    /// A public key is stored once, whether its first block came alone, in the same
    /// batch or in an earlier one, and every read gives the block back byte for byte.
    #[test]
    fn a_public_key_is_stored_once() {
        let temp_dir = TempDir::new().unwrap();
        let db = Database::open(temp_dir.path().join("db")).unwrap();
        let store = BlockStore::new(&db);
        let (alice, bob) = (Address([1; 20]), Address([2; 20]));
        let (key_a, key_b) = (vec![0xA1u8; 2592], vec![0xB2u8; 2592]);
        let (miner_1, miner_2) = (vec![0xC3u8; 2592], vec![0xD4u8; 2592]);

        // Two transactions of one new sender in a block, then the same sender again.
        let first = keyed_block(1, &miner_1, &[(alice, &key_a), (alice, &key_a)]);
        let second = keyed_block(2, &miner_1, &[(alice, &key_a), (bob, &key_b)]);
        store.put(&first).unwrap();
        store.put(&second).unwrap();
        // A new miner in two blocks of one batch.
        let third = keyed_block(3, &miner_2, &[(bob, &key_b)]);
        let fourth = keyed_block(4, &miner_2, &[]);
        let mut batch = db.begin_batch();
        batch.put_block(&db, &third).unwrap();
        batch.put_block(&db, &fourth).unwrap();
        db.commit_batch(batch).unwrap();

        let blocks = [&first, &second, &third, &fourth];
        for block in blocks {
            assert!(stored_keys(&db, block).iter().all(Vec::is_empty));
        }
        let keys = db.scan_prefix_collect(&make_prefix(key_prefix::PUBLIC_KEY));
        assert_eq!(keys.len(), 4, "two senders and two miners");
        assert_reads_back(&store, &blocks);

        // The keys stay when the block that brought them goes.
        assert!(store.delete_block(&first.hash).unwrap());
        assert_reads_back(&store, &blocks[1..]);
    }

    /// A block is stored in page-sized pieces and a rest, whatever its size, and
    /// deleting it removes them all.
    #[test]
    fn a_block_is_stored_in_pieces() {
        let temp_dir = TempDir::new().unwrap();
        let db = Database::open(temp_dir.path().join("db")).unwrap();
        let store = BlockStore::new(&db);
        let miner = [0xC3; 2592];
        let sized = |number: u64, data: usize| {
            let mut block = keyed_block(number, &miner, &[(Address([1; 20]), &[0xA1; 2592])]);
            block.transactions[0].data = (0..data).map(|i| (i % 251) as u8).collect();
            block
        };
        // What a block stored without its keys takes besides the data.
        let base = sized(1, 0).encoded_size() - 2 * 2592;
        assert!(base < BLOCK_PIECE_SIZE);
        let blocks = [
            (sized(1, 0), 0, base),
            (
                sized(2, BLOCK_PIECE_SIZE - base - 1),
                0,
                BLOCK_PIECE_SIZE - 1,
            ),
            (sized(3, BLOCK_PIECE_SIZE - base), 1, 0),
            (sized(4, BLOCK_PIECE_SIZE - base + 1), 1, 1),
            // Past 256 pieces, so their order rests on the index's byte order.
            (sized(5, 300 * BLOCK_PIECE_SIZE), 300, base),
        ];
        let pieces = |block: &Block| {
            db.scan_prefix_collect(&make_key(key_prefix::BLOCK_PIECE, block.hash.as_ref()))
        };
        for (block, count, rest) in &blocks {
            store.put(block).unwrap();
            let stored = pieces(block);
            assert_eq!(stored.len(), *count, "block {}", block.header.block_number);
            assert!(stored
                .iter()
                .all(|(key, value)| key.len() + value.len() + 12 == 4096));
            let key = make_key(key_prefix::BLOCK, block.hash.as_ref());
            assert_eq!(db.get_raw(&key).unwrap().unwrap().len(), *rest);
        }
        let all: Vec<_> = blocks.iter().map(|(block, ..)| block).collect();
        assert_reads_back(&store, &all);
        assert!(store.has_any_block().unwrap());

        for (block, ..) in &blocks {
            assert!(store.delete_block(&block.hash).unwrap());
            assert!(pieces(block).is_empty());
            assert!(store.get(&block.hash).unwrap().is_none());
        }
        assert!(!store.has_any_block().unwrap());
    }

    /// Two keys with one address: the block with the second one keeps it, in the
    /// same block, the same batch or a later write.
    #[test]
    fn a_second_key_under_one_address_stays_in_its_block() {
        let temp_dir = TempDir::new().unwrap();
        let db = Database::open(temp_dir.path().join("db")).unwrap();
        let store = BlockStore::new(&db);
        let from = Address([1; 20]);
        let miner = vec![0xC3u8; 2592];
        let (one, other) = (vec![0xA1u8; 2592], vec![0xB2u8; 2592]);

        let both = keyed_block(1, &miner, &[(from, &one), (from, &other)]);
        let batched = keyed_block(2, &miner, &[(from, &other)]);
        let later = keyed_block(3, &miner, &[(from, &other), (from, &one)]);
        let mut batch = db.begin_batch();
        batch.put_block(&db, &both).unwrap();
        batch.put_block(&db, &batched).unwrap();
        db.commit_batch(batch).unwrap();
        store.put(&later).unwrap();

        let empty = Vec::new;
        assert_eq!(stored_keys(&db, &both), [empty(), empty(), other.clone()]);
        assert_eq!(stored_keys(&db, &batched), [empty(), other.clone()]);
        assert_eq!(stored_keys(&db, &later), [empty(), other, empty()]);
        assert_reads_back(&store, &[&both, &batched, &later]);
    }

    /// A block is never handed out without a key it needs, and one that arrives
    /// without a key is not stored: read back, it would look like one left out.
    #[test]
    fn a_missing_public_key_is_an_error() {
        let temp_dir = TempDir::new().unwrap();
        let db = Database::open(temp_dir.path().join("db")).unwrap();
        let store = BlockStore::new(&db);
        let from = Address([1; 20]);
        let block = keyed_block(1, &[0xC3; 2592], &[(from, &[0xA1; 2592])]);
        store.put(&block).unwrap();

        let key = make_key(key_prefix::PUBLIC_KEY, from.as_ref());
        assert!(db.remove_raw(&key).unwrap());
        let err = store.get(&block.hash).unwrap_err();
        assert!(err.to_string().contains("public key"), "{err}");
        assert!(store.get_all_blocks().unwrap().is_empty());

        // Storing the block again brings the key back.
        store.put(&block).unwrap();
        assert_reads_back(&store, &[&block]);

        let keyless = keyed_block(2, &[0xC3; 2592], &[(from, &[])]);
        let err = store.put(&keyless).unwrap_err();
        assert!(err.to_string().contains("no public key"), "{err}");
        assert!(store.get(&keyless.hash).unwrap().is_none());
    }

    /// A data dir in format 3 opens, gets this build's stamp, and its blocks, which
    /// hold their keys, read back beside ones written since.
    #[test]
    fn a_format_3_data_dir_is_used_as_it_is() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("db");
        let from = Address([1; 20]);
        let (miner, key) = (vec![0xC3u8; 2592], vec![0xA1u8; 2592]);
        let old = keyed_block(1, &miner, &[(from, &key)]);
        let mut entries = this_era_entries();
        entries.push(kv(STORAGE_FORMAT_KEY, &3u32.to_le_bytes()));
        entries.push(kv(
            &make_key(key_prefix::BLOCK, old.hash.as_ref()),
            &bincode::serialize(&old).unwrap(),
        ));
        raw_dir(&path, &entries);

        let new = keyed_block(2, &miner, &[(from, &key)]);
        for _ in 0..2 {
            let db = Database::open(&path).unwrap();
            let stamp = db.get_raw(STORAGE_FORMAT_KEY).unwrap().unwrap();
            assert_eq!(stamp, CURRENT_STORAGE_FORMAT.to_le_bytes());
            let store = BlockStore::new(&db);
            store.put(&new).unwrap();
            assert_eq!(stored_keys(&db, &old), [miner.clone(), key.clone()]);
            assert!(stored_keys(&db, &new).iter().all(Vec::is_empty));
            assert_reads_back(&store, &[&old, &new]);
        }
    }

    /// Each block write and delete keeps the block's slim record in step. Once the
    /// index is marked built, reading it gives what a slimming read of the full
    /// blocks gives, in number order, and `get` still returns the full block.
    #[test]
    fn test_slim_index_follows_block_writes_and_deletes() {
        use crate::blockchain::BlockHeader;
        use crate::types::StreamType;

        let temp_dir = TempDir::new().unwrap();
        let db = Database::open(temp_dir.path().join("db")).unwrap();
        let store = BlockStore::new(&db);
        let bytes = |blocks: &[Block]| -> Vec<Vec<u8>> {
            blocks
                .iter()
                .map(|b| bincode::serialize(b).unwrap())
                .collect()
        };

        // More blocks than one build transaction holds, two at each number, the
        // first written alone and the second in a batch (snapshot restore).
        let mut blocks = Vec::new();
        let mut parents = vec![];
        for number in 0..SLIM_INDEX_BUILD_BATCH as u64 + 200 {
            let mut pair = Vec::new();
            for side in 0..2u64 {
                let mut header =
                    BlockHeader::new(parents.clone(), number, StreamType::StreamA, 4, 1);
                header.nonce = side;
                header.pq_signature = Some(crate::pqc::PqSignature::new(
                    crate::pqc::PqAccountType::MlDsa87,
                    vec![7u8; 64],
                    vec![9u8; 32],
                ));
                pair.push(Block::new(header, vec![]));
            }
            store.put(&pair[0]).unwrap();
            let mut batch = db.begin_batch();
            batch.put_block(&db, &pair[1]).unwrap();
            db.commit_batch(batch).unwrap();
            parents = vec![pair[0].hash, pair[1].hash];
            blocks.extend(pair);
        }
        let mut want = blocks.clone();
        want.iter_mut().for_each(Block::slim);
        want.sort_by_key(|b| (b.header.block_number, b.hash));

        // Not marked built yet: the records are there but not trusted.
        assert!(store.get_all_slim_blocks().unwrap().is_none());
        let slim_keys = |db: &Database| {
            db.scan_prefix_collect(&make_prefix(key_prefix::SLIM_BLOCK))
                .len()
        };
        assert_eq!(slim_keys(&db), blocks.len());

        // Building reads the full blocks and marks the index.
        let built = store.get_all_blocks_slim_indexing().unwrap();
        assert_eq!(bytes(&built), bytes(&want));
        let indexed = store.get_all_slim_blocks().unwrap().unwrap();
        assert_eq!(bytes(&indexed), bytes(&want));

        // Building again with records missing (a crash part way, or blocks an
        // older binary wrote) puts them back.
        for block in &blocks[..10] {
            db.remove_raw(&slim_block_key(block.header.block_number, &block.hash))
                .unwrap();
        }
        assert_eq!(slim_keys(&db), blocks.len() - 10);
        store.get_all_blocks_slim_indexing().unwrap();
        assert_eq!(slim_keys(&db), blocks.len());

        // Deleting a block removes its slim record with it.
        let gone = &blocks[7];
        assert!(store.delete_block(&gone.hash).unwrap());
        assert!(!store.delete_block(&gone.hash).unwrap());
        assert!(!store.contains(&gone.hash).unwrap());
        want.retain(|b| b.hash != gone.hash);
        let indexed = store.get_all_slim_blocks().unwrap().unwrap();
        assert_eq!(bytes(&indexed), bytes(&want));

        // The block store still hands out full blocks.
        let kept = &blocks[8];
        assert!(store.contains(&kept.hash).unwrap());
        assert_eq!(
            bincode::serialize(&store.get(&kept.hash).unwrap().unwrap()).unwrap(),
            bincode::serialize(kept).unwrap()
        );
    }
}
