//! Network synchronization and Initial Block Download (IBD)
//!
//! Locator sync (D3b-5): a node asks a peer for its applied tip and that tip's
//! cumulative work (`GetTip`). If it lacks the tip and the peer claims more work,
//! it sends a locator of hashes along its own selected chain and pages through
//! the peer's applied order after the newest block both selected chains share
//! (`GetBlocksAfter`). Both run on a QUIC stream of type 0x02 and are signed.
//! The module also holds compact blocks and the orphan pool used by gossip.
//!
//! Performance optimizations:
//! - Pre-allocated collections for better memory locality
//! - Cached timestamp calculations (avoid syscalls in loops)
//! - O(1) short ID lookup using HashMap
//! - Proper FIFO orphan eviction using VecDeque
//! - Reduced lock contention with batch operations

use crate::blockchain::{Block, BlockHeader, CheckedBlock};
use crate::types::Hash;
use futures::StreamExt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

// SYNC-001: Used to ensure mining is always resumed, even on error
use scopeguard;

/// Compact block representation (BIP 152 style)
///
/// Instead of sending full block [Header + 1000 Txs],
/// send [Header + ShortIDs]. Receiving node reconstructs
/// block from mempool if it has the transactions.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompactBlock {
    /// Full block header
    pub header: BlockHeader,
    /// The block's proof-of-work hash, the ID peers know it by. The receiver can
    /// only recompute it once it has every transaction; the check after rebuilding
    /// does, and refuses the block if it differs.
    pub hash: Hash,
    /// Short transaction IDs (6 bytes each, instead of 32-byte hashes), in block
    /// order, for the transactions not prefilled
    pub short_ids: Vec<[u8; 6]>,
    /// Full transactions the sender's mempool did not have, each with its position
    /// in the block, in increasing order. The transaction root depends on the order.
    pub prefilled_txs: Vec<(u32, crate::blockchain::Transaction)>,
    /// Nonce for SipHash short ID generation (prevents collision attacks)
    pub nonce: u64,
}

/// Generate 6-byte short ID from transaction hash using SipHash13
#[inline]
fn generate_short_id(tx_hash: &Hash, nonce: u64) -> [u8; 6] {
    use siphasher::sip::SipHasher13;
    use std::hash::Hasher;

    let mut hasher = SipHasher13::new_with_keys(nonce, nonce.wrapping_add(1));
    hasher.write(tx_hash.as_ref());
    let short_hash = hasher.finish();
    let bytes = short_hash.to_le_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
}

impl CompactBlock {
    /// Create compact block from full block
    ///
    /// Uses SipHash to generate 6-byte short IDs from transaction hashes
    pub fn from_block(block: &Block, mempool_hashes: &HashSet<Hash>) -> Self {
        use rand::Rng;

        let mut short_ids = Vec::with_capacity(block.transactions.len());
        let mut prefilled_txs = Vec::new();
        let nonce: u64 = rand::thread_rng().gen();

        for (position, tx) in block.transactions.iter().enumerate() {
            if mempool_hashes.contains(&tx.hash) {
                // Transaction is in mempool - use short ID
                short_ids.push(generate_short_id(&tx.hash, nonce));
            } else {
                // Transaction not in mempool - include full transaction
                prefilled_txs.push((position as u32, tx.clone()));
            }
        }

        Self {
            header: block.header.clone(),
            hash: block.hash,
            short_ids,
            prefilled_txs,
            nonce,
        }
    }

    /// Rebuild the full block from the pooled transactions its short IDs name
    /// (`find_transactions_by_short_ids`). None if one is missing or the prefilled
    /// positions are malformed.
    ///
    /// The block keeps the declared `hash` and is not hashed here: the caller's
    /// check recomputes it.
    pub fn to_block(
        &self,
        mut known: HashMap<[u8; 6], crate::blockchain::Transaction>,
    ) -> Option<Block> {
        let total = self.prefilled_txs.len() + self.short_ids.len();
        let mut transactions = Vec::with_capacity(total);

        // Walk the block's positions: a prefilled transaction where its position
        // says, otherwise the one the next short ID names.
        let mut prefilled = self.prefilled_txs.iter().peekable();
        let mut short_ids = self.short_ids.iter();
        for position in 0..total {
            if let Some((_, tx)) = prefilled.next_if(|(p, _)| *p as usize == position) {
                transactions.push(tx.clone());
            } else {
                // No short ID left: positions out of order, repeated or past the end.
                transactions.push(known.remove(short_ids.next()?)?);
            }
        }
        Some(Block::with_hash(
            self.header.clone(),
            transactions,
            self.hash,
        ))
    }

    /// The block's ID: its declared proof-of-work hash
    pub fn block_hash(&self) -> Hash {
        self.hash
    }
}

/// Most transactions a valid block holds. Compact blocks claiming more are refused.
pub const MAX_BLOCK_TXS: usize = crate::blockchain::MAX_TRANSACTIONS_PER_BLOCK;

/// The transactions of `pool` that the short IDs name, by short ID, up to the first
/// that would take them past `max_bytes`. Only those are copied. Public keys are not
/// counted: a block from Fork 7 on may hold that many bytes without them (LIM-1).
pub fn find_transactions_by_short_ids<'a>(
    pool: impl Iterator<Item = &'a crate::blockchain::Transaction>,
    short_ids: &[[u8; 6]],
    nonce: u64,
    max_bytes: usize,
) -> HashMap<[u8; 6], crate::blockchain::Transaction> {
    // A set makes each lookup O(1); scanning the peer's list for every mempool
    // transaction was O(mempool x request).
    let wanted: HashSet<[u8; 6]> = short_ids.iter().copied().collect();
    let mut result = HashMap::with_capacity(wanted.len());
    let mut size = 0;

    for tx in pool {
        let short_id = generate_short_id(&tx.hash, nonce);
        if wanted.contains(&short_id) {
            size += tx.limited_size(crate::consensus::forks::RULES_VERSION_FORK7);
            if size > max_bytes {
                break;
            }
            result.insert(short_id, tx.clone());
            if result.len() == wanted.len() {
                break;
            }
        }
    }

    result
}

/// Most serialized bytes the orphan pool holds (H-1). A block may be 4 MiB
/// and more, so a count limit alone would let 1,000 orphans take over 4 GiB.
pub const MAX_ORPHAN_BYTES: usize = 64 * 1024 * 1024;
/// Most orphans one peer may have in the pool, counted by IP address so that more
/// connections from one address buy no more room (N-4). A peer over it loses its
/// own oldest orphan, not another peer's.
pub const MAX_ORPHANS_PER_PEER: usize = 200;
/// Most orphans the peers of one subnet may have in the pool together, so more
/// addresses in one network buy little more room (N-5). Two peers' worth, so two
/// honest nodes behind one /16 keep their full share.
pub const MAX_ORPHANS_PER_SUBNET: usize = 2 * MAX_ORPHANS_PER_PEER;
/// How far below the local tip an orphan's block number may be (N-5).
pub const ORPHAN_BLOCKS_BEHIND: u64 = 100;
/// How far above the local tip an orphan's block number may be. A peer further
/// ahead is synced from instead.
pub const ORPHAN_BLOCKS_AHEAD: u64 = 1_000;

/// Whether an orphan is worth holding (N-5): its block number within the window
/// around the local `tip`, and its timestamp no further past `now` (Unix seconds)
/// than a block on the chain may be.
pub fn orphan_in_window(block: &Block, tip: u64, now: u64) -> bool {
    let number = block.header.block_number;
    number >= tip.saturating_sub(ORPHAN_BLOCKS_BEHIND)
        && number <= tip.saturating_add(ORPHAN_BLOCKS_AHEAD)
        && block.header.timestamp <= now.saturating_add(crate::blockchain::MAX_TIMESTAMP_DRIFT)
}

/// The network an orphan's sender counts against: its /16 for IPv4 (IPv4-mapped
/// IPv6 included), its /32 for IPv6, about one provider's allocation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Subnet {
    V4([u8; 2]),
    V6([u8; 4]),
}

impl Subnet {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Subnet::V4([o[0], o[1]])
            }
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::of(IpAddr::V4(v4)),
                None => {
                    let o = v6.octets();
                    Subnet::V6([o[0], o[1], o[2], o[3]])
                }
            },
        }
    }
}

/// Orphans and their bytes held for one subnet.
#[derive(Default)]
struct Share {
    count: usize,
    bytes: usize,
}

/// An orphan, its serialized size and the peer that sent it.
struct OrphanEntry {
    block: CheckedBlock,
    size: usize,
    peer: std::net::SocketAddr,
}

/// Combined state for orphan blocks
///
/// Consolidated into a single struct to prevent deadlock from dual write locks.
struct OrphanState {
    /// Orphan blocks waiting for parents (block_hash -> block)
    orphans: HashMap<Hash, OrphanEntry>,
    /// Orphan blocks in FIFO order (for proper eviction)
    queue: VecDeque<Hash>,
    /// Sum of the stored orphans' sizes
    bytes: usize,
    /// Orphans stored per sending peer's IP address (an IPv6 peer's /64,
    /// `peer_ip_key`)
    per_peer: HashMap<std::net::IpAddr, usize>,
    /// Orphans and bytes stored per sending peer's subnet
    per_subnet: HashMap<Subnet, Share>,
}

impl OrphanState {
    /// Remove an orphan from the map and the counters. The caller keeps `queue`
    /// consistent.
    fn take(&mut self, hash: &Hash) -> Option<OrphanEntry> {
        let entry = self.orphans.remove(hash)?;
        self.bytes -= entry.size;
        let key = super::peer_ip_key(entry.peer.ip());
        if let Some(count) = self.per_peer.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.per_peer.remove(&key);
            }
        }
        let subnet = Subnet::of(entry.peer.ip());
        if let Some(share) = self.per_subnet.get_mut(&subnet) {
            share.count -= 1;
            share.bytes -= entry.size;
            if share.count == 0 {
                self.per_subnet.remove(&subnet);
            }
        }
        Some(entry)
    }

    /// Queue position of the oldest orphan for which `pred` holds.
    fn oldest_position(&self, pred: impl Fn(&OrphanEntry) -> bool) -> Option<usize> {
        self.queue
            .iter()
            .position(|h| self.orphans.get(h).is_some_and(&pred))
    }

    /// Take out the orphan at queue position `pos`, returning its hash.
    fn evict_at(&mut self, pos: usize) -> Option<Hash> {
        let hash = self.queue.remove(pos)?;
        self.take(&hash);
        Some(hash)
    }

    /// Take out the oldest orphan of the subnet holding the most orphans, or the
    /// most bytes when `by_bytes` (N-5). A subnet is only pushed out once no other
    /// holds more, so a flood from a few networks evicts its own orphans first.
    fn evict_from_largest(&mut self, by_bytes: bool) -> Option<Hash> {
        let size = |s: &Share| if by_bytes { s.bytes } else { s.count };
        let most = self.per_subnet.values().map(size).max()?;
        let pos = self.oldest_position(|e| {
            self.per_subnet.get(&Subnet::of(e.peer.ip())).map(size) == Some(most)
        })?;
        self.evict_at(pos)
    }
}

/// What `OrphanPool::add_orphan` did with a block.
#[derive(Debug, Default)]
pub struct OrphanAdded {
    /// The block's parents, to request from the sender. Empty if it was not stored.
    pub parents: Vec<Hash>,
    /// Orphans pushed out to make room. Their hashes must be forgotten as seen, or a
    /// relay of the same block is dropped as a duplicate.
    pub evicted: Vec<Hash>,
}

/// Orphan pool for out-of-order BlockDAG blocks
///
/// In a BlockDAG, blocks arrive out of order constantly.
/// This pool holds blocks that can't be processed yet (missing parents).
pub struct OrphanPool {
    /// Combined orphan blocks state
    orphan_state: Arc<RwLock<OrphanState>>,
    /// Blocks we're actively requesting from peers (block_hash -> peer_addresses)
    requested: Arc<RwLock<HashMap<Hash, Vec<std::net::SocketAddr>>>>,
    /// Maximum orphan pool size (DoS protection)
    max_orphans: usize,
    /// Maximum stored bytes (`MAX_ORPHAN_BYTES`)
    max_bytes: usize,
    /// Maximum orphans per peer (`MAX_ORPHANS_PER_PEER`)
    max_per_peer: usize,
    /// Maximum orphans per subnet (`MAX_ORPHANS_PER_SUBNET`)
    max_per_subnet: usize,
}

impl OrphanPool {
    pub fn new(max_orphans: usize) -> Self {
        Self::with_limits(
            max_orphans,
            MAX_ORPHAN_BYTES,
            MAX_ORPHANS_PER_PEER,
            MAX_ORPHANS_PER_SUBNET,
        )
    }

    /// A pool with explicit count, byte, per-peer and per-subnet limits.
    pub fn with_limits(
        max_orphans: usize,
        max_bytes: usize,
        max_per_peer: usize,
        max_per_subnet: usize,
    ) -> Self {
        Self {
            orphan_state: Arc::new(RwLock::new(OrphanState {
                orphans: HashMap::with_capacity(max_orphans),
                queue: VecDeque::with_capacity(max_orphans),
                bytes: 0,
                per_peer: HashMap::new(),
                per_subnet: HashMap::new(),
            })),
            requested: Arc::new(RwLock::new(HashMap::with_capacity(max_orphans / 2))),
            max_orphans,
            max_bytes,
            max_per_peer,
            max_per_subnet,
        }
    }

    /// Add an orphan block (missing parents) sent by `peer`. A peer or subnet at its
    /// limit loses its own oldest orphan; a full pool loses the oldest orphan of the
    /// largest subnet. Only checked blocks enter (`Blockchain::check_block`).
    pub async fn add_orphan(&self, block: CheckedBlock, peer: std::net::SocketAddr) -> OrphanAdded {
        let hash = block.block().hash;
        let parent_hashes = block.block().header.parent_hashes.clone();
        let size = match bincode::serialized_size(block.block()) {
            Ok(size) if (size as usize) <= self.max_bytes => size as usize,
            _ => return OrphanAdded::default(),
        };

        let mut state = self.orphan_state.write().await;

        // Skip if already in pool
        if state.orphans.contains_key(&hash) {
            return OrphanAdded {
                parents: parent_hashes,
                evicted: Vec::new(),
            };
        }

        let mut evicted = Vec::new();
        let ip = super::peer_ip_key(peer.ip());
        let subnet = Subnet::of(ip);

        // A peer, or a subnet, at its limit gives up its own oldest orphan.
        let own = if state.per_peer.get(&ip).copied().unwrap_or(0) >= self.max_per_peer {
            state.oldest_position(|e| super::peer_ip_key(e.peer.ip()) == ip)
        } else if state.per_subnet.get(&subnet).map_or(0, |s| s.count) >= self.max_per_subnet {
            state.oldest_position(|e| Subnet::of(e.peer.ip()) == subnet)
        } else {
            None
        };
        if let Some(hash) = own.and_then(|pos| state.evict_at(pos)) {
            evicted.push(hash);
        }

        // Count and byte limits: the largest subnet gives up its oldest (N-5).
        while state.orphans.len() >= self.max_orphans || state.bytes + size > self.max_bytes {
            let by_bytes = state.orphans.len() < self.max_orphans;
            match state.evict_from_largest(by_bytes) {
                Some(hash) => evicted.push(hash),
                None => break,
            }
        }

        state.bytes += size;
        *state.per_peer.entry(ip).or_insert(0) += 1;
        let share = state.per_subnet.entry(subnet).or_default();
        share.count += 1;
        share.bytes += size;
        state
            .orphans
            .insert(hash, OrphanEntry { block, size, peer });
        state.queue.push_back(hash);

        OrphanAdded {
            parents: parent_hashes,
            evicted,
        }
    }

    /// Serialized bytes held by the pool
    pub async fn stored_bytes(&self) -> usize {
        self.orphan_state.read().await.bytes
    }

    /// Check if block is an orphan
    pub async fn is_orphan(&self, hash: &Hash) -> bool {
        let state = self.orphan_state.read().await;
        state.orphans.contains_key(hash)
    }

    /// Take out every orphan whose parents are all in the chain, as `in_chain`
    /// reports, oldest first, each with the peer that sent it. Orphans still missing
    /// a parent stay in the pool (N-2).
    pub async fn take_ready(
        &self,
        in_chain: impl Fn(&Hash) -> bool,
    ) -> Vec<(CheckedBlock, std::net::SocketAddr)> {
        let mut state = self.orphan_state.write().await;
        let state = &mut *state;
        let ready: HashSet<Hash> = state
            .queue
            .iter()
            .filter(|h| {
                state
                    .orphans
                    .get(*h)
                    .is_some_and(|e| e.block.block().header.parent_hashes.iter().all(&in_chain))
            })
            .copied()
            .collect();
        if ready.is_empty() {
            return Vec::new();
        }
        let order: Vec<Hash> = state
            .queue
            .iter()
            .filter(|h| ready.contains(*h))
            .copied()
            .collect();
        state.queue.retain(|h| !ready.contains(h));
        order
            .iter()
            .filter_map(|h| state.take(h))
            .map(|e| (e.block, e.peer))
            .collect()
    }

    /// Mark that we're requesting a block from peers
    pub async fn mark_requested(&self, hash: Hash, peer: std::net::SocketAddr) {
        let mut requested = self.requested.write().await;
        requested.entry(hash).or_insert_with(Vec::new).push(peer);
    }

    /// Remove from requested list (block received)
    pub async fn unmark_requested(&self, hash: &Hash) {
        let mut requested = self.requested.write().await;
        requested.remove(hash);
    }

    /// Get orphan count
    pub async fn orphan_count(&self) -> usize {
        let state = self.orphan_state.read().await;
        state.orphans.len()
    }
}

// =============================================================================
// DEDICATED SYNC PROTOCOL (IBD - Initial Block Download)
// =============================================================================
//
// SECURITY FEATURES:
// 1. Block integrity validation - PoW and hash verification before acceptance
// 2. Authentication - sync runs on the peer's QUIC connection: TLS 1.3 with
//    hybrid ML-KEM key exchange, and the ML-DSA-87 identity proof (D5-2)
// 3. Rate limiting - Max requests per second per IP
// 4. Connection timeout - Prevents slow-loris attacks
// 5. Size limits - DoS protection against oversized responses
//
// Protocol format (v3):
// - Magic: "MSHWSYNC" (8 bytes)
// - Version: u8 (3)
// - Request type: u8 (2=GetTip, 3=GetBlocksAfter, 4=GetBlocksAfterKeysOnce)
// - Payload: varies by request type
//
// Response format:
// - Length: u32 little-endian
// - Data payload

use async_trait::async_trait;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// QUIC sync stream type constant (must match quic_transport.rs)
const STREAM_TYPE_SYNC: u8 = 0x02;

/// Sync protocol magic bytes
pub const SYNC_MAGIC: &[u8; 8] = b"MSHWSYNC";
/// Sync protocol version. 3 drops v2's Ed25519 response signatures: the
/// connection already authenticates the peer (D5-2).
pub const SYNC_VERSION: u8 = 3;
/// Maximum sync response size (5MB pre-auth limit to prevent memory exhaustion)
pub const MAX_SYNC_RESPONSE_SIZE: u64 = 5 * 1024 * 1024;
/// The same for `GetBlocksAfterKeysOnce`. Its pages also stop at
/// `MAX_SYNC_RESPONSE_SIZE`, so that a slow link gets one within `SYNC_STALL`. Only
/// a page of one block may be larger.
pub const MAX_KEYS_ONCE_RESPONSE_SIZE: u64 = 8 * 1024 * 1024;
/// Sync timeout in seconds (2 minutes for large block transfers)
pub const SYNC_TIMEOUT_SECS: u64 = 120;
/// Blocks a sync session must add to pause mining for `SYNC_PAUSE`, each giving this
/// node a heavier tip. A node this little behind can mine: its blocks and the peer's
/// merge (GHOSTDAG k is 24).
const SYNC_PAUSE_BLOCKS: usize = 24;
/// How long such a pause lasts, unless the session adds as many blocks again.
const SYNC_PAUSE: Duration = Duration::from_secs(120);
/// Maximum blocks per request
pub const MAX_BLOCKS_PER_REQUEST: u64 = 500;
/// How long a sync session may go without adding a block, waiting for a page
/// included. Then it ends, and the round goes on to the next peer. A full page
/// (`MAX_SYNC_RESPONSE_SIZE`) takes about 40 s at 1 Mbit/s.
pub const SYNC_STALL: Duration = Duration::from_secs(60);

// =============================================================================
// TRANSPORT ABSTRACTION FOR SYNC OPERATIONS
// =============================================================================
//
// Provides a transport-agnostic interface for sync operations, allowing the
// same sync logic to work with both QUIC and TCP transports.
//

/// Sync requests to one peer. QUIC (`QuicTransport`) is the only transport; the
/// trait keeps `full_sync_impl` independent of it.
#[async_trait]
pub trait SyncTransportOps: Send + Sync {
    /// The peer's applied tip and its cumulative work (D3b-5).
    async fn get_peer_tip(
        &self,
    ) -> Result<Option<(Hash, u128)>, Box<dyn std::error::Error + Send + Sync>>;

    /// Blocks of the peer's applied order after the newest block both selected
    /// chains share, skipping `offset` of them (D3b-5).
    async fn download_blocks_after(
        &self,
        locator: &[Hash],
        offset: u64,
        max: u32,
    ) -> Result<Vec<Block>, Box<dyn std::error::Error + Send + Sync>>;

    /// Get a description of the peer for logging purposes.
    fn peer_description(&self) -> String;

    /// Get the peer's IP address for fork detection quorum.
    fn peer_ip(&self) -> IpAddr;
}

impl<'a> QuicTransport<'a> {
    /// Send one sync request and return the response payload.
    async fn request(
        &self,
        request_type: SyncRequestType,
        body: &[u8],
        max_response: u64,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let (mut send_stream, mut recv_stream) =
            tokio::time::timeout(Duration::from_secs(10), self.connection.open_bi()).await??;
        send_stream.write_all(&[STREAM_TYPE_SYNC]).await?;
        let mut request = Vec::with_capacity(10 + body.len());
        request.extend_from_slice(SYNC_MAGIC);
        request.push(SYNC_VERSION);
        request.push(request_type as u8);
        request.extend_from_slice(body);
        send_stream.write_all(&request).await?;
        send_stream.flush().await?;

        let mut len_bytes = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(SYNC_TIMEOUT_SECS),
            recv_stream.read_exact(&mut len_bytes),
        )
        .await??;
        let response_len = u32::from_le_bytes(len_bytes) as u64;
        if response_len > max_response {
            return Err(format!("Response too large ({} bytes)", response_len).into());
        }
        let mut response_bytes = vec![0u8; response_len as usize];
        tokio::time::timeout(
            Duration::from_secs(SYNC_TIMEOUT_SECS),
            recv_stream.read_exact(&mut response_bytes),
        )
        .await??;
        Ok(response_bytes)
    }
}

/// QUIC transport implementation for sync operations.
pub struct QuicTransport<'a> {
    connection: &'a quinn::Connection,
    /// The peer answers `GetBlocksAfterKeysOnce` (`CAP_SYNC_KEYS_ONCE`).
    keys_once: bool,
}

impl<'a> QuicTransport<'a> {
    pub fn new(connection: &'a quinn::Connection, keys_once: bool) -> Self {
        Self {
            connection,
            keys_once,
        }
    }
}

#[async_trait]
impl<'a> SyncTransportOps for QuicTransport<'a> {
    async fn get_peer_tip(
        &self,
    ) -> Result<Option<(Hash, u128)>, Box<dyn std::error::Error + Send + Sync>> {
        let data = self.request(SyncRequestType::GetTip, &[], 1024).await?;
        Ok(decode_tip(&data)?)
    }

    async fn download_blocks_after(
        &self,
        locator: &[Hash],
        offset: u64,
        max: u32,
    ) -> Result<Vec<Block>, Box<dyn std::error::Error + Send + Sync>> {
        let body = encode_blocks_after(locator, offset, max);
        if self.keys_once {
            let data = self
                .request(
                    SyncRequestType::GetBlocksAfterKeysOnce,
                    &body,
                    MAX_KEYS_ONCE_RESPONSE_SIZE,
                )
                .await?;
            return Ok(KeysOncePage::decode(&data)?);
        }
        let data = self
            .request(
                SyncRequestType::GetBlocksAfter,
                &body,
                MAX_SYNC_RESPONSE_SIZE,
            )
            .await?;
        if data.len() < 8 {
            return Err("Response payload too small".into());
        }
        let count = u64::from_le_bytes(data[0..8].try_into().expect("8 bytes"));
        let blocks: Vec<Block> = bincode::deserialize(&data[8..])?;
        if blocks.len() as u64 != count {
            return Err(format!(
                "Block count mismatch: expected {}, got {}",
                count,
                blocks.len()
            )
            .into());
        }
        Ok(blocks)
    }

    fn peer_description(&self) -> String {
        format!("{}", self.connection.remote_address())
    }

    fn peer_ip(&self) -> IpAddr {
        self.connection.remote_address().ip()
    }
}

/// Sync request types
#[repr(u8)]
#[derive(Debug, Clone, Copy)]
pub enum SyncRequestType {
    // 0 and 1 were the number-based GetHeight and GetBlocks, removed in D3b-5.
    /// The peer's applied tip and its cumulative work (D3b-5).
    GetTip = 2,
    /// Blocks of the peer's applied order after the newest block both selected
    /// chains share, found from a locator (D3b-5).
    GetBlocksAfter = 3,
    /// The same request, answered with a `KeysOncePage`.
    GetBlocksAfterKeysOnce = 4,
}

/// The public keys in a block's signatures: the miner's, then the senders'.
fn public_keys(block: &mut Block) -> impl Iterator<Item = &mut Vec<u8>> {
    let senders = block
        .transactions
        .iter_mut()
        .filter_map(|tx| tx.pq_signature.as_mut());
    block
        .header
        .pq_signature
        .iter_mut()
        .chain(senders)
        .map(|sig| &mut sig.public_key)
        .filter(|key| !key.is_empty())
}

/// A sync reply that carries each public key once. In `blocks` a public key is its
/// index in `keys`, a u32 little-endian. Block hashes commit to the keys, so a
/// page with a wrong key fails the checks every block gets.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct KeysOncePage {
    keys: Vec<Vec<u8>>,
    blocks: Vec<Block>,
}

/// The keys of a page while it fills.
#[derive(Default)]
struct PageKeys {
    keys: Vec<Vec<u8>>,
    indexes: HashMap<Vec<u8>, u32>,
    /// Bytes of the page so far.
    size: usize,
}

impl PageKeys {
    /// Put indexes in place of the block's public keys. False if the block does not
    /// fit in the page, which is then full.
    fn take_from(&mut self, block: &mut Block) -> bool {
        // Some room spare for the two list lengths.
        let limit = if self.size == 0 {
            MAX_KEYS_ONCE_RESPONSE_SIZE
        } else {
            MAX_SYNC_RESPONSE_SIZE
        } as usize
            - 64 * 1024;
        let keys_before = self.keys.len();
        for key in public_keys(block) {
            let index = *self.indexes.entry(key.clone()).or_insert_with(|| {
                self.size += 8 + key.len();
                self.keys.push(key.clone());
                self.keys.len() as u32 - 1
            });
            *key = index.to_le_bytes().to_vec();
        }
        self.size += block.encoded_size();
        let fits = self.size <= limit;
        if !fits {
            self.keys.truncate(keys_before);
        }
        fits
    }
}

impl KeysOncePage {
    /// Fill a page from `chain` with at most `max` blocks (`Blockchain::blocks_after`).
    pub fn build(
        chain: &crate::blockchain::Blockchain,
        locator: &[Hash],
        offset: usize,
        max: usize,
    ) -> Self {
        let mut keys = PageKeys::default();
        let blocks = chain.blocks_after_while(locator, offset, max, |block| keys.take_from(block));
        let keys = keys.keys;
        Self { keys, blocks }
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Read a page and put the keys back. The keys put back are limited too: a page
    /// could otherwise name one key in every transaction and take many times its own
    /// size in memory. An honest page stays under the limit, since every key comes
    /// with a longer signature that is in the page.
    pub fn decode(data: &[u8]) -> Result<Vec<Block>, String> {
        let mut page: Self = bincode::deserialize(data).map_err(|e| e.to_string())?;
        let mut restored = 0;
        for key in page.blocks.iter_mut().flat_map(public_keys) {
            let index = <[u8; 4]>::try_from(key.as_slice())
                .map_err(|_| "a public key is not an index".to_string())?;
            let full = page
                .keys
                .get(u32::from_le_bytes(index) as usize)
                .ok_or("a public key is missing from the page")?;
            restored += full.len() as u64;
            if restored > MAX_KEYS_ONCE_RESPONSE_SIZE {
                return Err("the page repeats too many public keys".to_string());
            }
            key.clone_from(full);
        }
        Ok(page.blocks)
    }
}

/// Most hashes a GetBlocksAfter locator may carry. Ten plus one per doubling back
/// covers any chain length.
pub const MAX_LOCATOR_HASHES: usize = 64;

/// GetTip response payload: the tip hash and its work (u128, little-endian). A
/// node with no blocks sends zeros.
pub fn encode_tip(tip: Option<(Hash, u128)>) -> Vec<u8> {
    let (hash, work) = tip.unwrap_or((Hash([0u8; 32]), 0));
    let mut data = Vec::with_capacity(48);
    data.extend_from_slice(&hash.0);
    data.extend_from_slice(&work.to_le_bytes());
    data
}

/// Parse a GetTip payload. `Ok(None)` for a node with no blocks.
pub fn decode_tip(data: &[u8]) -> Result<Option<(Hash, u128)>, String> {
    if data.len() != 48 {
        return Err(format!("tip payload is {} bytes, expected 48", data.len()));
    }
    let hash = Hash(data[..32].try_into().expect("32 bytes"));
    let work = u128::from_le_bytes(data[32..].try_into().expect("16 bytes"));
    Ok((hash != Hash([0u8; 32])).then_some((hash, work)))
}

#[cfg(test)]
mod locator_wire_tests {
    use super::*;

    #[test]
    fn tip_round_trips() {
        let tip = (Hash([7u8; 32]), 123_456_789_u128 << 70);
        assert_eq!(decode_tip(&encode_tip(Some(tip))), Ok(Some(tip)));
        assert_eq!(decode_tip(&encode_tip(None)), Ok(None));
        assert!(decode_tip(&[0u8; 47]).is_err());
    }

    #[test]
    fn blocks_after_request_round_trips_and_is_bounded() {
        let locator = vec![Hash([1u8; 32]), Hash([2u8; 32])];
        let body = encode_blocks_after(&locator, 1_000, 500);
        let len = u32::from_le_bytes(body[..4].try_into().unwrap());
        assert_eq!(
            decode_blocks_after(len, &body[4..]),
            Ok((locator, 1_000, 500))
        );
        // Too many hashes, or a body that does not match its length, is refused.
        assert!(decode_blocks_after(MAX_LOCATOR_HASHES as u32 + 1, &[]).is_err());
        assert!(decode_blocks_after(2, &body[4..body.len() - 1]).is_err());
    }

    /// `count` transactions that all give `key` as their public key.
    fn block_with_key(key: Vec<u8>, count: usize) -> Block {
        use crate::pqc::{PqAccountType, PqSignature};
        let header = BlockHeader::new(vec![], 0, crate::types::StreamType::StreamA, 4, 1);
        let mut tx = crate::blockchain::Transaction::new([1; 20], [2; 20], 1, 1, 0);
        tx.pq_signature = Some(PqSignature::new(PqAccountType::MlDsa87, vec![1; 64], key));
        Block::new(header, vec![tx; count])
    }

    fn decode(keys: Vec<Vec<u8>>, blocks: Vec<Block>) -> Result<Vec<Block>, String> {
        KeysOncePage::decode(&bincode::serialize(&KeysOncePage { keys, blocks }).unwrap())
    }

    #[test]
    fn a_page_with_a_key_it_does_not_hold_is_refused() {
        let first = 0u32.to_le_bytes().to_vec();
        let blocks = decode(vec![vec![7; 2592]], vec![block_with_key(first.clone(), 2)]).unwrap();
        for tx in &blocks[0].transactions {
            assert_eq!(tx.pq_signature.as_ref().unwrap().public_key, [7; 2592]);
        }
        // Past the end of the list, and a key where its index should be.
        assert!(decode(vec![], vec![block_with_key(first, 1)]).is_err());
        assert!(decode(vec![vec![7; 2592]], vec![block_with_key(vec![7; 2592], 1)]).is_err());
    }

    /// A page stops at `MAX_SYNC_RESPONSE_SIZE`, except that its first block may take
    /// it to `MAX_KEYS_ONCE_RESPONSE_SIZE`. A block that does not fit leaves no key.
    #[test]
    fn only_the_first_block_of_a_page_may_pass_the_usual_limit() {
        let block = |key: u8, mib: usize| {
            let mut block = block_with_key(vec![key; 2592], 1);
            block.transactions[0].data = vec![0; mib * 1024 * 1024];
            block
        };
        let mut page = PageKeys::default();
        assert!(page.take_from(&mut block(1, 6)));
        assert!(!page.take_from(&mut block(2, 0)));
        assert_eq!(page.keys, [vec![1; 2592]]);

        let mut page = PageKeys::default();
        assert!(page.take_from(&mut block(1, 2)));
        assert!(!page.take_from(&mut block(1, 3)));
        assert!(!PageKeys::default().take_from(&mut block(1, 8)));
    }

    /// A small page cannot grow past the limit when its keys are put back.
    #[test]
    fn a_page_that_repeats_a_key_too_often_is_refused() {
        let index = 0u32.to_le_bytes().to_vec();
        let key = vec![7; 1024 * 1024];
        let most = (MAX_KEYS_ONCE_RESPONSE_SIZE / key.len() as u64) as usize;
        assert!(decode(vec![key.clone()], vec![block_with_key(index.clone(), most)]).is_ok());
        assert!(decode(vec![key], vec![block_with_key(index, most + 1)]).is_err());
    }
}

/// GetBlocksAfter request body: the locator length (u32), the hashes, the number
/// of blocks after the fork point to skip (u64) and the most to send (u32), all
/// little-endian.
pub fn encode_blocks_after(locator: &[Hash], offset: u64, max: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + 32 * locator.len() + 12);
    body.extend_from_slice(&(locator.len() as u32).to_le_bytes());
    for hash in locator {
        body.extend_from_slice(&hash.0);
    }
    body.extend_from_slice(&offset.to_le_bytes());
    body.extend_from_slice(&max.to_le_bytes());
    body
}

/// Parse the part of a GetBlocksAfter body after its length prefix, given that
/// length. Refuses locators longer than `MAX_LOCATOR_HASHES`.
pub fn decode_blocks_after(locator_len: u32, rest: &[u8]) -> Result<(Vec<Hash>, u64, u32), String> {
    let len = locator_len as usize;
    if len > MAX_LOCATOR_HASHES {
        return Err(format!(
            "locator has {} hashes, at most {}",
            len, MAX_LOCATOR_HASHES
        ));
    }
    if rest.len() != 32 * len + 12 {
        return Err("malformed GetBlocksAfter request".to_string());
    }
    let locator = rest[..32 * len]
        .as_chunks::<32>()
        .0
        .iter()
        .map(|chunk| Hash(*chunk))
        .collect();
    let offset = u64::from_le_bytes(rest[32 * len..32 * len + 8].try_into().expect("8 bytes"));
    let max = u32::from_le_bytes(rest[32 * len + 8..].try_into().expect("4 bytes"));
    Ok((locator, offset, max))
}

/// Sync client - connects to peer's sync port to download blocks
///
/// SECURITY:
/// - Runs on the peer's authenticated QUIC connection (D5-2)
/// - Validates block integrity (hash, PoW) before accepting
/// - Connection timeout protection
/// - Size limits on responses
pub struct SyncClient;

/// A sync peer sent a block that fails the checks that need no chain state
/// (`Blockchain::check_block`). The caller penalises the peer as gossip does
/// (`NetworkManager::penalize_sync_peer`, N-7).
#[derive(Debug)]
pub struct SyncBlockRefused {
    pub block: Hash,
    pub error: crate::error::BlockValidationError,
}

impl std::fmt::Display for SyncBlockRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "block {} refused: {}", self.block, self.error)
    }
}

impl std::error::Error for SyncBlockRefused {}

impl SyncClient {
    /// Transport-agnostic sync with one peer (D3b-5).
    ///
    /// Asks the peer for its applied tip and that tip's cumulative work. If this
    /// node lacks the tip and the peer claims more work, it sends a locator (hashes
    /// along its own selected chain) and pages through the peer's applied order
    /// after the newest block both selected chains share, adding each block
    /// through `add_checked_block`. That covers catching up and a heavier branch
    /// at heights this node already holds; the branch switch itself is
    /// `Blockchain::accept_block`'s. Only QUIC supports it.
    pub(super) async fn full_sync_impl(
        transport: &dyn SyncTransportOps,
        blockchain: Arc<tokio::sync::RwLock<crate::blockchain::Blockchain>>,
        mining_manager: Option<Arc<crate::mining::MiningManager>>,
    ) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
        let peer_desc = transport.peer_description();

        // Wait for blockchain to be fully loaded before syncing
        {
            let bc = blockchain.read().await;
            if !bc.is_ready() {
                info!("Waiting for blockchain to finish loading from storage");
                drop(bc);
                tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                return Ok(0);
            }
        }

        info!(peer = %peer_desc, "Starting sync");

        // D3b-5: compare tips, not block numbers. A peer is worth syncing from when
        // its applied tip is a block this node lacks and the peer claims more work
        // for it. The claim is not trusted: blocks are added only if they validate,
        // and state moves to the peer's branch only if it really has more work.
        let Some((peer_tip, peer_work)) = transport.get_peer_tip().await? else {
            return Ok(0);
        };
        let (our_work, locator, start_block) = {
            let bc = blockchain.read().await;
            if bc.has_block_hash(&peer_tip) {
                debug!(peer = %peer_desc, "Already hold the peer's tip");
                return Ok(0);
            }
            (
                bc.sync_tip().map_or(0, |(_, work)| work),
                bc.sync_locator(),
                bc.latest_block_number(),
            )
        };
        if peer_work <= our_work {
            debug!(
                peer = %peer_desc,
                peer_work,
                our_work,
                "Peer's tip has no more work than ours"
            );
            return Ok(0);
        }
        info!(
            peer = %peer_desc,
            peer_tip = %peer_tip,
            peer_work,
            our_work,
            "Peer's tip has more work: syncing"
        );

        // SYNC-001: a peer's claim of more work does not pause mining, only blocks that
        // give this node a heavier tip do (`MiningPause`). The guard resumes mining even
        // on error. A session counts as failed (a paused node stays held for the retry)
        // unless it ends normally below; an error, timeout or cancellation leaves it
        // failed.
        let mut guard = scopeguard::guard(
            MiningPause {
                mining: mining_manager,
                heavier: 0,
                until: None,
                failed: true,
                start_block,
                page_highest: 0,
            },
            |mut pause| {
                let failed = pause.failed;
                pause.resume(failed);
            },
        );

        // The locator stays fixed for the session and the offset pages through the
        // peer's order after the fork point. A branch that is still lighter than
        // ours does not move our tip, so a fresh locator would ask for the same
        // blocks again.
        const MAX_PAGES: u64 = 100_000;
        let mut added = 0usize;
        let mut offset = 0u64;
        let mut last_added = tokio::time::Instant::now();
        for _ in 0..MAX_PAGES {
            let mut download =
                transport.download_blocks_after(&locator, offset, MAX_BLOCKS_PER_REQUEST as u32);
            // A slow download does not outlast the pause, nor `SYNC_STALL`.
            let blocks = loop {
                let until = guard.until.unwrap_or_else(tokio::time::Instant::now);
                tokio::select! {
                    blocks = &mut download => break blocks?,
                    _ = tokio::time::sleep_until(until), if guard.until.is_some() => {
                        guard.resume(false);
                    }
                    _ = tokio::time::sleep_until(last_added + SYNC_STALL) => {
                        // Ends normally, as below: a slow peer must not keep this
                        // node from mining either.
                        warn!(peer = %peer_desc, added, "Sync stopped: peer is too slow");
                        guard.failed = false;
                        return Ok(added);
                    }
                }
            };
            if blocks.is_empty() {
                break;
            }
            offset += blocks.len() as u64;
            guard.saw_page(
                blocks
                    .iter()
                    .map(|b| b.header.block_number)
                    .max()
                    .unwrap_or(0),
            );
            // N-7: up to one check per Stream B worker runs at once, and blocks are
            // added in the page's order as their checks finish.
            // A block this node has, or that the page repeats, is not checked again.
            let mut page = HashSet::new();
            let (blocks, forks): (Vec<Block>, _) = {
                let bc = blockchain.read().await;
                let new = blocks
                    .into_iter()
                    .filter(|b| page.insert(b.hash) && !bc.has_block_hash(&b.hash))
                    .collect();
                (new, bc.forks())
            };
            let workers = crate::pow::stream_b_pool().size();
            let mut checks = futures::stream::iter(blocks.into_iter().map(|block| async move {
                let hash = block.hash;
                let stream = block.header.stream_type;
                // A Stream B block waits for a pool permit here, in this task, not
                // in a blocked thread.
                let permit = match block.header.stream_type {
                    crate::types::StreamType::StreamB => {
                        Some(crate::pow::stream_b_pool().permit().await)
                    }
                    _ => None,
                };
                // Checked off the chain lock (H-2); the chain then skips those checks.
                let checked = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    crate::blockchain::Blockchain::check_block(block, &forks)
                })
                .await;
                (hash, stream, checked)
            }))
            .buffered(workers);
            while let Some((hash, stream, checked)) = checks.next().await {
                let result = match checked {
                    Ok(Ok(checked)) => {
                        let mut bc = blockchain.write().await;
                        let tip_work = bc.sync_tip().map_or(0, |(_, work)| work);
                        let result = bc.add_checked_block(checked).await;
                        if bc.sync_tip().map_or(0, |(_, work)| work) > tip_work {
                            guard.heavier_tip();
                        }
                        result
                    }
                    Ok(Err(error)) => {
                        // The block fails checks that need no chain state, so the
                        // peer sent it knowing it was bad. The caller penalises it.
                        warn!(
                            peer = %peer_desc,
                            block = %hash,
                            error = %error,
                            "Sync stopped: peer sent a block that fails its checks"
                        );
                        guard.failed = false;
                        crate::metrics::PEER_BLOCK_COUNTERS.refused(
                            crate::metrics::BlockRefusal::from_validation(&error, stream),
                        );
                        return Err(Box::new(SyncBlockRefused { block: hash, error }));
                    }
                    Err(e) => Err(crate::error::BlockchainError::Validation(e.to_string())),
                };
                match result {
                    Ok(true) => {
                        added += 1;
                        last_added = tokio::time::Instant::now();
                    }
                    Ok(false) => {}
                    Err(e) => {
                        warn!(
                            peer = %peer_desc,
                            block = %hash,
                            error = %e,
                            "Sync stopped: block refused"
                        );
                        // Not a failure to retry: a peer sending bad blocks must
                        // not be able to keep this node from mining.
                        guard.failed = false;
                        return Ok(added);
                    }
                }
                if guard
                    .until
                    .is_some_and(|until| until.elapsed() > Duration::ZERO)
                {
                    guard.resume(false);
                }
            }
            if blockchain.read().await.has_block_hash(&peer_tip) {
                break;
            }
            if last_added.elapsed() > SYNC_STALL {
                warn!(peer = %peer_desc, added, "Sync stopped: peer sends only blocks this node has");
                break;
            }
        }

        guard.failed = false;
        info!(peer = %peer_desc, added, "Sync finished");
        Ok(added)
    }

    /// Perform full sync with peer via QUIC (secure)
    ///
    /// # Arguments
    /// * `connection` - The QUIC connection to the peer
    /// * `blockchain` - The blockchain to sync blocks into
    /// * `mining_manager` - Optional mining manager to pause during IBD (SYNC-001)
    /// * `keys_once` - The peer has `CAP_SYNC_KEYS_ONCE`
    pub async fn full_sync_quic(
        connection: &quinn::Connection,
        keys_once: bool,
        blockchain: Arc<tokio::sync::RwLock<crate::blockchain::Blockchain>>,
        mining_manager: Option<Arc<crate::mining::MiningManager>>,
    ) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
        let transport = QuicTransport::new(connection, keys_once);
        Self::full_sync_impl(&transport, blockchain, mining_manager).await
    }
}

/// SYNC-001: one sync session's pause of mining. Each `SYNC_PAUSE_BLOCKS` blocks that
/// give this node a heavier tip pause it for `SYNC_PAUSE` from then.
struct MiningPause {
    mining: Option<Arc<crate::mining::MiningManager>>,
    /// Blocks counted toward the next pause.
    heavier: usize,
    /// When the pause ends; `None` while this session does not pause mining.
    until: Option<tokio::time::Instant>,
    failed: bool,
    /// For `eth_syncing`: this node's block number when the session began, and the
    /// highest block number in the pages downloaded so far.
    start_block: u64,
    page_highest: u64,
}

impl MiningPause {
    fn heavier_tip(&mut self) {
        self.heavier += 1;
        if self.heavier < SYNC_PAUSE_BLOCKS {
            return;
        }
        self.heavier = 0;
        let until = tokio::time::Instant::now() + SYNC_PAUSE;
        if self.until.replace(until).is_none() {
            if let Some(mining) = &self.mining {
                mining.pause_for_sync(self.start_block);
                mining.sync_saw_block(self.page_highest);
            }
        }
    }

    /// A page of blocks numbered up to `highest` arrived.
    fn saw_page(&mut self, highest: u64) {
        self.page_highest = self.page_highest.max(highest);
        if self.until.is_some() {
            if let Some(mining) = &self.mining {
                mining.sync_saw_block(highest);
            }
        }
    }

    /// End this session's pause, if there is one.
    fn resume(&mut self, failed: bool) {
        if self.until.take().is_some() {
            if let Some(mining) = &self.mining {
                mining.resume_after_sync(failed);
            }
        }
    }
}

#[cfg(test)]
mod short_id_lookup_tests {
    use super::*;
    use crate::blockchain::Transaction;
    use crate::types::Address;

    #[test]
    fn finds_requested_transactions_and_skips_unknown_ids() {
        let nonce = 42;
        let txs: Vec<Transaction> = (0..5u8)
            .map(|i| Transaction::new(Address([i; 20]), Address([0xee; 20]), 1, 1, 0))
            .collect();
        let id = |tx: &Transaction| generate_short_id(&tx.hash, nonce);

        // Two known IDs (one asked twice) and one nobody has.
        let wanted = [id(&txs[1]), id(&txs[3]), id(&txs[1]), [0xab; 6]];
        let found = find_transactions_by_short_ids(txs.iter(), &wanted, nonce, usize::MAX);

        assert_eq!(found.len(), 2);
        assert_eq!(found[&id(&txs[1])].hash, txs[1].hash);
        assert_eq!(found[&id(&txs[3])].hash, txs[3].hash);
        assert!(find_transactions_by_short_ids(txs.iter(), &[], nonce, usize::MAX).is_empty());
        // Only what fits in the size limit is copied
        let one = bincode::serialized_size(&txs[1]).unwrap() as usize;
        let found = find_transactions_by_short_ids(txs.iter(), &wanted, nonce, 2 * one - 1);
        assert_eq!(found.len(), 1);

        // Public keys take no room in it, as in a block from Fork 7 on
        let kind = crate::pqc::PqAccountType::MlDsa87;
        let signed: Vec<Transaction> = txs
            .into_iter()
            .map(|mut tx| {
                tx.pq_signature = Some(crate::pqc::PqSignature::new(
                    kind,
                    vec![1; kind.signature_size()],
                    vec![2; kind.public_key_size()],
                ));
                tx
            })
            .collect();
        let one = bincode::serialized_size(&signed[1]).unwrap() as usize - kind.public_key_size();
        let found = find_transactions_by_short_ids(signed.iter(), &wanted, nonce, 2 * one);
        assert_eq!(found.len(), 2);
    }
}

#[cfg(test)]
mod orphan_pool_tests {
    use super::*;
    use crate::blockchain::Transaction;
    use crate::types::{Address, StreamType};
    use std::net::SocketAddr;

    /// An orphan with `data_len` bytes of transaction data, distinct per `number`.
    fn orphan(number: u64, data_len: usize) -> CheckedBlock {
        let header = BlockHeader::new(
            vec![[7u8; 32].into()],
            number,
            StreamType::StreamA,
            512,
            1_000_000_000,
        );
        let mut tx = Transaction::new(Address([1; 20]), Address([2; 20]), 1, 1, number);
        tx.data = vec![0u8; data_len];
        CheckedBlock::assume_checked(Block::new(header, vec![tx]))
    }

    fn peer(n: u8) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, n], 9000))
    }

    /// H-1: the pool holds at most its byte limit, dropping the oldest orphans.
    #[tokio::test]
    async fn stored_bytes_stay_under_the_byte_limit() {
        let limit = 1024 * 1024;
        let pool = OrphanPool::with_limits(1000, limit, 1000, 1000);
        let blocks: Vec<CheckedBlock> = (1..=10).map(|n| orphan(n, 200 * 1024)).collect();
        for (i, block) in blocks.iter().enumerate() {
            pool.add_orphan(block.clone(), peer(i as u8)).await;
            assert!(pool.stored_bytes().await <= limit);
        }
        assert!(pool.orphan_count().await < 10);
        assert!(pool.is_orphan(&blocks[9].block().hash).await);
        assert!(!pool.is_orphan(&blocks[0].block().hash).await);

        // A block bigger than the whole pool is not stored and requests nothing.
        let added = pool.add_orphan(orphan(11, limit), peer(1)).await;
        assert!(added.parents.is_empty() && added.evicted.is_empty());
        assert!(pool.stored_bytes().await <= limit);

        // Taking orphans out gives their bytes back.
        pool.take_ready(|_| true).await;
        assert_eq!(pool.stored_bytes().await, 0);
    }

    /// A peer over its limit loses its own oldest orphan, not another peer's.
    #[tokio::test]
    async fn a_peer_over_its_limit_evicts_its_own_orphans() {
        let pool = OrphanPool::with_limits(1000, MAX_ORPHAN_BYTES, 3, 1000);
        let other = orphan(100, 0);
        pool.add_orphan(other.clone(), peer(2)).await;
        let flood: Vec<CheckedBlock> = (1..=5).map(|n| orphan(n, 0)).collect();
        let mut evicted = Vec::new();
        for block in &flood {
            evicted.extend(pool.add_orphan(block.clone(), peer(1)).await.evicted);
        }
        assert_eq!(pool.orphan_count().await, 4);
        assert!(pool.is_orphan(&other.block().hash).await);
        assert!(!pool.is_orphan(&flood[0].block().hash).await);
        assert!(!pool.is_orphan(&flood[1].block().hash).await);
        assert!(pool.is_orphan(&flood[4].block().hash).await);
        // The evicted hashes are reported, so the caller can forget them as seen.
        assert_eq!(evicted, [flood[0].block().hash, flood[1].block().hash]);
        let taken = pool.take_ready(|_| true).await;
        assert_eq!(
            taken
                .iter()
                .find(|(b, _)| b.block().hash == flood[4].block().hash)
                .map(|(_, p)| *p),
            Some(peer(1))
        );
    }

    /// N-2: only orphans whose parents are all in the chain come out. The others
    /// stay, in their order.
    #[tokio::test]
    async fn orphans_still_missing_a_parent_stay_in_the_pool() {
        let pool = OrphanPool::new(1000);
        let blocks: Vec<CheckedBlock> = (1..=3).map(|n| orphan(n, 0)).collect();
        let mut waiting = orphan(4, 0).block().clone();
        waiting.header.parent_hashes = vec![[9u8; 32].into()];
        let waiting = CheckedBlock::assume_checked(waiting);
        for block in blocks.iter().chain([&waiting]) {
            pool.add_orphan(block.clone(), peer(1)).await;
        }

        let parent: Hash = [7u8; 32].into();
        let taken = pool.take_ready(|h| *h == parent).await;
        let order: Vec<Hash> = taken.iter().map(|(b, _)| b.block().hash).collect();
        let expected: Vec<Hash> = blocks.iter().map(|b| b.block().hash).collect();
        assert_eq!(order, expected);
        assert_eq!(pool.orphan_count().await, 1);
        assert!(pool.is_orphan(&waiting.block().hash).await);
        assert!(pool.take_ready(|h| *h == parent).await.is_empty());
    }

    /// N-4: five connections from one address, each sending 200 orphans, hold at
    /// most one peer's share of a 1,000-orphan pool. Another address's orphans stay.
    #[tokio::test]
    async fn connections_from_one_address_cannot_fill_the_pool() {
        let pool = OrphanPool::new(1000);
        let other = orphan(0, 0);
        pool.add_orphan(other.clone(), peer(2)).await;
        let mut number = 1;
        for port in 9000..9005 {
            let from = SocketAddr::from(([10, 0, 0, 1], port));
            for _ in 0..200 {
                pool.add_orphan(orphan(number, 0), from).await;
                number += 1;
            }
        }
        assert_eq!(pool.orphan_count().await, MAX_ORPHANS_PER_PEER + 1);
        assert!(pool.is_orphan(&other.block().hash).await);
    }

    /// D-3: addresses in one IPv6 /64 count as one peer for the per-peer cap.
    /// Five of them sending 100 orphans each hold one peer's 200, not the /32's
    /// 400. A peer in another network keeps its orphan.
    #[tokio::test]
    async fn addresses_in_one_ipv6_64_share_the_per_peer_cap() {
        let pool = OrphanPool::new(1000);
        let at = |s: &str| SocketAddr::new(s.parse().unwrap(), 9000);
        let other = orphan(0, 0);
        pool.add_orphan(other.clone(), at("2001:db9::1")).await;
        let mut number = 1;
        for host in 1..=5u16 {
            let from = at(&format!("2001:db8:0:1::{host:x}"));
            for _ in 0..100 {
                pool.add_orphan(orphan(number, 0), from).await;
                number += 1;
            }
        }
        assert_eq!(pool.orphan_count().await, MAX_ORPHANS_PER_PEER + 1);
        assert!(pool.is_orphan(&other.block().hash).await);
    }

    /// N-5: five addresses in one /16, each sending 200 orphans, hold at most the
    /// subnet's share. An address in another /16 keeps its orphan.
    #[tokio::test]
    async fn addresses_in_one_subnet_cannot_fill_the_pool() {
        let pool = OrphanPool::new(1000);
        let other = orphan(0, 0);
        pool.add_orphan(other.clone(), SocketAddr::from(([10, 1, 0, 1], 9000)))
            .await;
        let mut number = 1;
        for host in 1..=5 {
            for _ in 0..200 {
                pool.add_orphan(orphan(number, 0), peer(host)).await;
                number += 1;
            }
        }
        assert_eq!(pool.orphan_count().await, MAX_ORPHANS_PER_SUBNET + 1);
        assert!(pool.is_orphan(&other.block().hash).await);
    }

    /// N-5: a full pool pushes out the oldest orphan of the subnet holding the
    /// most, not the oldest orphan overall.
    #[tokio::test]
    async fn a_full_pool_evicts_from_the_largest_subnet() {
        let pool = OrphanPool::with_limits(4, MAX_ORPHAN_BYTES, 1000, 1000);
        let honest = orphan(0, 0);
        pool.add_orphan(honest.clone(), SocketAddr::from(([10, 1, 0, 1], 9000)))
            .await;
        let flood: Vec<CheckedBlock> = (1..=4).map(|n| orphan(n, 0)).collect();
        let mut evicted = Vec::new();
        for block in &flood {
            evicted.extend(pool.add_orphan(block.clone(), peer(1)).await.evicted);
        }
        assert_eq!(pool.orphan_count().await, 4);
        assert!(pool.is_orphan(&honest.block().hash).await);
        assert_eq!(evicted, [flood[0].block().hash]);
    }

    /// N-5: a pool over its byte limit pushes out the subnet holding the most
    /// bytes, even if it holds fewer orphans.
    #[tokio::test]
    async fn a_pool_over_its_byte_limit_evicts_the_subnet_with_most_bytes() {
        let limit = 1024 * 1024;
        let pool = OrphanPool::with_limits(1000, limit, 1000, 1000);
        let big = orphan(0, 600 * 1024);
        pool.add_orphan(big.clone(), SocketAddr::from(([10, 1, 0, 1], 9000)))
            .await;
        let small: Vec<CheckedBlock> = (1..=3).map(|n| orphan(n, 150 * 1024)).collect();
        for block in &small {
            pool.add_orphan(block.clone(), peer(1)).await;
        }
        assert!(!pool.is_orphan(&big.block().hash).await);
        for block in &small {
            assert!(pool.is_orphan(&block.block().hash).await);
        }
        assert!(pool.stored_bytes().await <= limit);
    }

    /// N-5: orphans are held only near the local tip and not dated past the
    /// allowed drift.
    #[test]
    fn orphans_outside_the_window_are_not_worth_holding() {
        let now = 2_000_000_000;
        let at = |number: u64, timestamp: u64| {
            let mut header = BlockHeader::new(
                vec![[7u8; 32].into()],
                number,
                StreamType::StreamA,
                512,
                1_000_000_000,
            );
            header.timestamp = timestamp;
            Block::new(header, Vec::new())
        };
        let tip = 5_000;
        assert!(orphan_in_window(
            &at(tip - ORPHAN_BLOCKS_BEHIND, now),
            tip,
            now
        ));
        assert!(!orphan_in_window(
            &at(tip - ORPHAN_BLOCKS_BEHIND - 1, now),
            tip,
            now
        ));
        assert!(orphan_in_window(
            &at(tip + ORPHAN_BLOCKS_AHEAD, now),
            tip,
            now
        ));
        assert!(!orphan_in_window(
            &at(tip + ORPHAN_BLOCKS_AHEAD + 1, now),
            tip,
            now
        ));
        let drift = crate::blockchain::MAX_TIMESTAMP_DRIFT;
        assert!(orphan_in_window(&at(tip, now + drift), tip, now));
        assert!(!orphan_in_window(&at(tip, now + drift + 1), tip, now));
        // Near genesis the window starts at block 0.
        assert!(orphan_in_window(&at(0, now), 50, now));
    }

    /// IPv4 subnets are /16 (mapped IPv6 included); IPv6 subnets are /32.
    #[test]
    fn subnets_group_addresses_by_network() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(Subnet::of(ip("10.0.1.1")), Subnet::of(ip("10.0.200.7")));
        assert_ne!(Subnet::of(ip("10.0.1.1")), Subnet::of(ip("10.1.1.1")));
        assert_eq!(
            Subnet::of(ip("::ffff:10.0.1.1")),
            Subnet::of(ip("10.0.9.9"))
        );
        assert_eq!(
            Subnet::of(ip("2001:db8:1::1")),
            Subnet::of(ip("2001:db8:ffff::2"))
        );
        assert_ne!(Subnet::of(ip("2001:db8::1")), Subnet::of(ip("2001:db9::1")));
    }
}

#[cfg(test)]
mod sync_penalty_tests {
    use super::*;
    use crate::blockchain::{Blockchain, Transaction};
    use crate::error::BlockValidationError;
    use crate::types::StreamType;

    /// A peer that claims a heavier tip and serves one page of blocks.
    struct OnePage(Vec<Block>);

    #[async_trait]
    impl SyncTransportOps for OnePage {
        async fn get_peer_tip(
            &self,
        ) -> Result<Option<(Hash, u128)>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Some((Hash([9u8; 32]), u128::MAX)))
        }

        async fn download_blocks_after(
            &self,
            _locator: &[Hash],
            offset: u64,
            _max: u32,
        ) -> Result<Vec<Block>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(if offset == 0 { self.0.clone() } else { vec![] })
        }

        fn peer_description(&self) -> String {
            "test peer".to_string()
        }

        fn peer_ip(&self) -> IpAddr {
            IpAddr::from([127, 0, 0, 1])
        }
    }

    /// A Stream B block that is oversized, or that declares a hash it does not have.
    fn bad_stream_b_block(oversized: bool) -> Block {
        let header = BlockHeader::new(
            vec![[7u8; 32].into()],
            1,
            StreamType::StreamB,
            crate::pow::initial_difficulty(StreamType::StreamB),
            1_000_000_000,
        );
        let mut tx = Transaction::new([1u8; 20], [2u8; 20], 1, 1, 0);
        if oversized {
            tx.data = vec![0u8; crate::blockchain::MAX_BLOCK_SIZE];
        }
        let mut block = Block::new(header, vec![tx]);
        if !oversized {
            // All ones misses any target. Flipping one byte of the real hash met
            // Stream B's floor target about one run in 32 (the header takes the
            // current time), and the block then failed on its signature instead.
            block.hash = Hash([0xff; 32]);
        }
        block
    }

    /// A peer that claims a heavier tip and never answers a page.
    struct Silent;

    #[async_trait]
    impl SyncTransportOps for Silent {
        async fn get_peer_tip(
            &self,
        ) -> Result<Option<(Hash, u128)>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Some((Hash([9u8; 32]), u128::MAX)))
        }

        async fn download_blocks_after(
            &self,
            _locator: &[Hash],
            _offset: u64,
            _max: u32,
        ) -> Result<Vec<Block>, Box<dyn std::error::Error + Send + Sync>> {
            std::future::pending().await
        }

        fn peer_description(&self) -> String {
            "silent peer".to_string()
        }

        fn peer_ip(&self) -> IpAddr {
            IpAddr::from([127, 0, 0, 1])
        }
    }

    /// A session that adds no block for `SYNC_STALL` ends, waiting for a page
    /// included, so the round goes on to the next peer.
    #[tokio::test(start_paused = true)]
    async fn a_silent_sync_peer_is_left_after_the_stall_limit() {
        let chain = Blockchain::new();
        chain.set_ready();
        let chain = Arc::new(RwLock::new(chain));
        let started = tokio::time::Instant::now();
        let session = tokio::time::timeout(
            10 * SYNC_STALL,
            SyncClient::full_sync_impl(&Silent, chain, None),
        )
        .await
        .expect("the session must end on its own");
        assert_eq!(session.unwrap(), 0);
        assert_eq!(started.elapsed(), SYNC_STALL);
    }

    async fn sync_page(blocks: Vec<Block>) -> Box<dyn std::error::Error + Send + Sync> {
        let chain = Blockchain::new();
        chain.set_ready();
        let chain = Arc::new(RwLock::new(chain));
        SyncClient::full_sync_impl(&OnePage(blocks), chain, None)
            .await
            .expect_err("a bad block must stop sync with an error")
    }

    /// N-7: a sync peer's block with a bad proof of work stops sync with a
    /// `SyncBlockRefused` naming it, so the caller can penalise the peer.
    #[tokio::test]
    async fn a_bad_sync_block_is_reported_for_a_penalty() {
        let bad = bad_stream_b_block(false);
        let error = sync_page(vec![bad.clone()]).await;
        let refused = error
            .downcast_ref::<SyncBlockRefused>()
            .expect("a SyncBlockRefused");
        assert_eq!(refused.block, bad.hash);
        // The declared hash misses its target, which is checked before the hash
        // is recomputed. Either error is a bad proof of work, which bans.
        assert!(matches!(
            refused.error,
            BlockValidationError::InsufficientProofOfWork { .. }
                | BlockValidationError::InvalidBlockHash { .. }
        ));
    }

    /// A block this node has is skipped without its checks, which it would fail here.
    #[tokio::test]
    async fn a_block_this_node_has_is_not_checked_again() {
        let known = bad_stream_b_block(false);
        let header = BlockHeader::new(vec![], 0, StreamType::StreamA, 4, 1_000_000_000);
        let mut genesis = Block::new(header, vec![]);
        let mut chain = Blockchain::new();
        chain.add_block_unchecked(genesis.clone()).await.unwrap();
        chain.set_ready();
        // Same hash, other contents.
        genesis.header = known.header;
        let chain = Arc::new(RwLock::new(chain));
        let added = SyncClient::full_sync_impl(&OnePage(vec![genesis]), chain, None)
            .await
            .expect("a known block does not stop sync");
        assert_eq!(added, 0);
    }

    /// N-7: checks run side by side, but the first bad block in the page's order
    /// is the one reported, even when a later one fails first.
    #[tokio::test]
    async fn the_first_bad_block_in_page_order_is_reported() {
        let oversized = bad_stream_b_block(true);
        let error = sync_page(vec![oversized.clone(), bad_stream_b_block(false)]).await;
        let refused = error
            .downcast_ref::<SyncBlockRefused>()
            .expect("a SyncBlockRefused");
        assert_eq!(refused.block, oversized.hash);
        assert!(matches!(
            refused.error,
            BlockValidationError::BlockSizeExceeded { .. }
        ));
    }
}
